// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

// The Firefox extension's background and popup scripts in a stand-in for the
// WebExtension API: every storage and network call yields, as IPC does.
// Run by test_anchor_wasm.sh: node extension.test.cjs WASM_JS EXTENSION_DIR DATA_DIR
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const [wasmJs, extDir, dir] = process.argv.slice(2);
const wasm = require(wasmJs);
const data = JSON.parse(fs.readFileSync(path.join(dir, "data.json"), "utf8"));
const file = (name) => new Uint8Array(fs.readFileSync(path.join(dir, name)));
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const OWN = "moz-extension://ext/";
// Objects from the extension's context, as objects of this one.
const own = (value) => JSON.parse(JSON.stringify(value));

// A browser with the given stored state and network.
function browserWith({ local = {}, dns = {}, statements = {} }) {
  const state = { local, session: {}, navigated: [], security: {} };
  const area = (obj) => ({
    get: async (query) => {
      await tick();
      const out = {};
      if (typeof query === "string") {
        if (query in obj) out[query] = structuredClone(obj[query]);
        return out;
      }
      for (const [k, d] of Object.entries(query)) out[k] = k in obj ? structuredClone(obj[k]) : d;
      return out;
    },
    set: async (values) => {
      await tick();
      for (const [k, v] of Object.entries(values)) obj[k] = structuredClone(v);
    },
    remove: async (k) => {
      await tick();
      delete obj[k];
    },
  });
  const listeners = {};
  const browser = {
    storage: { local: area(state.local), session: area(state.session) },
    runtime: {
      id: "ext",
      getURL: (p) => OWN + p,
      onMessage: { addListener: (fn) => (listeners.message = fn) },
      sendMessage: (message) => listeners.message(message, { id: "ext" }),
    },
    tabs: { update: (_, { url }) => state.navigated.push(url), query: async () => [{ url: state.tabUrl }] },
    webRequest: {
      onHeadersReceived: { addListener: (fn, filter) => (listeners.headers = { fn, filter }) },
      onBeforeRequest: { addListener: (fn, filter) => (listeners.before = { fn, filter }) },
      getSecurityInfo: async (id) => {
        await tick();
        return state.security[id];
      },
    },
  };
  const fetch = async (url, { signal } = {}) => {
    await tick();
    if (statements[new URL(url).hostname] === "hang") {
      // A server that never answers, until the request is aborted.
      return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason)));
    }
    const u = new URL(url);
    if (u.hostname === "cloudflare-dns.com") {
      const answer = (dns[u.searchParams.get("name")] ?? []).map((d) => ({ type: 16, data: d }));
      return { ok: true, json: async () => ({ Answer: answer }) };
    }
    const served = statements[u.hostname];
    const bundle = typeof served === "function" ? await served() : served;
    return bundle ? { ok: true, arrayBuffer: async () => bundle.slice().buffer } : { ok: false };
  };
  const wasm_bindgen = Object.assign(async () => {}, wasm);
  const ctx = vm.createContext({ browser, wasm_bindgen, fetch, URL, Uint8Array, crypto, console, encodeURIComponent, AbortSignal });
  for (const name of ["anchor-check.js", "background.js"]) {
    vm.runInContext(fs.readFileSync(path.join(extDir, name), "utf8"), ctx, { filename: name });
  }
  let id = 0;
  // A response from `url` with certificate `cert`, as Firefox reports it.
  const respond = (url, cert, { type = "main_frame", secure = true, ct = "policy_compliant" } = {}) => {
    id += 1;
    state.security[id] = {
      state: secure ? "secure" : "insecure",
      isUntrusted: !secure,
      certificateTransparencyStatus: ct,
      certificates: cert ? [{ rawDER: file(cert).buffer }] : [],
    };
    return listeners.headers.fn({ requestId: id, url, type, tabId: 1 }).then(own);
  };
  const plain = (url, type = "main_frame") => listeners.before.fn({ requestId: ++id, url, type, tabId: 1 }).then(own);
  const popup = (url, op) => {
    state.tabUrl = url;
    return browser.runtime.sendMessage({ op, url }).then(own);
  };
  return { state, listeners, respond, plain, popup };
}

const host = "example.com";
const records = (anchors, proofs) => ({ [`_ace-anchor.${host}`]: anchors, [`_ace-proof.${host}`]: proofs });
const first = wasm.verify(undefined, data.anchor, [data.proof0], undefined, undefined, undefined,
  wasm.certificate_key(file("owner0.der")).public_key, undefined);
assert.ok(first.accepted, first.reason);
const pinned = (h = host) => ({ [`site:${h}`]: { pin: first.pin } });

// Node exits quietly when nothing is left to wait for; that is not a pass.
let finished = false;
process.on("exit", (code) => {
  if (code === 0 && !finished) {
    console.error("test_extension: ended before the last check");
    process.exitCode = 1;
  }
});

(async () => {
  // Every request type is checked, and plain HTTP to a checked site is cut.
  {
    const b = browserWith({ local: pinned(), dns: records([], [data.proof0]) });
    assert.equal(b.listeners.headers.filter.types, undefined, "only some request types are checked");
    assert.deepEqual(await b.respond(`https://${host}/a.js`, "attacker.der", { type: "script" }), { cancel: true });
    assert.deepEqual(await b.respond(`wss://${host}/socket`, "attacker.der", { type: "websocket" }), { cancel: true });
    assert.deepEqual(await b.respond(`https://${host}/`, "owner0.der"), {}, b.state.session[`last:${host}`]?.reason);
    assert.deepEqual(await b.respond(`https://${host}/b.js`, "owner0.der", { type: "script" }), {});
    assert.deepEqual(await b.plain(`http://${host}/`), { cancel: true });
    assert.deepEqual(await b.plain(`ws://${host}/socket`, "websocket"), { cancel: true });
    assert.deepEqual(await b.plain("http://other.example/"), {});
    assert.deepEqual(await b.respond("https://other.example/", "attacker.der"), {}, "an unchecked site was checked");
  }

  // "example.com." and "EXAMPLE.com" are the checked site.
  {
    const b = browserWith({ local: pinned(), dns: records([], [data.proof0]) });
    for (const url of [`https://${host}./`, "https://EXAMPLE.com/"]) {
      assert.deepEqual(await b.respond(url, "attacker.der"), { cancel: true }, url);
    }
  }

  // Concurrent checks of two sites, one of which learns a revocation, and a
  // popup change meanwhile: nothing stored is lost, so the revoked key stays
  // refused once the statement is withheld.
  {
    const local = { ...pinned("a.example"), ...pinned("b.example") };
    const dns = { "_ace-proof.a.example": [data.proof0, data.proof1], "_ace-proof.b.example": [data.proof0, data.proof1] };
    const b = browserWith({ local, dns, statements: { "a.example": file("revoke.stmt") } });
    const results = await Promise.all([
      b.respond("https://a.example/", "owner1.der"),
      b.respond("https://b.example/", "owner1.der"),
      b.respond("https://a.example/x.js", "owner1.der", { type: "script" }),
      b.popup("https://c.example/", "toggle"),
    ]);
    assert.deepEqual(results.slice(0, 3), [{}, {}, {}]);
    assert.match(b.state.local["site:a.example"].pin, /^revoke=ML-DSA-65:1$/m, "the revocation was lost");
    assert.ok(b.state.local["site:c.example"], "the popup change was lost");
    const withheld = browserWith({ local: b.state.local, dns });
    assert.deepEqual(await withheld.respond("https://a.example/", "owner0.der"), { cancel: true });
  }

  // Two checks of one site, the first of which gets the revocation and the
  // second of which finishes later without it: the revocation stays.
  {
    let fetches = 0;
    const late = async () => {
      if (fetches++ === 0) return file("revoke.stmt");
      for (let i = 0; i < 50; i++) await tick();
      return null;
    };
    const b = browserWith({ local: pinned(), dns: records([], [data.proof0, data.proof1]), statements: { [host]: late } });
    await Promise.all([
      b.respond(`https://${host}/`, "owner1.der"),
      b.respond(`https://${host}/c.js`, "owner1.der", { type: "script" }),
    ]);
    assert.match(b.state.local[`site:${host}`].pin, /^revoke=ML-DSA-65:1$/m, "a later check overwrote the revocation");
  }

  // A statement server that never answers does not hold the site's checks.
  {
    const b = browserWith({ local: pinned(), dns: records([], [data.proof0]), statements: { [host]: "hang" } });
    const started = Date.now();
    const alive = setInterval(() => {}, 1000); // AbortSignal.timeout does not hold Node open
    assert.deepEqual(await b.respond(`https://${host}/`, "owner0.der"), {}, b.state.session[`last:${host}`]?.reason);
    clearInterval(alive);
    assert.ok(Date.now() - started < 15000);
  }

  // A check that throws outside the verifier fails closed.
  {
    const b = browserWith({ local: pinned(), dns: records([], [data.proof0]) });
    b.state.security = new Proxy({}, { get: () => { throw new Error("no security info"); } });
    assert.deepEqual(await b.respond(`https://${host}/`, "owner0.der"), { cancel: true });
    assert.equal(b.state.navigated.length, 1, "the block page was not shown");
  }

  // A first pin only from a certificate Firefox trusts.
  {
    const b = browserWith({ local: { [`site:${host}`]: {} }, dns: records([data.anchor], [data.proof0]) });
    assert.deepEqual(await b.respond(`https://${host}/`, "owner0.der", { secure: false }), {});
    assert.equal(b.state.local[`site:${host}`].pin, undefined, "pinned from a certificate the user clicked through");
    assert.deepEqual(await b.respond(`https://${host}/`, "owner0.der", { ct: "not_applicable" }), {});
    assert.equal(b.state.local[`site:${host}`].pin, undefined, "pinned from a certificate outside Certificate Transparency");
    assert.deepEqual(await b.respond(`https://${host}/`, "owner0.der"), {});
    assert.match(b.state.local[`site:${host}`].pin, /^ace-anchor-pin1\n/);
  }

  // A hand-over: the first visit moves the pin, later visits keep working.
  {
    const b = browserWith({ local: pinned(), dns: records([], [data.proof8Next]), statements: { [host]: file("bundle.stmt") } });
    assert.deepEqual(await b.respond(`https://${host}/`, "owner8.der"), {}, b.state.session[`last:${host}`]?.reason);
    assert.deepEqual(await b.respond(`https://${host}/`, "owner8.der"), {}, b.state.session[`last:${host}`]?.reason);
    assert.match(b.state.local[`site:${host}`].pin, /^seq=2$/m);
  }

  // The popup turns a site off, which forgets its pin.
  {
    const b = browserWith({ local: pinned() });
    const status = await b.popup(`https://${host}./path`, "status");
    assert.deepEqual([status.host, status.enabled, status.pinned], [host, true, true]);
    await b.popup(`https://${host}/`, "toggle");
    assert.equal(b.state.local[`site:${host}`], undefined);
  }

  console.log("test_extension: ok");
  finished = true;
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
