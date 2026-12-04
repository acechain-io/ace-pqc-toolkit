// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

// Checks every request to the sites the user turned on, of every type, after
// the TLS handshake and before the response is used. Firefox reports the
// server's certificate only once the response headers arrive, so the request
// has already been sent: a refused site is blocked, not prevented from
// receiving the request. Plain HTTP to such a site is cancelled before it is
// sent. Only the sites the user turned on are looked up, so the DNS resolver
// does not learn the rest of the browsing history.
//
// This script is the only writer of the stored pins, and checks of one site
// run one at a time, so that no check overwrites what another stored.

/* global wasm_bindgen, checkSite */

const ready = wasm_bindgen({ module_or_path: browser.runtime.getURL("wasm/ace_anchor_wasm_bg.wasm") });
const DEFAULT_RESOLVER = "https://cloudflare-dns.com/dns-query";
const OWN = browser.runtime.getURL("");
// A lookup or statement fetch that hangs would hold the site's checks.
const FETCH_TIMEOUT_MS = 10000;

// "Example.com." and "example.com" are one site.
function siteHost(url) {
  const host = new URL(url).hostname.toLowerCase();
  return host.endsWith(".") ? host.slice(0, -1) : host;
}

const siteKey = (host) => `site:${host}`;
async function getSite(host) {
  return (await browser.storage.local.get(siteKey(host)))[siteKey(host)] ?? null;
}

// One queue per site.
const queues = new Map();
function serialized(host, task) {
  const run = (queues.get(host) ?? Promise.resolve()).then(task);
  const tail = run.catch(() => {});
  queues.set(host, tail);
  tail.then(() => queues.get(host) === tail && queues.delete(host));
  return run;
}

// Certificates checked and allowed since the last page load, per site, so
// that the requests of a page do not each look the anchor up again.
const allowed = new Map();

async function lookupTxt(name) {
  const { resolver } = await browser.storage.local.get({ resolver: DEFAULT_RESOLVER });
  const url = `${resolver}?name=${encodeURIComponent(name)}&type=TXT`;
  const response = await fetch(url, {
    headers: { accept: "application/dns-json" },
    cache: "no-store",
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`DNS lookup of ${name} failed: ${response.status}`);
  }
  const answer = (await response.json()).Answer || [];
  return answer.filter((a) => a.type === 16).map((a) => a.data);
}

async function fetchStatement(host) {
  const response = await fetch(`https://${host}/.well-known/ace-anchor/statement`, {
    cache: "no-store",
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  return response.ok ? new Uint8Array(await response.arrayBuffer()) : null;
}

const env = {
  wasm: wasm_bindgen,
  lookupTxt,
  fetchStatement,
  getPin: async (host) => (await getSite(host))?.pin ?? null,
  setPin: async (host, pin) => {
    if (await getSite(host)) {
      await browser.storage.local.set({ [siteKey(host)]: { pin } });
    }
  },
};

function hex(bytes) {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function block(details, host, reason) {
  await browser.storage.session.set({ [`last:${host}`]: { action: "block", reason } });
  if (details.type === "main_frame") {
    browser.tabs.update(details.tabId, { url: browser.runtime.getURL(`blocked.html#${encodeURIComponent(host)}`) });
  }
  return { cancel: true };
}

// The extension's own lookups and statement fetches are not page loads.
const own = (details) => (details.originUrl ?? "").startsWith(OWN) || (details.documentUrl ?? "").startsWith(OWN);

async function onHeaders(details) {
  if (own(details)) {
    return {};
  }
  let host = "";
  try {
    host = siteHost(details.url);
    if (!(await getSite(host))) {
      return {};
    }
    await ready;
    const info = await browser.webRequest.getSecurityInfo(details.requestId, { rawDER: true });
    const der = info.certificates?.[0]?.rawDER;
    if (!der) {
      return block(details, host, "no certificate");
    }
    const digest = hex(await crypto.subtle.digest("SHA-256", new Uint8Array(der)));
    if (details.type !== "main_frame" && allowed.get(host)?.has(digest)) {
      return {};
    }
    // Firefox's own verdict, so that a first pin never rests on a
    // certificate the user clicked through, nor on one missing from
    // Certificate Transparency (as under a locally added root).
    const trusted =
      info.state === "secure" &&
      !info.isUntrusted &&
      !info.isDomainMismatch &&
      !info.isNotValidAtThisTime &&
      info.certificateTransparencyStatus === "policy_compliant";
    const result = await serialized(host, () => checkSite(env, host, new Uint8Array(der), trusted));
    await browser.storage.session.set({ [`last:${host}`]: result });
    if (result.action !== "allow") {
      allowed.delete(host);
      return block(details, host, result.reason);
    }
    if (details.type === "main_frame" || !allowed.has(host)) {
      allowed.set(host, new Set());
    }
    allowed.get(host).add(digest);
    return {};
  } catch (e) {
    return block(details, host || "unknown", `check failed: ${e.message}`);
  }
}

async function onPlain(details) {
  if (own(details)) {
    return {};
  }
  try {
    const host = siteHost(details.url);
    return (await getSite(host)) ? block(details, host, "plain HTTP to a checked site") : {};
  } catch (e) {
    return { cancel: true };
  }
}

browser.webRequest.onHeadersReceived.addListener(onHeaders, { urls: ["https://*/*", "wss://*/*"] }, ["blocking"]);
browser.webRequest.onBeforeRequest.addListener(onPlain, { urls: ["http://*/*", "ws://*/*"] }, ["blocking"]);

// The popup asks; only this script changes what is stored.
browser.runtime.onMessage.addListener(async (message, sender) => {
  if (sender.id !== browser.runtime.id) {
    return null;
  }
  const host = siteHost(message.url);
  return serialized(host, async () => {
    if (message.op === "toggle") {
      allowed.delete(host);
      if (await getSite(host)) {
        await browser.storage.local.remove(siteKey(host));
      } else {
        await browser.storage.local.set({ [siteKey(host)]: {} });
      }
    }
    const site = await getSite(host);
    const last = (await browser.storage.session.get(`last:${host}`))[`last:${host}`] ?? null;
    return { host, enabled: site !== null, pinned: Boolean(site?.pin), last };
  });
});
