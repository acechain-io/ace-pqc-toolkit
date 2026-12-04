// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

// Run by test_anchor_wasm.sh: node anchor_wasm.test.cjs WASM_JS ANCHOR_CHECK_JS DATA_DIR
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const [wasmJs, checkJs, dir] = process.argv.slice(2);
const wasm = require(wasmJs);
const { checkSite } = require(checkJs);
const data = JSON.parse(fs.readFileSync(path.join(dir, "data.json"), "utf8"));
const file = (name) => new Uint8Array(fs.readFileSync(path.join(dir, name)));
const host = "example.com";

// A browser for one host: DNS, the statement endpoint and the pin store.
function site({ anchors = [], proofs = [], statement = null, pin = null } = {}) {
  const env = {
    wasm,
    pin,
    lookupTxt: async (name) => (name === `_ace-anchor.${host}` ? anchors : name === `_ace-proof.${host}` ? proofs : []),
    fetchStatement: async () => statement,
    getPin: async () => env.pin,
    setPin: async (_, text) => {
      env.pin = text;
    },
  };
  return env;
}

(async () => {
  // The certificate parser.
  const key = wasm.certificate_key(file("owner0.der"));
  assert.equal(key.alg, "ML-DSA-65");
  assert.equal(Buffer.from(key.public_key).toString("hex"), data.owner0Public);
  assert.ok(key.dns_names.includes(`${data.label}`), key.dns_names);
  assert.ok(key.dns_names.includes(host));
  assert.ok(wasm.bound(data.anchor, host, key.dns_names));
  assert.ok(!wasm.bound(data.attackerAnchor, host, key.dns_names), "another anchor is bound");
  assert.ok(!wasm.bound(data.anchor, "example.org", key.dns_names), "another server is bound");
  assert.throws(() => wasm.certificate_key(new Uint8Array([1, 2, 3])));

  // Sites without an anchor, and first pins that the certificate does not bind.
  let r = await checkSite(site(), host, file("owner0.der"), true);
  assert.deepEqual([r.action, r.pinned], ["allow", false]);
  const unbound = site({ anchors: [data.anchor], proofs: [data.proof0] });
  r = await checkSite(unbound, host, file("unbound.der"), true);
  assert.deepEqual([r.action, r.pinned], ["allow", false]);
  assert.equal(unbound.pin, null);

  // Not from a certificate the browser does not trust.
  const clicked = site({ anchors: [data.anchor], proofs: [data.proof0] });
  r = await checkSite(clicked, host, file("owner0.der"), false);
  assert.deepEqual([r.action, r.pinned, clicked.pin], ["allow", false, null]);
  // The label alone does not make the certificate one for the server.
  assert.ok(!wasm.bound(data.anchor, host, [`${data.label}`]));

  // A first pin bound by the certificate, with an attacker's anchor
  // published first: the bound one is taken.
  const browser = site({ anchors: [data.attackerAnchor, data.anchor], proofs: [data.proof1, data.proof0] });
  r = await checkSite(browser, host, file("owner0.der"), true);
  assert.deepEqual([r.action, r.pinned], ["allow", true], r.reason);
  assert.match(browser.pin, /^ace-anchor-pin1\n/);
  const pinned = browser.pin;

  // An attacker who controls DNS and has a certificate for the name.
  const forged = site({ anchors: [data.attackerAnchor], proofs: [data.attackerProof, data.proof0], pin: pinned });
  r = await checkSite(forged, host, file("attacker.der"), true);
  assert.equal(r.action, "block", "the attacker's key was accepted");
  assert.equal(forged.pin, pinned, "a refused check changed the pin");
  // ... or who strips the proofs, or serves a broken statement.
  r = await checkSite(site({ anchors: [data.anchor], pin: pinned }), host, file("owner0.der"), true);
  assert.equal(r.action, "block", "a pinned site without proofs was allowed");
  r = await checkSite(site({ proofs: [data.proof0], statement: file("garbage.stmt"), pin: pinned }), host, file("owner0.der"), true);
  assert.equal(r.action, "block", "a broken statement was accepted");

  // A revocation of index 0: the old key is refused, the new one accepted,
  // and the revocation stays in the pin without the statement.
  const rotated = site({ proofs: [data.proof0, data.proof1], statement: file("revoke.stmt"), pin: pinned });
  r = await checkSite(rotated, host, file("owner0.der"), true);
  assert.equal(r.action, "block", "a revoked key was accepted");
  // The revocation came with the revoked key: it is kept all the same, so
  // a later check without the statement still refuses that key.
  assert.match(rotated.pin, /^revoke=ML-DSA-65:1$/m, "a revocation that came with the revoked key was lost");
  r = await checkSite(site({ proofs: [data.proof0], pin: rotated.pin }), host, file("owner0.der"), true);
  assert.equal(r.action, "block", "a revocation that came with the revoked key was lost");
  r = await checkSite(rotated, host, file("owner1.der"), true);
  assert.equal(r.action, "allow", r.reason);
  assert.match(rotated.pin, /^revoke=ML-DSA-65:1$/m);
  r = await checkSite(site({ proofs: [data.proof0], pin: rotated.pin }), host, file("owner0.der"), true);
  assert.equal(r.action, "block", "the pin forgot the revocation");

  // A client pinned before a hand-over follows the published bundle to the
  // new anchor, keeping the revocation.
  const late = site({ proofs: [data.proof8Next], statement: file("bundle.stmt"), pin: pinned });
  r = await checkSite(late, host, file("owner8.der"), true);
  assert.equal(r.action, "allow", r.reason);
  assert.match(late.pin, /^seq=2$/m);
  assert.match(late.pin, /^revoke=ML-DSA-65:1$/m);
  r = await checkSite(site({ proofs: [data.proof8Next], pin: pinned }), host, file("owner8.der"), true);
  assert.equal(r.action, "block", "a key of the next anchor was accepted without the hand-over");

  // A bundle that repeats a genuine statement, with many proof records, costs
  // one signature check: copies are passed over and the bundle is walked once.
  const repeated = Buffer.concat(Array(500).fill(file("revoke.stmt")));
  const many = site({ proofs: [...Array(200).fill(data.proof0), data.proof1], statement: new Uint8Array(repeated), pin: pinned });
  const started = Date.now();
  r = await checkSite(many, host, file("owner1.der"), true);
  assert.equal(r.action, "allow", r.reason);
  assert.ok(Date.now() - started < 2000, `took ${Date.now() - started} ms`);

  console.log("test_anchor_wasm: ok");
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
