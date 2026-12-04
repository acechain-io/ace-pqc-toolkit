// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

// The decision the extension makes for one HTTPS response, apart from the
// browser: everything it touches comes in as `env`, so tests can run it in
// Node with the same WebAssembly module.
//
// env.wasm         the ace_anchor_wasm bindings
// env.lookupTxt    async (name) => [TXT contents], [] when there are none
// env.fetchStatement async (host) => the statement bundle, Uint8Array or null
// env.getPin / env.setPin  async (host) => text or null; async (host, text)
//
// `trusted` is the browser's own verdict on the certificate; a first pin is
// taken only from a certificate it trusts.
//
// The result is { action: "allow" | "block", reason, pinned }.

/* exported checkSite */
async function checkSite(env, host, certDer, trusted) {
  const key = env.wasm.certificate_key(certDer);
  const pin = await env.getPin(host);
  const anchors = await env.lookupTxt(`_ace-anchor.${host}`);
  const proofs = await env.lookupTxt(`_ace-proof.${host}`);
  let anchor = null;

  if (pin === null) {
    if (anchors.length === 0) {
      return { action: "allow", reason: "the site publishes no anchor", pinned: false };
    }
    if (!trusted) {
      return { action: "allow", reason: "the browser does not trust the certificate; not pinned", pinned: false };
    }
    // A first pin needs more than DNS: the certificate, which a CA issued and
    // Certificate Transparency logged, must name the anchor's label. Each
    // published anchor is tried; the certificate names at most one.
    anchor = anchors.find((a) => env.wasm.bound(a, host, key.dns_names)) ?? null;
    if (anchor === null) {
      return { action: "allow", reason: "the certificate does not bind the anchor; not pinned", pinned: false };
    }
  }
  if (key.alg === "") {
    return { action: "block", reason: "the certificate key is of no algorithm an anchor can hold", pinned: pin !== null };
  }
  if (proofs.length === 0) {
    return { action: "block", reason: "the site is pinned but publishes no proof for its key", pinned: pin !== null };
  }
  let statement = null;
  try {
    statement = await env.fetchStatement(host);
  } catch (e) {
    statement = null;
  }
  // All proofs in one call, so that the statement bundle is walked once.
  const verdict = env.wasm.verify(pin, anchor, proofs, undefined, undefined, undefined, key.public_key, statement || undefined);
  // A held pin comes back even when the key is refused: it may carry a
  // revocation that arrived with the revoked key, and must be kept.
  if (verdict.pin !== "") {
    await env.setPin(host, verdict.pin);
  }
  if (verdict.accepted) {
    return { action: "allow", reason: verdict.reason, pinned: true };
  }
  return { action: "block", reason: verdict.reason, pinned: pin !== null };
}

if (typeof module !== "undefined") {
  module.exports = { checkSite };
}
