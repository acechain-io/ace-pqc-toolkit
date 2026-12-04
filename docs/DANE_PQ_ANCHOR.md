# DANE Post-Quantum Trust Anchor Design (v1, experimental)

Status: implemented in this repository and passing local tests. The "anchor", "proof" and "statement" referred to in this document are all ACE-defined formats.

## 1. Background

Standard DANE binds a server public key through DNSSEC-signed TLSA records. ACE identity keys can already use ML-DSA, but DNSSEC itself still uses classical signatures (RSA, ECDSA, EdDSA). Once large-scale quantum computers exist, an attacker can forge DNSSEC signatures, and thereby forge TLSA records and impersonate the server. Post-quantum DNSSEC is still at the draft and experimental stage, and it requires upgrades at every level from the root zone down to the domain itself.

This design does not modify DNSSEC. It only adds an anchor at the identity layer that depends solely on hash functions: once a client has pinned the anchor, the server's key or algorithm changes no longer depend on the security of DNSSEC at that time.

## 2. Goals and Non-Goals

Goals:

- Coexist with standard DANE. TLSA `3 1 1` records are published as usual, and clients that do not support this design are unaffected.
- The anchor is only a 32-byte tree root; a routine key change only requires presenting a Merkle path of a few hundred bytes.
- Depend only on hash functions (SHA-256 and SLH-DSA), not on lattice cryptography or discrete logarithms.
- Stateless: there is no risk of reusing a one-time signature key, and recovery from an offline artifact is possible.
- Able to revoke committed keys, authorize algorithms that did not yet exist when the tree was built, and replace the anchor.

Non-goals:

- Does not solve the trust problem of obtaining the anchor for the first time. The first retrieval of the anchor still depends on DNSSEC or an out-of-band method.
- Does not change the TLS handshake and does not define a TLS extension.
- Does not provide a public log like Certificate Transparency.

## 3. Overview

ACE keys are derived deterministically from the root entropy (REV) by (algorithm, domain, index), so the public keys to be used in the future can be computed today.

1. The operator derives public keys for a fixed algorithm list and index range, builds a Merkle tree with them as leaves, and adds one additional leaf: an SLH-DSA public key derived from the same root entropy (REV).
2. The tree root is published in DNS as the anchor. The client obtains and pins the anchor while DNSSEC is still trustworthy.
3. When the server uses a given key, it separately publishes the Merkle path from that key to the tree root (the "proof"). The client verifies it against the pinned tree root.
4. Revoking keys, authorizing new algorithms outside the tree, and replacing the anchor are accomplished through "statements" signed by the SLH-DSA key. These operations are rare.

## 4. Data Structures

### 4.1 Leaves and Tree

Leaf hash:

```
leaf = SHA-256(0x00 || "ACE-ANCHOR-LEAF-V1" || F(alg) || F(domain) || BE64(index) || F(pk))
```

`F(x)` is `BE16(len(x)) || x`. `pk` is the raw public key bytes, identical to the `public` output of `ace inspect`.

The tree is built according to RFC 9162 Section 2.1.1; internal nodes are `SHA-256(0x01 || left || right)`, and the number of leaves need not be a power of two. Inclusion proofs are generated and verified according to RFC 9162 Sections 2.1.3.1 and 2.1.3.2 respectively.

The v1 leaf order is fixed. `count` is the number of indices per algorithm (default 64, range 1 to 1024):

| Leaf number | Content |
|---|---|
| `a × count + i` | Public key of algorithm `a`, index `i`. The algorithms, in order, are ML-DSA-44, ML-DSA-65, ML-DSA-87, Ed25519, P-256 |
| `5 × count` | SLH-DSA-SHA2-128s public key, index 0 |

The tree size is `5 × count + 1`. All leaves use the same domain. The SLH-DSA key is derived with ACE-GF Derive (draft-acelabs-acegf-protocol) as AlgID 0x000E (SLH-DSA-SHA2-128s) in the Key Anchor Statements Domain (`key-anchor`, 0x07), at the index equal to the code of the tree's domain (5 for `tls-server`); the 48-byte output is split into SK.seed, SK.prf and PK.seed. The separate domain guarantees that this key is never a key of the tree's domain itself. The domain of a tree is a registered ACE-GF Usage Domain that permits signature algorithms.

Algorithm names and domains are 1 to 255 printable ASCII characters (0x21 to 0x7E), excluding `;`, `=`, `"` and `\`, so as not to break the text format of records and state files. Numbers are decimal, without sign or leading zeros.

### 4.2 DNS Records

The anchor, published at `_ace-anchor.<name>`:

```
_ace-anchor.example.com. IN TXT "v=ace-anchor1; h=sha256; size=321; root=<64 hex digits>"
```

The proof, published at `_ace-proof.<name>`, one record per key in use, so that multiple records can coexist during a key change:

```
_ace-proof.example.com. IN TXT "v=ace-proof1; alg=ML-DSA-65; domain=tls-server; index=0; leaf=64; path=<hex>"
```

An RFC 9162 inclusion proof does not bind the tree size: the same path may also compute the same tree root under a different size. This does not affect security, because the leaf hash already binds the algorithm, domain, index and public key, and the tree root is pinned by the client; the tree size is pinned together with the tree root and is used only for the verification computation.

A single string in a TXT record is at most 255 bytes; longer content is split into multiple strings, which are concatenated in order when read. When `count` is 64, the path has 9 hashes: 288 bytes, written in the record as 576 hex characters, so the whole record is about 650 bytes in three strings.

The authenticity of a proof comes from the hash, not from DNSSEC: even if an attacker forges DNS, they cannot construct a path from their own public key to the pinned tree root, since doing so would amount to finding a SHA-256 second preimage. Proofs can therefore also be distributed over HTTPS or other channels.

### 4.3 Statements

A statement is signed by the SLH-DSA key and is used for revocation, authorizing keys outside the tree, and replacing the anchor. Signed content:

```
BE8(1) || root(32) || BE64(size) || BE64(seq) || F(domain)
|| BE16(n) || n × (F(alg) || BE64(min_index))             revocation
|| BE16(m) || m × (F(alg) || BE64(index) || SHA-256(pk))   authorization
|| BE8(0) or BE8(1) || root'(32) || BE64(size')            new anchor
```

The SLH-DSA context string is `ACE-ANCHOR-STMT-V1`, and signing uses the randomized (hedged) mode. The statement file is:

```
BE32(len) || content above || SLH-DSA public key(32) || BE64(leaf number) || BE8(k) || k × path hash || signature(7856)
```

When verifying a statement: the `root` and `size` in the content must equal the anchor pinned by the client; the SLH-DSA public key must be located at the last leaf of that anchor's tree and pass the inclusion proof; the signature must be valid; `seq` must not be less than the maximum value recorded by the client; and the statement must include every revocation the client has seen, with a floor no lower than before. The last condition guarantees that revocations cannot be withdrawn: a statement that omits a revocation is rejected, so an operator oversight shows up as a verification failure rather than causing a revoked key to become valid again.

- Revocation: `(alg, min_index)` means that keys of that algorithm with an index less than `min_index` are all rejected, including keys that qualify through a path or an authorization. To change a key, increment the index by one, then revoke the old index. The signer only issues revocations for algorithms in the tree (ML-DSA-44/65/87, Ed25519, P-256) or for algorithms authorized in the same statement, so that a misspelled name cannot render a revocation ineffective. Each statement should repeat the existing revocations; `ace anchor sign --previous` copies them from the previous statement.
- Authorization: `alg` is an arbitrary string and may be an algorithm that did not yet exist when the tree was built. The SHA-256 of the public key presented to the client must match the statement.
- Authorization is not persistent: it holds only while the statement that grants it is in effect. To stop authorizing a key outside the tree, it suffices to remove it from the next statement; when replay of old statements must be prevented, add a revocation as well.
- New anchor: after a client accepts the statement, it also accepts proofs against the new tree root and switches to pinning the new anchor; existing revocations and the sequence number are carried over. A new tree generated from the same root entropy (REV) still contains the revoked indices, so revocations must follow the handover.

The signer also accepts algorithm names that were authorized or revoked in the previous statement (`--previous`), so an algorithm outside the tree can still be revoked after its authorization has stopped.

**Statement bundle.** A statement is about 8 KB, suitable for distribution over HTTPS and not recommended for placement in DNS. The website publishes the statement bundle at `https://<name>/.well-known/ace-anchor/statement`: all statement files concatenated in chronological order, starting from the earliest anchor that any client may have pinned. Statement files carry their own length and can be concatenated directly. `seq` continues to increase after an anchor change; the first statement for a new anchor must be greater than the statement that handed over to it; two different statements must never be issued with the same `seq`.

## 5. Client Verification Procedure

The client keeps an anchor pin: the currently pinned tree root and size, the maximum accepted `seq` and the SHA-256 of that statement's signed content (signing is randomized, so the same statement signed again keeps its digest), and the lowest valid index for each algorithm (the revocation floor). Floors only rise, never fall. `ace anchor verify --state` stores this pin as a text file, replaced atomically; the text ends with an `end` line, and text without it, as an interrupted write would leave, is refused rather than read without its later revocations.

1. On first connection, obtain the `_ace-anchor` record and confirm its authenticity in one of the following ways, then create the pin:
   - DNSSEC validation succeeds;
   - The server certificate is issued by a CA trusted by the client, passes the client's normal certificate validation (including Certificate Transparency log requirements; certificates force-accepted by the user do not count), is valid for the server name (RFC 9525, may be a wildcard), and its additional domain names contain exactly `<label>.<server name>`. The label is `ka-` followed by the base32 encoding (RFC 4648, lowercase, no padding) of SHA-256("ACE-ANCHOR-LABEL-V1" || root || BE64(size)), 55 bytes in total. A wildcard cannot substitute for the label. The CA verifies control of that domain name and records the certificate in Certificate Transparency logs, so misuse can be detected; the strength of this method equals that of the CA's domain validation, and owners are advised to restrict the CAs permitted to issue with CAA records. When multiple anchor records exist, try each one in turn.
2. Complete the TLS handshake and standard DANE validation as usual.
3. Extract the public key from the server certificate, look up the proof that declares that public key, verify it against the pinned tree root, and check it against the revocation floor.
4. When the statement bundle is obtained, process it statement by statement starting from the current pin: skip statements that do not belong to the anchor pinned at that point, statements whose `seq` is less than the recorded value, and, once a statement has been applied in this pass, statements whose `seq` is not greater than it (so repeated copies cost no further signature checks); the remaining statements must have valid signatures and include all revocations in the pin, and when `seq` equals the recorded value the statement's signed content must be identical to that of the accepted statement. Each statement that passes merges its revocations into the pin and records its `seq` and digest; if it specifies a new anchor, the client switches to pinning the new anchor. The last statement is used for this verification (authorization and handover). If any statement that was not skipped fails verification, this verification fails and the pin is not changed. Otherwise the client stores the updated pin whether or not the key is accepted: a revocation that arrives together with the revoked key must be kept, or a later connection that withholds the statement would have that key accepted. A first pin is stored only when the key is accepted.
5. Reject the connection in the following cases: the public key is neither in the tree nor authorized; the public key has been revoked; a statement in the statement bundle fails verification; the anchor's SLH-DSA key is presented as an identity key.

When the anchor record in DNS changes, the client must not replace the pinned value directly. It switches to pinning a new anchor only when a statement signed under the old anchor and containing the new anchor appears.

## 6. Security Analysis

| Threat | Outcome |
|---|---|
| In the quantum era, DNSSEC is forged and the attacker's TLSA and proof are published | Clients that have pinned the anchor reject: the attacker's public key is not in the tree, and constructing a path requires a SHA-256 second preimage |
| DNSSEC is forged and the anchor record is replaced | Clients that have pinned the anchor do not accept a new anchor that was not authorized by the old anchor |
| The private key for some index leaks on the host | Issue a revocation statement. Clients that have seen it reject that key from then on, even if later statements omit it; clients that never obtained that statement still accept it, so clients should fetch statements periodically and every statement should repeat existing revocations |
| The latest statement is withheld, or an old statement is replayed | The client records the maximum `seq` and the revocation floor, so both old statements and statements omitting revocations are rejected; a client that never obtained the new statement cannot detect this, which is a limitation shared by all offline revocation mechanisms |
| An algorithm name in a revocation is misspelled | The signer refuses to issue |
| The anchor's SLH-DSA public key is presented as an identity key | Rejected; it is used only for signing statements |
| The root entropy (REV) leaks | All keys and the SLH-DSA key leak at the same time; the anchor can only be republished through DNS, and in the quantum era this step itself also depends on DNSSEC |
| The attacker already controls DNS before the first pin | The client will pin the attacker's anchor; this design cannot defend against this |
| Another statement with the same `seq` | Rejected; the pin records the digest of the accepted statement |
| A client that missed an anchor change | Applies statements from the statement bundle in sequence up to the latest anchor |
| A quantum computer computes private keys from the committed Ed25519 and P-256 public keys | The classical-algorithm leaves lose their protection. Classical algorithms should be revoked with `min_index = 2^64-1` before then; clients may also reject classical algorithms by policy |

Strength: SHA-256 has about 128 bits of second-preimage strength under Grover search; SLH-DSA-SHA2-128s is NIST security category 1. The root entropy (REV) is 256 bits.

### 6.1 Lessons from HPKP

Browser HTTP Public Key Pinning (HPKP) was removed because of two kinds of risk: an operator losing its keys rendering the site unavailable for a long time, and an attacker briefly controlling a site pinning its own keys. The corresponding constraints in this design:

- If the root entropy (REV) and the recovery artifact are lost, new keys can no longer be authorized. An offline recovery artifact must be retained.
- Pins do not expire automatically: re-pinning after expiry might happen at a moment when an attacker controls the domain. A pin can only be deleted manually by the user or the operator, and clients must provide this operation.
- This design is suited to ACE's own clients (for example, cross-organization agents); enabling it by default in general-purpose clients such as browsers is not recommended.

## 7. Coexistence with Standard DANE

The server publishes all of: TLSA `3 1 1` (standard DANE), `_ace-anchor` and `_ace-proof`. Software that supports only standard DANE, such as the DANE validation in Postfix and OpenSSL, looks only at the TLSA records. Clients that support this design verify the proof in addition to DANE validation.

## 8. Implementation

- `crates/ace-anchor`: leaves, inclusion proofs, records, statement encoding and verification; a verification-only library that contains no secrets and can be compiled to WebAssembly.
- `crates/ace-core/src/anchor.rs`: building the tree from the root entropy and signing statements.
- `ace anchor record|label|proof|sign|verify`: generate anchor records, certificate-binding domain names and proof records, sign statements (`--previous` carries over existing revocations), and verify public keys (`--state` saves the client state, `--server-name` and `--san` check the certificate binding).
- Client integration: C interfaces `ace_anchor_verify` and `ace_anchor_bound` (example `examples/anchor-client`), the WebAssembly module `crates/ace-anchor-wasm`, and the Firefox extension prototype `extensions/firefox`.
- IETF draft: submodule `draft/` (`draft-acelabs-acegf-trust-chain`), with the same names and encodings as the implementation; published as [draft-acelabs-acegf-trust-chain](https://datatracker.ietf.org/doc/draft-acelabs-acegf-trust-chain/) (pending review).
- Tests: `ace-anchor` unit tests cover inclusion proofs across various tree sizes, tampering, and statements; `tests/integration/test_anchor.sh` demonstrates that a forged TLSA can pass standard DANE but cannot pass anchor verification, as well as key changes, revocation, authorization of keys outside the tree, and anchor replacement.

## 9. Open Issues

- Proof distribution method: proofs could also be placed in a non-critical certificate extension and transmitted with the TLS handshake; however, public CAs usually do not retain custom extensions, so certificate binding uses an additional domain name.
- Whether to include key-exchange public keys such as ML-KEM in the tree.
- Whether to switch to SLH-DSA parameters of a higher security category.
