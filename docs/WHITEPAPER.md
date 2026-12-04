# ACE PQC Toolkit: Design and Comparison

This document explains what ACE PQC Toolkit does and why it works the way it does, how it compares with other approaches, and what it does and does not protect. The [README](../README.md) is the short overview; the [manual](MANUAL.md) has the commands.

## Features

**Identity and keys**

- ACE-GF general-purpose implementation (draft-acelabs-acegf-protocol): a 74-byte sealed artifact (Argon2id with the Mobile, Standard and Paranoid Sealing Profiles, AES-256-GCM-SIV, NFKC-normalized credentials) and ACE-GF Derive. The draft's sealing, NFKC and derivation test vectors are reproduced byte for byte.
- One root derives every algorithm: ML-DSA-44/65/87, Ed25519 and P-256 for signatures; ML-KEM-512/768/1024, X25519 and the `X25519MLKEM768` combination for key encapsulation and agreement.
- Keys are separated by registered ACE-GF Usage Domains (`tls-server`, `tls-client`, `signing`, `authentication`, `key-anchor`, `encryption`, `key-wrapping`) and a 32-bit index; each domain permits only signature or only key agreement and encapsulation algorithms.
- `ace rotate` changes the credential or profile without changing any public key.

**OpenSSL integration**

- An OpenSSL 3.5 provider opens keys from `ace://` URIs through `OSSL_STORE`; signing, decapsulation and key agreement happen inside the provider, and no private key file is written.
- ECDSA and RSA through the same URIs: derived P-256 keys, and P-384 and RSA keys that an agent holds (ACE does not derive these). OpenSSL hashes, and the key signs the digest (`SignDigest` in the `aced` protocol): ECDSA with SHA-256/384/512, RSA-PSS as TLS 1.3 uses it and RSA PKCS#1 v1.5, so certificates, CSRs and TLS 1.2/1.3 handshakes work with them.
- Works with the OpenSSL command line (`pkey`, `req`, `pkeyutl`, `s_server`), with `ace issue` for certificates and CSRs, and with Nginx 1.28 through a small patch (`deploy/nginx`).
- Works with OpenSSL 3.5's own `X25519MLKEM768` key exchange: the provider leaves key exchange to OpenSSL's default implementation, so handshakes match browsers and peers that do not have the provider.

**Using ACE keys from other software**

- A PKCS#11 module (`libace_pkcs11`) for software that speaks PKCS#11 but not `ace://` URIs: OpenSSL's pkcs11-provider, `ssh-keygen` and pkcs11-tool are tested; p11-kit and Java are not yet.
- `ace-migrate` replaces the key files of an nginx fleet with ACE-derived keys: inventory with post-quantum and Chrome P-256 findings, a plan, and an apply step with ACME or self-signed certificates, TLSA records, verification and rollback.

**Isolating the root entropy**

- `aced` holds the root entropy and serves public keys, signatures, decapsulation and X25519 agreement over a Unix socket, under a default-deny policy that matches the caller's uid/gid and the exact key.
- `aced` reloads its policy on SIGHUP without a restart, keeping the current policy if the new one is invalid; writes a JSON-lines audit log of every request and policy change; and can require policies signed by an administrator's ML-DSA-65 key, with a serial that only grows. Nodes that share one artifact and one signed policy need no other coordination: their keys are derived, not synchronized.
- The same daemon runs in an AWS Nitro Enclave over vsock, with callers authenticated by ML-DSA-65 keys and the credential released by KMS only to the measured enclave image (tested with a vsock loopback and a mocked KMS, not yet on AWS).

**Credential sources**

- Passphrase, environment variable, file or file descriptor.
- TPM 2.0 with salted, encrypted sessions and optional PCR policy, so that after enrollment the credential never crosses the bus in clear.
- PKCS#11 HSM (AES-GCM with a non-extractable key) and AWS KMS, through `exec:` helpers.

**Hardware signing**

- `ace wrap-key` wraps a derived P-256 or Ed25519 private key for import into an HSM as a non-extractable key (PKCS#11 `CKM_RSA_AES_KEY_WRAP`), so that the HSM signs and a damaged device can be replaced from the offline artifact.

**Trust chain**

- `ace dns` publishes TLSA `3 1 1` records for standard DANE.
- A hash-only, quantum-resistant key anchor on top of DANE: a Merkle tree of future keys pinned once, inclusion proofs for rotations, and SLH-DSA-signed statements for revocations, out-of-tree authorizations and hand-overs, published as a statement bundle that clients walk from their pin. It protects clients after a first pin made while DNSSEC or the CA is still trustworthy.
- First pins through DNSSEC, or through a CA-issued, Certificate Transparency-logged certificate that names the anchor's label.
- Specified in the Internet-Draft [draft-acelabs-acegf-trust-chain](https://datatracker.ietf.org/doc/draft-acelabs-acegf-trust-chain/) (pending review; source in the `draft/` submodule), with the same names and encodings as the implementation.

**Clients**

- `ace anchor verify` on the command line, a C library (`libace_ffi`, with `examples/anchor-client`), a WebAssembly module for JavaScript, and a Firefox extension prototype.

**Merkle Tree Certificates**

- An ACE key can be certified by an MTC CA and served through the provider with OpenSSL's MTC branch; the MTC's names can bind the ACE anchor for a first pin.

**Testing**

- Unit and integration tests (`make test`), WebAssembly and extension tests (`make test-wasm`), TPM, PKCS#11 credential, KMS, enclave and hardening tests in containers (`make test-hardware`), and Docker tests of the trust chain end to end (`make test-e2e`), MTC (`make test-mtc`), the PKCS#11 module (`make test-pkcs11`) and fleet re-keying (`make test-migrate`). The code was reviewed in red-team/blue-team rounds, with a regression test for every fix.

## Why Not Private Key Files

**In the post-quantum migration, where algorithms change often and several sets of keys coexist, the cost of managing private keys grows linearly with the number of keys; ACE reduces it to a constant.** With private key files, every algorithm, every host and every key change is one more secret to generate, distribute, protect, back up and eventually destroy. With ACE, none is: one sealed artifact and its credential stay the only secret, however many keys, algorithms and key changes follow. (Certificates and DNS records are still one per key; what becomes constant is the secrets.)

| | Private key files | ACE |
|---|---|---|
| A new algorithm, or a classical and a post-quantum key side by side | New keys generated, distributed, backed up and inventoried on every host | The same root derives it: change `alg` in the URI |
| Routine key change (re-keying) | A new key file, a new backup entry, old copies to hunt down | Change `index` in the URI; no new secret |
| Number of secrets to protect and back up | Grows with hosts × algorithms × key changes | One 74-byte artifact and its credential |
| Where the private key lives | A file, which spreads to images, backups and laptops | In no key file: derived in memory when needed, and with `aced` only inside the agent process or an enclave. What rests on disk is the sealed artifact, the root encrypted under a credential that can sit in a TPM, HSM or KMS |
| Telling peers about future keys | Only by generating future keys in advance and storing them (as HPKP backup pins or pre-published TLSA records do); otherwise every change needs new trust | Future keys can be computed today without being stored, so the anchor commits to them once, and later key and algorithm changes need no new trust |

**Re-keying is not containment.** Changing `index` replaces the key in use, and a leaked derived key exposes only that key. It is not rotation in the compliance sense of limiting what a compromise of the root exposes: every index comes from the same root, so whoever obtains the root holds past and future keys alike. Containing a root compromise takes a new root, that is, a new identity. These documents say "key change" or "re-keying" for the former, and "rotating the credential" only for `ace rotate`, which re-wraps the root and changes no key.

What is not unique to ACE: automating key changes (inventory, issuance, configuration changes, rollback) works with key files too, and tools such as certbot, cert-manager or Vault PKI do it; `ace-migrate` does it as well. What ACE changes is what is left afterwards: no key files, and no new secret for any later change of key or algorithm. Existing keys do not become derived keys: keys that can change are replaced, keys that cannot are converted and keep their algorithms.

The trade-off is concentration: whoever obtains the root entropy holds every key at once, where a leaked key file exposes only that key. This is the same shape as an HSM or a cloud KMS, where a master key or the service itself guards every key: one root is the norm, not the exception. What differs is where the root lives and who controls it. ACE's root is a 74-byte artifact you hold: it runs offline, needs no device, vendor or cloud account, and recovers every key deterministically, byte for byte, from one offline backup. Protect it accordingly: keep it in `aced`, behind a TPM, HSM or KMS credential, or in an enclave, and use one identity per trust domain (see "Security Model").

## Comparison at a Glance

Two questions decide a post-quantum migration: where the keys come from and how they are kept, and who vouches for them to peers. **Bold** marks where ACE differs. Details of the other products, with sources, are in "Comparison with Similar Solutions" below; HSM support for post-quantum algorithms varies by vendor and firmware.

**Keys: how they are created, kept and changed**

| | Private key files | HSM | Cloud KMS | Vault Transit | SPIFFE/SPIRE | ACE PQC Toolkit |
|---|---|---|---|---|---|---|
| Secrets to protect and back up | One per key: grows with hosts × algorithms × key changes | Keys inside each device; backups per device or partition | Held by the provider | Vault storage and its unseal keys | CA keys and server data; short-lived workload keys | **One 74-byte artifact and its credential, constant** |
| Adding a post-quantum algorithm | New keys on every host | Firmware that has it, then new keys | New keys or key versions | New key versions (Enterprise) | Depends on CA and SVID support; ML-DSA SVIDs not yet | **Derived from the same root; no new secret** |
| Routine key change | New file, new backup, old copies to find | New key objects | New key versions | New key versions | **Automatic short-lived SVIDs** | **Change the index; no new secret** (does not contain a root compromise) |
| Private key at rest | A file, which spreads to images and backups | **Never leaves the device** | **Never leaves the service** | Encrypted in Vault's storage | On each workload | No key file: derived in memory, or only inside `aced` or an enclave; the root rests sealed in the artifact |
| Runtime dependency | None | The device | Every operation calls the cloud | Every operation calls Vault | The server, for issuance and renewal | **Local `aced`, or none with `ace://sa=`; a KMS only at start** |
| Recovery | Every backup of every key | Device backups or clones | The provider | Restore storage and unseal | Restore the server and CA | **The one artifact and its credential, offline** |
| Telling peers about future keys | Pre-generated keys only | Pre-generated keys only | Pre-generated keys only | Pre-generated keys only | Not applicable | **The hash-only anchor commits to them in advance, without storing them** |
| Physical tamper resistance | None | **Yes** | **For HSM-backed keys** | With HSM unseal | Depends on plugin | Not an HSM: the root sits in `aced`, unsealed through TPM, HSM or KMS, or in a Nitro enclave; derived P-256 and Ed25519 keys can be wrapped into an HSM |
| Use from TLS and other software | Everywhere | PKCS#11, engines, providers | API and vendor integrations | API | Workload API, SDKs, proxies | OpenSSL provider (`ace://` URIs), **PKCS#11 module**, nginx with a patch |
| Who may use a key | File permissions | PINs, partitions | **Cloud IAM** | **Central policies** | **Node and workload attestation** | `aced` policy: uid/gid, or ML-DSA caller keys over vsock; administrator-signed, reloaded without a restart |
| One compromise exposes | One key | One device's keys | What the IAM role reaches | What Vault holds | What the CA can issue | **Every key of the identity**: hence `aced`, enclaves, and one identity per trust domain |
| Cost and infrastructure | None | Hardware | Per-key and per-request fees | A Vault cluster; Enterprise for post-quantum | A server and agents | **Open source; one daemon, or the provider alone** |

**Trust: who vouches for a server's key**

| | WebPKI certificates | Standard DANE (TLSA) | Merkle Tree Certificates | ACE trust chain (DANE + anchor) |
|---|---|---|---|---|
| Who vouches | Any CA the client trusts | The zone, through DNSSEC | A CA, through a Merkle tree and cosigners | The owner: once through DNSSEC or a CA (first pin), then **through its own hash commitment** |
| New key or new algorithm | A new certificate from a CA | A new TLSA record, trusted only as far as DNSSEC is at that moment | A new issuance | **An inclusion proof to the pinned root: no new trust, no third party** |
| An attacker who can forge DNSSEC (e.g. with a quantum computer) | May pass domain validation that relies on DNS | **Accepted** | Not affected by DNS | **Refused by pinned clients** |
| Post-quantum status | Public CAs do not issue ML-DSA certificates yet; chains repeat large signatures | DNSSEC signatures are classical | Designed for post-quantum; a draft with experimental implementations | **SHA-256 commitments and SLH-DSA statements; ML-DSA keys** |
| Revocation | OCSP, CRLs, short lifetimes | Removing the record (TTL) | Short lifetimes | **Signed statements; pinned revocations are never lifted** |
| Public record of mistakes | **Certificate Transparency** | None | Transparency of the tree | **Certificate-bound first pins are in Certificate Transparency** |
| Clients today | **All browsers** | Mail servers and other DANE clients; not browsers | Experimental | ACE clients: CLI, C library, WebAssembly, Firefox prototype |

The cost of each advantage is stated where it applies: the root concentrates every key of an identity, the anchor protects only clients that have pinned it, and browsers still need a WebPKI certificate today, so the trust chain serves internal services and agents first.

## Use Cases

The trust chain consists of four segments: the DNS root, DNSSEC, the identity public key derived on the fly from the sealed artifact, and a session key created anew for each connection. The identity public key proves ownership of the domain name; the session key protects the confidentiality of a single connection.

**Systems where the operator controls both client and server.** Suitable for internal APIs, microservices and other processes that do not depend on a browser trust store. Both parties can validate DNSSEC. Use `ace init` to generate the artifact and `ace dns` to publish the fingerprint under the corresponding domain name. The peer verifies that the fingerprint in the DNSSEC record matches the public key presented on the connection. The server does not need to maintain a PEM private key, nor write a private key into the host image. In this scenario the trust chain is complete: name authority comes from DNS, identity is derived on the fly from the artifact, and the session key is created anew on every handshake.

**AI agents.** Suitable for automated agents that need to call external services or sign on behalf of users. Identity material must not be written into prompts, configuration files or container images. An agent should use a separate account and a different artifact and credential from those of the website. `domain` separates keys, not permissions: a process that obtains the artifact and credential can derive the key of any `domain` in it. The root entropy (REV) is held by `aced`; the agent can only request signatures according to policy and does not hold the artifact or credential. The peer verifies via the TLSA record published by `ace dns`. After a container is rebuilt, the identity can be recovered as long as the artifact and credential are still available. `examples/agent-service` is a complete, directly runnable example.

**Public-facing websites.** Browsers trust only CA certificates, so for a public site ACE changes where the certificate's key comes from (an `ace://` URI instead of a key file), not who vouches for it. The post-quantum protection browsers get today is the `X25519MLKEM768` key exchange, and that comes from OpenSSL 3.5 and Nginx, not from ACE: adding the group to the existing virtual host is enough ([manual](MANUAL.md#1-openssl-provider), part 1, step 6), the certificate stays unchanged, and current Chrome, Edge, Firefox and Safari negotiate it. If visitor traffic is terminated at a CDN, the visitor-side handshake happens at the CDN; the configuration on the origin protects the CDN-to-origin connection. Once CAs issue ML-DSA certificates, `ace issue --csr` produces the request for an ACE key.

**Public websites with DANE clients (later).** The trust chain works for any client that validates DNSSEC-signed TLSA records, but mainstream browsers do not validate DANE. For browser traffic it is therefore not a replacement for CA certificates today: a public site keeps its certificate, and the trust chain applies only to clients that implement it, such as mail servers, ACE's own clients and the Firefox extension prototype.

## Replacing the CA with the Trust Chain

This replaces the CA only for clients that validate DNSSEC themselves: internal services and agents whose clients you control, today. Browsers do not validate DANE, so public sites keep their CA certificates.

The trust chain is anchored at the DNS root: the client validates the DNSSEC-signed TLSA record, then verifies the identity signature the server produced with the sealed artifact.

**Advantages.** Any trusted CA in a browser trust store can, after completing its checks, issue a certificate for the domain name. The trust chain takes this authority back into the domain's own authoritative zone, which is connected to the DNS root through the registrar's DS record. A CA misissuance does not automatically become a usable identity for the domain.

Revocation and algorithm changes both take the form of updates to this domain's DNS record. After the old record is withdrawn, clients reject the old public key once the cached record expires per its TTL, without relying on OCSP or CRL. Connections already established are unaffected and must be closed by the server. An attacker able to replay an old response can still get it to pass validation until that response's DNSSEC signature expires, so the signature validity period should also be kept as short as possible. Changing the signature algorithm from Ed25519 to ML-DSA likewise requires only this record, besides the key URI and the `aced` policy, without waiting for CAs to support the algorithm and without redistributing private keys. While the artifact and passphrase remain available, the public key stays the same after a host change. Session keys are still created anew on every handshake, regardless of whether a CA is used.

**Costs.** This trust holds only if the client validates DNSSEC up to the root. If the client trusts a recursive resolver that does not perform validation, the resolver or an on-path attacker can replace the fingerprint. A CA certificate is path-validated locally on the client; when DNS is poisoned, the attacker still has to obtain a valid certificate for the domain. The trust chain replaces this precondition with the client performing DNSSEC validation itself.

DNSSEC operational failures directly affect identity. Wrong DS records, expired signatures, failed key rollovers, and compromise of the registrar or DNS hosting account all act on the identity itself. In WebPKI, controlling DNS is usually followed by the need to pass the CA's issuance checks; if that check is already DNS-01, this second control is equally weak.

Browsers that do not yet implement DANE validation, CDNs, enterprise man-in-the-middle proxies, and clients that only perform X.509 path validation do not accept this record. Public sites must still keep CA certificates for these clients. WebPKI can detect misissuance through Certificate Transparency logs; the trust chain has no equivalent public append-only log, and the authoritative zone must be monitored by the operator.

The signature algorithms DNSSEC currently uses are still classical. Replacing the CA with the trust chain does not remove the need for the trust anchor itself to migrate to quantum-resistant signatures; it only moves that migration from the CA system to DNSSEC key rollover. The quantum-resistant trust anchor below is meant to mitigate this.

**Performance.** The advantage appears in the transmission and verification of identity material, not in bulk data transfer. The application data path and the computation of the hybrid key exchange remain unchanged; the overhead of `X25519MLKEM768` is the same under both models. The cost of ML-DSA signing and verification is also the same.

Compared with a post-quantum certificate chain, the trust chain does not need to send intermediate CA certificates. An ML-DSA-65 public key is 1952 bytes and a signature is 3309 bytes, and a certificate chain repeats these fields at every level. The trust chain presents one self-signed certificate (the public key and its self-signature) and the `CertificateVerify` signature, with no intermediate certificates; the 32-byte fingerprint comes from the cached DNS record. Compared with today's ECDSA certificate chains, the ML-DSA identity itself is larger, and the trust chain does not thereby become smaller than an existing ECDSA handshake.

Both models use a single TLS 1.3 handshake. The DNS query for the identity record is done before connecting, can run in parallel with the address lookup, and is cached per TTL. It is not a second handshake. OCSP stapling in the CA path is also completed within the same handshake. Argon2id unsealing runs only once at process startup and does not enter the per-request path. In steady state, identity derivation is negligible relative to the handshake, and the data plane does not repeat derivation.

### Quantum-Resistant Trust Anchor (Experimental)

Once quantum computers can forge DNSSEC signatures, an attacker can publish their own TLSA record, and standard DANE will accept it. `ace anchor` adds, on top of standard DANE, an anchor that depends only on hash functions. The design is in [DANE_PQ_ANCHOR.md](DANE_PQ_ANCHOR.md); the operating steps are in part 2 of the [manual](MANUAL.md#2-trust-chain-dnssec-dane-and-the-quantum-resistant-anchor):

- **Pre-commitment:** ACE keys are deterministically derived from the root entropy (REV), so the public keys to be used in the future can be computed today. The anchor is an RFC 9162 Merkle tree whose leaves are the public keys for `--count` indexes (default 64) of each of ML-DSA-44/65/87, Ed25519 and P-256, plus one SLH-DSA-SHA2-128s public key used to sign statements. Only the 32-byte tree root and the leaf count are published in DNS.
- **Routine key changes:** Each key comes with a path to the tree root (about 300 bytes by default). The authenticity of the path comes from the hash and does not depend on DNSSEC.
- **Revocation, out-of-tree keys and anchor replacement:** Statements (about 8 KB) are signed by the SLH-DSA key. An out-of-tree key can use an algorithm that did not exist when the tree was built. The website publishes all statements in chronological order (the statement bundle), and the client applies them one by one starting from the anchor it has pinned, so a client that missed an anchor replacement can still catch up.
- **Revocation is irreversible:** The state the client keeps includes the sequence number and digest of accepted statements, and every revocation it has seen. Later statements must repeat these revocations, only the same statement is accepted for the same sequence number, and sequence numbers keep increasing after the anchor is replaced.
- **First pin:** Pin while DNSSEC is still trustworthy; or rely on a CA-issued certificate recorded in Certificate Transparency logs that contains both the server name and a name built from the anchor digest, `ka-<base32>.<server name>`.
- **Clients:** The `ace anchor verify` command line, the C interface `libace_ffi`, a WebAssembly module, and a Firefox extension prototype.

TLSA records are published as usual, so software that only supports standard DANE is unaffected; clients that support the anchor verify the path in addition to the DANE check. The `draft/` submodule is the corresponding Internet-Draft [draft-acelabs-acegf-trust-chain](https://datatracker.ietf.org/doc/draft-acelabs-acegf-trust-chain/) (ACE-GF Trust Chain, pending review). The draft and the implementation use the same names and encodings (`_ace-anchor`, `_ace-proof`, `ACE-ANCHOR-...`).

## Migrating with the Provider

OpenSSL 3.5 can already handle `X25519MLKEM768` and ML-DSA on its own. The ACE Provider is responsible for the source of the long-term signing key, so that this migration does not require adding a new static private key file.

With the Provider loaded, ephemeral key exchange is still done by the OpenSSL default implementation. The `default_properties = ?provider=default` setting in the configuration ensures that global algorithm selection does not switch to the static keys in the Provider, so it stays on the same `X25519MLKEM768` path as browsers and OpenSSL 3.5 clients without this Provider installed. When the peer verifies an ML-DSA or Ed25519 certificate it uses its own default implementation and does not need the ACE Provider installed.

Identity keys are derived on the fly from the sealed artifact by algorithm, domain and index. ML-DSA-65 and Ed25519 can come from the same artifact: the former for the quantum-resistant identity, the latter for certificates verifiable today. Changing the algorithm means updating the URI and the DNS fingerprint, without generating and distributing a separate private key for each algorithm. The Provider does not offer export of private keys, seeds or the REV. Certificate requests, certificate signing and TLS `CertificateVerify` are completed in-process. Nginx unseals once in the master process, workers inherit the result, and unsealing does not enter the per-handshake path.

Compared with generating an ML-DSA private key with `openssl genpkey` and writing it to disk, the certificates and signatures on the wire can be identical; the difference lies in how the key is stored. The former produces a new long-term private key file; the latter adds only a sealed artifact and a passphrase. Processes that link OpenSSL 3.5 and can read `ace://` URIs through `OSSL_STORE` (including Nginx 1.28 with the key-loading patch) sign this way. Programs that only accept PEM private keys keep using their existing key files, and their key exchange groups can still be enabled with the Nginx configuration in [manual](MANUAL.md#1-openssl-provider) part 1, step 6.

## Cryptographic Agility

**ACE can add new algorithms at any time without changing the identity's root.** The sealed artifact stores only the root entropy and is not bound to any algorithm. Each key is derived from the root entropy and (algorithm, domain, index), therefore:

- **Switching to an already supported algorithm**: Update the URI, the `aced` policy, the certificate and the DNS record. There is no need to generate or distribute new private key files, nor to update backups.
- **Adding a new algorithm**: Register the algorithm in the ACE-GF AlgID registry, add its identifier, output mapping and operations in `ace-core`, register it in the Provider if it is needed with OpenSSL, then upgrade the program. Existing artifacts need no conversion and can directly derive keys for the new algorithm; keys for existing algorithms stay unchanged.
- **Old and new algorithms side by side**: The two algorithms use independently derived keys, so they can be published together first, switched over gradually, and then the old algorithm retired; switching back is also possible when needed.
- **Signatures and key encapsulation share one root**: Currently supported are ML-DSA-44/65/87, ML-KEM-512/768/1024, Ed25519, X25519, P-256, and the `X25519MLKEM768` combination. `X25519MLKEM768` directly concatenates the two shared secrets and is only suitable for protocols that feed the full handshake transcript into key derivation, such as TLS 1.3; used alone as a general-purpose KEM, different ciphertexts may yield the same shared secret, which does not satisfy IND-CCA2.

Adding an algorithm requires releasing a new version; it cannot be done by changing configuration alone. Actually enabling it also requires that the communicating peer, the certificate and the protocol support the algorithm. Cryptographic agility also has the following boundaries:

- A root entropy leak affects the keys of all algorithms; switching algorithms cannot remedy it, and only replacing the identity can.
- Argon2id (with the ACE-GF Sealing Profiles), AES-256-GCM-SIV and HKDF-SHA256 are fixed by the ACE-GF artifact format and Derive. Changing the wrapping algorithm requires a new artifact format; a new derivation would use a new label alongside v1 (see "Derivation stability").

## Comparison with Similar Solutions

The following is based on official materials as of 2026-11-30; AWS KMS and Google Cloud KMS are used as examples of cloud KMS. These solutions do not solve exactly the same problems and can also be combined, for example with a KMS providing the unsealing credential for ACE.

| | ACE PQC Toolkit | SPIFFE/SPIRE | Vault Transit | Cloud KMS |
|---|---|---|---|---|
| **Primary purpose** | Multi-algorithm identity and local signing | Issuance and verification of workload identity | Centralized encryption and signing service | Cloud-hosted keys |
| **Deployment required** | Local `aced`; or the Provider alone | Server, plus an Agent on every workload node | Vault service | Nothing self-hosted; requires a cloud account and access permissions |
| **Runtime dependencies** | With a local credential, both startup and signing can be offline; with KMS, only startup depends on KMS | Issuing and renewing SVIDs requires the Server; issued SVIDs are usable within their validity period | Every operation calls Vault | Every operation calls the cloud API |
| **Source of multi-algorithm keys** | **All algorithms derived from the same root** | Workloads use issued SVIDs | Each key version stores its own key material | Keys or key versions are independent of each other |
| **Backup and recovery** | **One 74-byte artifact and its credential suffice to recover all keys offline** | Restore the Server's data and CA keys | Restore Vault's storage and unsealing capability | Managed by the cloud provider |
| **Post-quantum signatures** | ML-DSA-44/65/87 | ML-DSA X.509-SVID is still on the backlog[^spire]; no such support appears in the 1.16.0 changelog | ML-DSA, SLH-DSA and hybrid signatures (Enterprise)[^vault] | AWS: ML-DSA-44/65/87[^aws]; Google: ML-DSA-44/65/87 and SLH-DSA-SHA2-128s[^gcp] |
| **Post-quantum KEM** | ML-KEM-512/768/1024, `X25519MLKEM768` | Depends on the TLS library used by the workload | ML-KEM not seen in the key type list reviewed | AWS: ML-KEM-512/768/1024; Google: ML-KEM-768/1024 and X-Wing |
| **Changing algorithms** | The same root can derive all supported algorithms, including both signatures and KEMs | Depends on the algorithms supported by the CA and SVID | From Enterprise 2.2, a new key version can change the algorithm, but its purpose must match the original type | An AWS key's key spec cannot be changed after creation; a new Google key version can change the algorithm within the same purpose |
| **TLS integration** | OpenSSL Provider and `ace://` URI, and a PKCS#11 module; Nginx 1.28 requires a patch | Workload API, SDK or proxy integration | Integration via API | Integration via API or vendor integrations |
| **Caller authentication and authorization** | Local uid/gid and exact-match policy; on vsock, authentication with the caller's ML-DSA-65 key; no node or workload attestation | **Built-in node attestation and workload attestation** | **Multiple authentication methods and centralized policy** | **Integrated with cloud IAM** |
| **Key protection** | Root entropy resides in `aced` memory, and `aced` can run in a Nitro enclave; TPM, HSM and KMS protect the unsealing credential; P-256 and Ed25519 private keys can be imported into an HSM and signed by the HSM | Depends on the key manager plugin | Non-exportable by default; operations performed by Vault | **Operations performed by KMS; some algorithms can use an HSM**; Google's post-quantum algorithms currently offer only the software protection level |
| **Automatic rotation and centralized management** | `ace-migrate` re-keys nginx fleets; `aced` reloads signed policies on SIGHUP and writes a JSON audit log on each node; distribution and collection use your own tools, with no central server | **Automatic renewal of short-lived SVIDs, centralized management of registration entries** | **Key versions, rotation and centralized audit** | **Centralized management and audit; automatic rotation depends on key type** |

**Main advantages of ACE**

1. **Constant number of secrets**: one root derives signature and KEM keys of every algorithm; adding an algorithm or changing to a new key creates no new secret and no new backup.
2. **Offline, vendor-independent, deterministic recovery**: an HSM or KMS also guards every key with one root, but there the root is a device or a service. ACE's root is a 74-byte artifact you hold: no device, vendor or cloud account is needed to run, and one offline backup recovers every key, byte for byte.
3. **No per-key private key files**: keys are derived in memory, or used only through `aced` or an enclave; only the sealed root rests on disk.
4. **Future keys committed in advance**: the hash-only anchor lets pinned clients accept later keys and algorithms without new trust, even after DNSSEC can be forged.
5. **Works with existing software**: OpenSSL programs through `ace://` URIs (ML-DSA, Ed25519, P-256, and agent-held P-384 and RSA), PKCS#11 software through the module, nginx with a patch.
6. **Migration tooling**: `ace-migrate` re-keys nginx fleets with verification and rollback.
7. **Changing the credential does not affect identity**: switch between passphrase, TPM, HSM and KMS while certificates and DNS records stay unchanged.

**When other solutions are a better fit**

- **SPIFFE/SPIRE**: Automatic identity issuance across a large number of nodes, with node attestation and workload attestation required.
- **Vault Transit**: Centralized policy, key versions and audit are required.
- **Cloud KMS**: You want a managed service, or require private key operations to be performed in an HSM that supports the relevant algorithm.

Vault and Google Cloud KMS also support changing algorithms in a new key version, so **the ability to change algorithms is not unique to ACE**. What differs in ACE is that an existing root can directly derive keys for new algorithms, and signatures and KEMs are not restricted by key purpose. The corresponding cost is that a root entropy leak affects all keys at once.

[^spire]: [SPIRE Concepts](https://spiffe.io/docs/latest/spire-about/spire-concepts/), [post-quantum support issue #6975](https://github.com/spiffe/spire/issues/6975), [changelog](https://github.com/spiffe/spire/blob/main/CHANGELOG.md)
[^vault]: [Transit documentation](https://developer.hashicorp.com/vault/docs/secrets/transit), [Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit), [note on cryptographic agility](https://www.hashicorp.com/blog/modernize-pki-improve-crypto-agility-and-prepare-for-post-quantum-readiness)
[^aws]: [AWS KMS key spec](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html), [ML-DSA keys](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html)
[^gcp]: [Google Cloud KMS algorithms](https://docs.cloud.google.com/kms/docs/algorithms)

## Relation to ACE-GF

ACE-GF exists in two editions. The **blockchain wallet edition** makes engineering compromises so that wallets can use mnemonic phrases: one fixed Argon2id profile (64 MiB, t=3, p=1) and a 32-byte sealed artifact that carries no profile or version. The **general-purpose edition** is the normative specification, draft-acelabs-acegf-protocol. ACE PQC Toolkit implements the general-purpose edition: its artifacts, Sealing Profiles and Derive follow the draft and reproduce its test vectors, and its application Usage Domains (`tls-server`, `tls-client`, `key-anchor`) are registered in the draft. Artifacts of the two editions are not interchangeable, and the same root entropy gives different keys under them.

**Derivation stability.** Derive under the label `ACE-GF v1 derive`, together with the output mapping of every registered AlgID, is frozen: a root entropy, AlgID, Usage Domain and index give the same key in every version, which the draft's test vectors fix and this repository's tests check. Changes to the drafts that register new AlgIDs or Usage Domains add keys and never change existing ones. If the derivation itself ever had to change, it would use a new label, and v1 would stay supported; existing public keys, certificates, DNS records and anchors would stay valid, and moving to the new derivation would be a key rotation the operator chooses, not a side effect of an upgrade.

| Document | Covers |
|---|---|
| [draft-acelabs-acegf-protocol](https://datatracker.ietf.org/doc/draft-acelabs-acegf-protocol/) (pending review) | Sealed artifact, Sealing Profiles, Derive, AlgID and Usage Domain registries |
| [draft-acelabs-acegf-trust-chain](https://datatracker.ietf.org/doc/draft-acelabs-acegf-trust-chain/) (pending review; `draft/`) | The key commitment anchor: tree, records, statements, client processing |
| [DANE_PQ_ANCHOR.md](DANE_PQ_ANCHOR.md) | Design notes and security analysis of the anchor as implemented here |

## Security Model

- **What is protected:** derived private keys are never written to files; they are derived when needed from the root entropy in the sealed artifact. With `ace://agent=`, the root entropy lives only in `aced`, and callers can use only the keys and operations their policy names. In a Nitro Enclave, the design keeps the root entropy from the parent instance, including its root user (not yet verified on AWS).
- **What the root entropy covers:** every key of every algorithm, and the anchor's statement key, comes from one root. Whoever holds the artifact together with its credential, or the root entropy itself, holds the whole identity. Switching algorithms does not help after such a compromise; a new identity is needed.
- **Copies of old artifacts:** rotating the credential does not invalidate older copies of the artifact, which still open with the old credential. Destroy old copies and backups.
- **Callers of `aced`:** a caller that is allowed `sign` can sign any message with that key, not only TLS handshakes. A compromised caller can use its allowed keys until the policy is changed and reloaded, but cannot obtain the root entropy or other keys. `aced` does not protect against root on the same host; the enclave does, against the parent instance.
- **Trust chain:** standard DANE is as strong as DNSSEC. The anchor protects a client only after its first pin; an attacker who controls the name before the first pin, or who obtains a misissued certificate naming the anchor label, can make the client pin the attacker's anchor. Clients that never fetch a revocation statement keep accepting the revoked key. Ed25519 and P-256 leaves lose their protection once a quantum computer can derive private keys from public keys; revoke them before then.
- **Credential sources:** with `tpm2:`, the sealed object has no authorization value, so any process that can open the TPM device under the same PCR values can read the credential; restrict access to the `aced` account.

## Verification Status and Known Gaps

**Tested only against stand-ins**

- The Firefox extension is tested against mocked WebExtension APIs, not in a real Firefox.
- The Nitro Enclave deployment is tested with a vsock loopback and a mocked KMS, not on an AWS instance.
- HSMs are tested with SoftHSM, TPMs with swtpm, and AWS KMS with a stand-in program.
- The Paranoid profile (1 GiB) is started in the hardening tests but not exercised through a full seal and unseal; Mobile and Standard are covered by the ACE-GF vectors.

**Functional limits**

- P-384 and RSA keys are never derived; they are available only from an agent that holds them. The provider refuses RSA-PSS parameters other than those TLS 1.3 uses (MGF1 with the same hash, a salt as long as the digest) rather than signing differently, and RSA-PSS certificates are not produced (certificate signatures use PKCS#1 v1.5).
- The Firefox extension does not accept out-of-tree keys that only a statement authorizes; it blocks them. Chrome extensions cannot read certificates, so the same check is not possible there.
- Nginx needs a patch to open `ace://` URIs; other programs use the PKCS#11 module, and programs that accept only PEM private key files can use neither.
- `ace-migrate` handles nginx only, and has been tested against pebble and a local BIND, not a public CA or DNS provider.

**Operations**

- `aced` has no central server: each node reloads its policy on SIGHUP and writes its own audit file. Distributing the signed policy and collecting the audit files is left to existing tools (configuration management, a log shipper). The audit file is written by a background thread, and lines are dropped (with a log message) rather than slowing requests if the file cannot keep up.
- A policy's serial is checked against the policy in force, so a reload cannot go back to an older signed policy; after a restart, `aced` accepts any policy the administrator has signed. Remove superseded signed policies from the node.
- Callers are identified by uid/gid or by caller key, without node or workload attestation. Where that is needed, SPIFFE/SPIRE is the tool to pair with ACE (SPIRE attests workloads, `aced` keeps holding the keys); `aced` does not yet accept SPIFFE IDs in its policy.

**External dependencies**

- MTC depends on an unmerged OpenSSL feature branch and on drafts that are still changing. It is isolated: only `tests/mtc` and its example server use that branch, built in a container from pinned commits, while the provider, `aced`, the PKCS#11 module and nginx use released OpenSSL 3.5. A change to the branch or the drafts can break the MTC example, not the rest.
- Browsers do not check key anchors natively.

## Deployment Outcome

The two parts of a migration are separate and can be done in either order. Hybrid post-quantum key exchange is OpenSSL 3.5's and Nginx's: one configuration line ([manual](MANUAL.md#1-openssl-provider), part 1, step 6) enables it, with certificates and browser trust unchanged, and it can be checked and rolled back. ACE's part is the identity: moving server and agent keys from key files to one sealed root ([manual](MANUAL.md#1-openssl-provider), part 1, and [Isolating Root Entropy with aced](MANUAL.md#isolating-root-entropy-with-aced)), and, for clients you control, verifying them through DNSSEC and the anchor ([manual](MANUAL.md#2-trust-chain-dnssec-dane-and-the-quantum-resistant-anchor), part 2). Neither part interrupts service when done as described, on an existing OpenSSL 3.5 deployment.
