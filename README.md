# ACE PQC Toolkit

**Post-quantum keys from one sealed root, instead of one private key file per key.**

On December 3, 2026, the Chrome Security Team announced ([Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)) that as of March 15, 2027, Chrome intends to stop trusting CA keys that use ECDSA P-256. It strongly encourages site operators to move their own server keys away from P-256 and to adopt hybrid ML-KEM key agreement (`X25519MLKEM768`), and it says that full migration to post-quantum cryptography will require post-quantum authentication through [Merkle Tree Certificates](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) (MTCs), which Chrome is working with CAs to make available very early next year.

Key exchange is the easy part: OpenSSL 3.5 and Nginx already negotiate `X25519MLKEM768`, and ACE leaves it to them. The rest lands on server keys: replacement certificates, keys off P-256, and post-quantum keys for MTCs, side by side with classical ones on every host. That is where a migration multiplies private key files, and that is the part ACE PQC Toolkit covers:

- **Find what is affected.** `ace-migrate inventory` reports certificate chains with a P-256 CA key, P-256 server keys, and whether `X25519MLKEM768` is negotiated.
- **Take server keys out of key files.** ML-DSA, Ed25519, P-256, ML-KEM and X25519 keys are derived on demand from one 74-byte sealed artifact ([ACE-GF](https://datatracker.ietf.org/doc/draft-acelabs-acegf-protocol/), pending review) by algorithm, domain and index; P-384 and RSA keys held by an agent are served through the same `ace://` URIs. OpenSSL, Nginx and PKCS#11 software use them, and a key daemon (`aced`) keeps the root out of the processes that do.
- **Be ready for MTCs.** An ACE-derived ML-DSA key can already be certified by an MTC CA and served through OpenSSL's MTC branch, tested end to end with the IETF PLANTS demo CA.

However many keys, algorithms and key changes follow, the secrets to protect and back up stay one artifact and its credential. Deterministic derivation from one master secret is not new in itself (KDF hierarchies, HD wallets, HSM key derivation); what ACE adds is that idea made usable for post-quantum TLS and agent identities.

Feedback and bug reports are welcome: open an issue, or write to [contact@acechain.io](mailto:contact@acechain.io).

## Where It Fits Best: AI Agents and Internal Services

Where you control both ends, ACE closes the whole loop without a CA: each agent or service has its own sealed root held by `aced`, its keys are published as TLSA records in a DNSSEC-signed zone, peers verify them with DANE and mutual TLS, and a hash-only anchor keeps pinned peers safe even once DNSSEC signatures can be forged. No agent ever holds a private key file, and a rebuilt container recovers its identity from the artifact.

```sh
docker build -f examples/agent-service/Dockerfile -t ace-agent-service .
docker run --rm --network none ace-agent-service
```

The example issues identities for an agent and a service, completes DNSSEC, DANE and mutual TLS, rejects impersonation and tampered records, changes the agent's key, rotates its credential, and revokes it, failing if any step does not behave as expected.

For public websites, browsers still need a CA certificate; ACE then changes where that certificate's key comes from, not who vouches for it.

## Quick Start

Requires stable Rust, CMake, a C compiler and OpenSSL 3.5.

```sh
make && sudo make install PREFIX=/opt/ace        # ace, aced, the OpenSSL provider; writes /opt/ace/openssl.cnf
export PATH=/opt/ace/bin:$PATH OPENSSL_CONF=/opt/ace/openssl.cnf
read -rs ACE_PASSPHRASE && export ACE_PASSPHRASE
ace init -o /opt/ace/identity.sa                  # the sealed root: 74 bytes
ace inspect /opt/ace/identity.sa                  # public keys and ready-to-use URIs

URI='ace://sa=/opt/ace/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0'
openssl req -new -x509 -key "$URI" -subj "/CN=www.example.com" -days 365 -out server.crt
openssl s_server -accept 8443 -cert server.crt -key "$URI" -tls1_3 -www
ace dns /opt/ace/identity.sa -n www.example.com   # TLSA record for a DNSSEC-signed zone
```

Changing algorithm or key is a different `alg` or `index` in the URI: no key is generated, distributed or backed up. In production, Nginx (with a small patch) or any OpenSSL 3.5 program uses `ace://agent=` URIs, and only `aced` holds the root. The [manual](docs/MANUAL.md) covers Nginx, `aced`, TPM, HSM and KMS credentials, the trust chain and MTC.

## What Is Included

- **ACE-GF implementation:** sealed artifact (Argon2id, AES-256-GCM-SIV) and Derive, reproducing the draft's test vectors byte for byte. ML-DSA-44/65/87, Ed25519, P-256, ML-KEM-512/768/1024, X25519 from one root; `ace rotate` changes the credential without changing any key.
- **OpenSSL 3.5 provider:** `ace://` URIs for `openssl`, `ace issue` and Nginx 1.28; ECDSA and RSA signing for agent-held P-384 and RSA keys.
- **`aced`:** holds the root and serves signatures, decapsulation and agreement over a Unix socket or, in an AWS Nitro Enclave, over vsock; default-deny policy by uid/gid or ML-DSA caller key, reloaded on SIGHUP, optionally signed by an administrator, with a JSON audit log.
- **Credentials:** passphrase, file, TPM 2.0 (encrypted sessions, PCR policy), PKCS#11 HSM, AWS KMS.
- **PKCS#11 module** for software that speaks PKCS#11: pkcs11-provider, `ssh-keygen`, pkcs11-tool.
- **`ace-migrate`:** inventory with post-quantum and Chrome P-256 findings, a plan, and re-keying of nginx fleets with ACME, TLSA records, verification and rollback.
- **Trust chain:** TLSA records for DANE, and a hash-only key anchor (a Merkle tree of future keys, SLH-DSA-signed revocations) with a CLI, a C library, WebAssembly and a Firefox extension prototype; specified in [draft-acelabs-acegf-trust-chain](https://datatracker.ietf.org/doc/draft-acelabs-acegf-trust-chain/) (pending review).
- **MTC:** an ACE key certified by a Merkle Tree Certificate CA, on OpenSSL's MTC branch.

## What One Root Means

- **The number of secrets is constant.** With key files, secrets grow with hosts × algorithms × key changes; with ACE they stay one artifact and its credential.
- **Re-keying is not containment.** Changing `index` replaces the key in use, but every key comes from the same root: whoever obtains the root holds past and future keys alike, and containing that takes a new root, a new identity.
- **The root is concentrated, as with an HSM or KMS.** There, too, one master key or service guards every key. The difference is that ACE's root is an artifact you hold: it runs offline, needs no device, vendor or cloud account, and recovers every key, byte for byte, from one offline backup. Keep it in `aced`, behind a TPM, HSM or KMS credential, or in an enclave, and use one identity per trust domain.
- **Derived keys are stable.** Derive v1 is frozen: a root, algorithm, domain and index give the same key in every version, and a future derivation would use a new label alongside it.

The [design document](docs/WHITEPAPER.md) compares ACE with key files, HSMs, cloud KMS, Vault Transit, SPIFFE/SPIRE, WebPKI, DANE and MTC.

## Status

- The Firefox extension, Nitro Enclave, HSM, TPM and KMS paths are tested against stand-ins (mocked browser APIs, vsock loopback, SoftHSM, swtpm, a mocked KMS), not real ones.
- Mainstream browsers do not validate DANE; the trust chain serves clients that do, such as your own services and agents.
- MTC depends on an unmerged OpenSSL branch, isolated in its own tests.

The full list is in [Verification Status and Known Gaps](docs/WHITEPAPER.md#verification-status-and-known-gaps).

## Documentation

| Document | Contents |
|---|---|
| [docs/WHITEPAPER.md](docs/WHITEPAPER.md) | Design, comparison with other approaches, security model, known gaps |
| [docs/MANUAL.md](docs/MANUAL.md) | Building, the provider, Nginx, `aced`, credentials, the trust chain, MTC, PKCS#11, `ace-migrate`, enclaves |
| [docs/DANE_PQ_ANCHOR.md](docs/DANE_PQ_ANCHOR.md) | Design and security analysis of the key anchor |
| [draft-acelabs-acegf-protocol](https://datatracker.ietf.org/doc/draft-acelabs-acegf-protocol/) (pending review) | Sealed artifact, Derive, algorithm and domain registries |
| [draft-acelabs-acegf-trust-chain](https://datatracker.ietf.org/doc/draft-acelabs-acegf-trust-chain/) (pending review) | The key anchor: tree, records, statements, client processing |

## Migrating Existing Keys at Scale

Existing private keys cannot become ACE-derived keys: a key that can be changed is replaced, and a key that cannot is converted.

- **Fleet re-keying (open source, in this repository):** `ace-migrate` takes an inventory of keys and certificates with a post-quantum and Chrome P-256 readiness report, replaces nginx key files with ACE-derived keys, obtains certificates for them (ACME or self-signed, or a CSR for another CA), publishes DNS records, and verifies each server, rolling back a server that fails. See "Re-keying a Fleet with ace-migrate" in the [manual](docs/MANUAL.md#re-keying-a-fleet-with-ace-migrate).
- **Conversion of keys that cannot change (commercial, early access):** SSH host keys, code and package signing keys, PGP keys, internal CA keys and keys that peers have pinned. The public key stays the same, the private key no longer exists as a file, and it is used through the same agent protocol and policies as derived keys, so OpenSSL, nginx and PKCS#11 software reach it as they reach derived keys.
- **Batch conversion of wallet keys (commercial, early access):** for exchanges, custodians and wallet providers: BIP39 mnemonics and single secp256k1 or Ed25519 keys, converted so that every address stays the same, with per-account verification reports.

Converted keys keep their original algorithms, so conversion protects how a key is stored and used, not its resistance to quantum attacks.

For early access to the conversion tools, contact [contact@acechain.io](mailto:contact@acechain.io). **Do not send private keys, mnemonics, passphrases or sealed artifacts by email.**

## License

Copyright (c) 2025-2026 ACE-GF Labs

This project is licensed under the [Apache License 2.0](LICENSE). Subject to the terms of the license, it may be used, modified and distributed free of charge, including for commercial purposes. This license applies to all components, including the implementation of `ace dns` and the `_xid` record format.

The patch in `deploy/nginx` contains original Nginx code, which remains under [Nginx's BSD-2-Clause license](https://nginx.org/LICENSE). Third-party dependencies are subject to their respective licenses.

