# ACE PQC Toolkit: Manual

Building, using and operating ACE PQC Toolkit. The [README](../README.md) is the short overview; the [design document](WHITEPAPER.md) explains the design, the comparison with other approaches and the security model.

## Compatibility and Requirements

- **Formats follow drafts:** the artifact format and Derive v1 are frozen (see "Derivation stability" in the [design document](WHITEPAPER.md#relation-to-ace-gf)); the anchor's records and statements follow a draft that may still change.
- **Build requirements:** Rust (stable), CMake, a C compiler and OpenSSL 3.5 or later. The WebAssembly build needs the `wasm-bindgen` CLI of the pinned version and Node.js for its tests; the hardware, end-to-end and MTC tests need Docker.
- **Platforms:** built and tested on macOS and Linux (the hardware and end-to-end tests run in Linux containers). Windows is not tested. `aced` identifies callers with `SO_PEERCRED` on Linux and `getpeereid` on macOS.
- **Peers:** TLS peers need no ACE software. OpenSSL 3.5 peers verify ML-DSA and Ed25519 certificates and negotiate `X25519MLKEM768` with their own default provider. Current browsers negotiate `X25519MLKEM768` but accept only certificates that chain to their trust stores, so a public site keeps its CA certificate for them (see "Use Cases" in the [design document](WHITEPAPER.md#use-cases)).

## Repository Layout

| Path | Contents |
|---|---|
| `crates/ace-core` | ACE-GF sealed artifact and Derive, key operations, the agent protocol, credential sources, anchor tree building and statement signing; `examples/held_key_agent.rs` is a test agent that holds RSA and P-384 keys |
| `crates/ace-anchor` | The anchor verifier: no secrets, no OS services |
| `crates/ace-anchor-wasm` | The anchor verifier and certificate parser for JavaScript |
| `crates/ace-cli` | The `ace` command |
| `crates/aced` | The key daemon (Unix socket and vsock), and its server as a library: other agents plug in their own key source (`KeySource`) and keep the policy, peer checks and connection limits |
| `crates/ace-pkcs11` | The PKCS#11 module (`libace_pkcs11`) |
| `crates/ace-migrate` | The fleet re-keying tool for nginx |
| `crates/ace-ffi` | The C ABI (`include/ace.h`), used by the provider and native clients |
| `providers/openssl` | The OpenSSL 3.5 provider |
| `deploy/` | Docker image, Nginx patch and configuration, OpenSSL configuration, `aced` policy, systemd units, credential helpers, Nitro Enclave packaging |
| `examples/` | An AI agent calling an internal service over DANE and mutual TLS; a native anchor client in C |
| `extensions/firefox` | The Firefox extension prototype |
| `tests/` | Integration, hardware, end-to-end (trust chain), MTC, PKCS#11 and re-keying tests |
| `draft/` | The draft-acelabs-acegf-trust-chain Internet-Draft (submodule) |

## Usage Guide

This section has four parts: building, the OpenSSL Provider, the trust chain (DNSSEC, DANE and the quantum-resistant anchor), and Merkle Tree Certificates (MTC). Each part ends with the automated tests that cover it. Replace `www.example.com` in the examples with your actual domain name.

### 0. Build, Install and Test

Dependencies: stable Rust, CMake, a C compiler, OpenSSL 3.5 or later. The Makefile automatically finds OpenSSL 3.5 from Homebrew; for other locations, specify it with `OPENSSL_PREFIX`.

```sh
make OPENSSL_PREFIX=/usr/local            # build ace, aced, libace_ffi and the Provider
sudo make install PREFIX=/opt/ace         # copy what make built to /opt/ace and generate /opt/ace/openssl.cnf
export PATH=/opt/ace/bin:$PATH
```

| Command | Contents | Environment |
|---|---|---|
| `make test` | Unit tests; OpenSSL command line and Provider; `aced`; attack and defense of the anchor in real TLS handshakes, and the C interface | Local |
| `make test-wasm` | WebAssembly module; background script of the Firefox extension (with mocked browser APIs) | Local, requires Node |
| `make test-e2e` | Full trust chain flow: Nginx + Provider + `aced`, BIND signed zone, DANE, anchor, an attacker forging DNSSEC, revocation | Docker |
| `make test-mtc` | Full MTC flow: OpenSSL MTC branch, PLANTS demo CA, issuance and handshake with an ACE key | Docker |
| `make test-migrate` | Fleet re-keying: inventory, plan, ACME (pebble) and self-signed issuance, nginx rollback, TLSA through nsupdate (BIND) | Docker |
| `make test-pkcs11` | The PKCS#11 module with pkcs11-tool, `ssh-keygen -D` and OpenSSL's pkcs11-provider | Docker |
| `make test-hardware` | TPM, HSM and Nitro enclave tests | Docker (`--privileged`) |

### 1. OpenSSL Provider

The Provider lets OpenSSL 3.5 and programs linked against it use keys derived from the sealed artifact directly. A program opens an `ace://` URI through `OSSL_STORE` to obtain a key handle; signing, decapsulation and key agreement are done inside the Provider, and the private key is not written to a file. Ephemeral key exchange is still done by the OpenSSL default implementation.

**Step 1: Configure OpenSSL.** The `/opt/ace/openssl.cnf` generated by `make install` (template: `deploy/openssl/openssl_ace.cnf`) loads both the default Provider and the ACE Provider:

```ini
[provider_sect]
default = default_sect
ace = ace_sect
[ace_sect]
activate = 1
module = /opt/ace/lib/ace_provider.so          # .dylib on macOS
[algorithm_sect]
default_properties = "?provider=default"     # general algorithms still select the default implementation
[system_default_sect]
Groups = X25519MLKEM768:X25519:prime256v1    # prefer hybrid key exchange
```

```sh
export OPENSSL_CONF=/opt/ace/openssl.cnf
openssl list -providers                       # should list ACE PQC Toolkit Provider
```

`default_properties = ?provider=default` must not be omitted: it ensures that only keys opened via an `ace://` URI use the ACE Provider, and that all other operations stay consistent with peers that do not have the Provider installed.

**Step 2: Generate the sealed artifact.** The passphrase is injected through an environment variable, not passed as a command-line argument.

```sh
read -rs ACE_PASSPHRASE && export ACE_PASSPHRASE
ace init -o /opt/ace/identity.sa              # --profile mobile|standard|paranoid, default standard
ace inspect /opt/ace/identity.sa              # public keys, fingerprints and ready-to-use URIs
```

`identity.sa` is an ACE-GF sealed artifact (draft-acelabs-acegf-protocol): 74 bytes, the REV encrypted with AES-256-GCM-SIV under a key that Argon2id derives from the credential with one of the ACE-GF Sealing Profiles (mobile 64 MiB, standard 256 MiB, paranoid 1 GiB). The credential is UTF-8 text and is NFKC-normalized, so the same visible passphrase opens the artifact on every platform. `identity.sa` contains no plaintext private key. If the target file already exists, `ace init` reports an error and does not overwrite the existing identity. The credential can also come from a file, TPM, HSM or KMS; see "Providing the Credential with TPM, HSM or KMS" below.

**Step 3: Determine the key URI.**

```text
ace://sa=/opt/ace/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0
ace://agent=/run/ace/aced.sock?id=default&alg=ML-DSA-65&domain=tls-server&index=0
ace://agent=vsock:16:5000?id=default&key=/etc/ace/nginx.key&alg=ML-DSA-65&domain=tls-server&index=0
```

- `sa=`: the process unseals the artifact itself, and the root entropy resides in that process's memory. `agent=`: the root entropy is only in `aced`; see "Isolating Root Entropy with aced".
- `alg`: for signing, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `Ed25519`; `P-256` (ECDSA); for key encapsulation and agreement, `ML-KEM-512/768/1024`, `X25519`, `X25519MLKEM768`. `P-384` and `RSA` are accepted in `ace://agent=` URIs and served only by agents that hold such keys.
- `domain` and `index`: different keys within the same artifact, derived with ACE-GF Derive. `domain` is a registered ACE-GF Usage Domain: `tls-server` (TLS server keys, the default), `tls-client` (TLS client keys, for example of agents), `signing`, `authentication` and `key-anchor` for signature algorithms; `encryption` and `key-wrapping` for key encapsulation and agreement. Other names and combinations are refused; a key encapsulation or agreement key must therefore name `domain=encryption` or `domain=key-wrapping`, as `tls-server` is the default. `index` is below 2^32. As long as algorithm, domain and index stay the same, the public key stays the same.
- The URI must start with `ace://`. The old form `ace:` without `//` is no longer supported: OpenSSL first treats it as a file name in the current directory, so anyone who can write to that directory can drop in a file of the same name to substitute the key, and the Provider has no way to intercept it.

**Step 4: Use it on the OpenSSL command line.** Any command that accepts `-key`/`-inkey` can use the URI:

```sh
URI='ace://sa=/opt/ace/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0'
openssl pkey -in "$URI" -pubout -out server.pub                        # public key
openssl req -new -x509 -key "$URI" -subj "/CN=www.example.com" -days 365 -out server.crt
openssl req -new -key "$URI" -subj "/CN=www.example.com" -out server.csr
openssl pkeyutl -sign -inkey "$URI" -rawin -in msg -out msg.sig
openssl s_server -accept 8443 -cert server.crt -key "$URI" -tls1_3 -www
```

`ace issue` wraps generation of certificates and certificate requests and prints the corresponding Nginx configuration lines; it requires `OPENSSL` and `ACE_PROVIDER` to point to OpenSSL 3.5 and the Provider:

```sh
export OPENSSL=/usr/local/bin/openssl ACE_PROVIDER=/opt/ace/lib/ace_provider.so   # .dylib on macOS
ace issue /opt/ace/identity.sa -n www.example.com -o server.crt              # self-signed certificate
ace issue /opt/ace/identity.sa -n www.example.com --csr -o server.csr        # certificate request for a CA
ace issue /opt/ace/identity.sa -n www.example.com -a Ed25519 -o ed.crt       # other algorithms
```

`--san` can be repeated to add additional names to the certificate, for example the anchor label (part 2, step 3). `--san`, and `-n` when `--san` is given, accept only host names; `-n` alone must not contain `/`, `+`, `\` or control characters. Such characters are rejected so as not to alter the OpenSSL configuration.

**Step 5: Use it in Nginx.** Nginx 1.28 reads `ssl_certificate_key` only as a file or `engine:`, and needs `deploy/nginx/ngx_event_openssl_cache.c.patch` to open URIs through `OSSL_STORE`. The build is the same as in `deploy/docker/Dockerfile`:

```sh
curl -fsSLO https://nginx.org/download/nginx-1.28.3.tar.gz && tar xzf nginx-1.28.3.tar.gz && cd nginx-1.28.3
patch -p1 < /path/to/ace-pqc-toolkit/deploy/nginx/ngx_event_openssl_cache.c.patch
./configure --prefix=/opt/ace/nginx --with-http_ssl_module \
    --with-cc-opt=-I/usr/local/include --with-ld-opt="-L/usr/local/lib -Wl,-rpath,/opt/ace/lib"
make && sudo make install
```

```nginx
server {
    listen 443 ssl;
    server_name www.example.com;
    ssl_certificate     /etc/nginx/www.example.com.crt;
    ssl_certificate_key "ace://sa=/opt/ace/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0";
    ssl_protocols TLSv1.3;
    ssl_conf_command Groups X25519MLKEM768:X25519:prime256v1;
}
```

Set `OPENSSL_CONF` and the credential (`ACE_PASSPHRASE`, or `ACE_CRED_SOURCE=file:...`) when starting Nginx. The master process unseals once, workers inherit the result, and unsealing does not enter the per-handshake path. Do not use `tpm2:` and `exec:` credentials with an Nginx that loads `ace://sa=` directly; use `aced` instead. `deploy/docker` is a directly runnable image:

```sh
docker build -f deploy/docker/Dockerfile -t ace-pqc-toolkit-nginx .
docker run --rm -e ACE_PASSPHRASE='passphrase' -p 8443:8443 -p 8444:8444 ace-pqc-toolkit-nginx
```

**Step 6: Enable only the hybrid key exchange (OpenSSL 3.5 and Nginx alone; no ACE needed).** If you do not use an ACE identity and only want to immediately reduce the "record now, decrypt later" risk, add the key exchange group to your existing Nginx (linked against OpenSSL 3.5):

```sh
nginx -V 2>&1 | grep -E 'OpenSSL|LibreSSL'
printf '%s\n' 'ssl_conf_command Groups X25519MLKEM768:X25519:prime256v1;' | sudo tee /etc/nginx/conf.d/pq-groups.conf
sudo nginx -t && sudo nginx -s reload
openssl s_client -connect www.example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null
```

The `http` configuration block must contain `include /etc/nginx/conf.d/*.conf;`. It is done when the output shows both `TLSv1.3` and `X25519MLKEM768`. If `nginx -t` fails, delete `pq-groups.conf` and reload to roll back.

**Step 7: Move the root entropy out of the web process.** For production deployments, switching to `aced` is recommended: Nginx holds only an `ace://agent=` URI, does not hold the artifact or credential, and can perform only the signatures the policy allows. See "Isolating Root Entropy with aced" below for the steps.

**Tests:** `tests/integration/test_openssl_cli.sh`, `test_aced.sh` (`make test`), and `tests/e2e/test_trust_chain.sh` (`make test-e2e`, which serves ML-DSA-65 certificates from a real Nginx via both `ace://sa=` and `ace://agent=`).

### 2. Trust Chain: DNSSEC, DANE and the Quantum-Resistant Anchor

The trust chain has three layers, which can be enabled one by one as needed:

1. **DANE**: Publish TLSA records in a DNSSEC-signed zone; the client checks the server's public key.
2. **Quantum-resistant anchor**: Additionally publish the anchor and proofs; once the client has pinned the anchor, forged DNSSEC cannot replace the server key.
3. **Certificate binding**: The certificate also contains the anchor label, so the first pin does not rely solely on DNSSEC.

**Step 1 (owner): Publish the TLSA record.**

```sh
ace dns /opt/ace/identity.sa -n www.example.com              # _443._tcp.www.example.com. IN TLSA 3 1 1 ...
ace dns /opt/ace/identity.sa -n www.example.com --port 8443 -a Ed25519
```

`-a`, `-d` and `-i` must match the server URI; the defaults are ML-DSA-65, `tls-server` and index 0. The output is a standard TLSA `3 1 1` record (RFC 6698, RFC 7671) containing the SHA-256 of the DER public key (SPKI), which can be written directly into the signed zone; it differs from the raw public key fingerprint printed by `ace inspect`. When changing keys, first publish both the old and new records, wait for the old record's TTL to expire, switch the service over, and then withdraw the old record. `--xid` outputs the original `_xid` record, whose parameter names are not registered in RFC 9460 and may be rejected by standard DNS software.

**Step 2 (client): DANE validation.** OpenSSL checks TLSA records but does not query or validate DNSSEC; the record must be validated by the client itself (for example, `delv` printing `fully validated`) or come from a trusted validating resolver:

```sh
delv _443._tcp.www.example.com TLSA                            # output must contain "; fully validated"
openssl s_client -connect www.example.com:443 -servername www.example.com \
    -dane_tlsa_domain www.example.com -dane_tlsa_rrdata "3 1 1 <fingerprint>" -verify_return_error </dev/null
```

By default OpenSSL still checks the host name in the certificate; RFC 7671 specifies that DANE-EE does not check the host name, so add `-dane_ee_no_namechecks` when needed.

**Step 3 (owner): Publish the anchor and proof.**

```sh
ace anchor record /opt/ace/identity.sa -n www.example.com     # _ace-anchor.www.example.com TXT
ace anchor proof  /opt/ace/identity.sa -n www.example.com -a ML-DSA-65 -i 0   # _ace-proof.www.example.com TXT
ace anchor label  /opt/ace/identity.sa -n www.example.com     # ka-<base32>.www.example.com
```

The `-d` (default `tls-server`) and `--count` (default 64) of the three commands must match; changing either yields a different anchor. The TXT records output can be written directly into the zone; long records are already split into 255-byte segments.

When the first pin should be done via a certificate, put both the server name and the anchor label into the certificate request and have it issued by a public CA; the CA validates control of both names and records the certificate in the transparency logs:

```sh
ace issue /opt/ace/identity.sa -n www.example.com \
    --san "$(ace anchor label /opt/ace/identity.sa -n www.example.com)" --csr -o www.csr
```

**Step 4 (client): First pin.** The client extracts the public key (DER SPKI) from the server certificate and stores the pin result in a pin file:

```sh
openssl s_client -connect www.example.com:443 </dev/null 2>/dev/null |
    openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER -out server.spki
# Method 1: the anchor record is validated via DNSSEC
ace anchor verify --anchor "$ANCHOR_RECORD" --state www.pin --proof "$PROOF_RECORD" --spki server.spki
# Method 2: the anchor is bound by a CA certificate; --san lists all DNS names in the certificate
ace anchor verify --anchor "$ANCHOR_RECORD" --state www.pin --server-name www.example.com \
    --san www.example.com --san ka-....www.example.com --proof "$PROOF_RECORD" --spki server.spki
```

Method 2 requires the certificate to contain both the server name (which may be a wildcard) and the exact anchor label; the certificate must pass the client's normal certificate validation, and a certificate the user forcibly accepted cannot be used for pinning.

**Step 5 (client): Routine verification.** After pinning, only the pin file is needed; the anchor record no longer plays a role, and a forged anchor record cannot replace the pinned anchor:

```sh
ace anchor verify --state www.pin --proof "$PROOF_RECORD" --spki server.spki \
    --statement statement.bundle      # statement bundle, optional
```

**Step 6 (owner): Key changes, revocation and anchor replacement.** Switching to an index already in the tree needs no statement; just publish the new TLSA record and proof. Revocation, authorizing out-of-tree keys and replacing the anchor require statements; sequence numbers must increase, and `--previous` takes the previous statement and carries over its revocations:

```sh
# Switch to index 1 and revoke index 0 (ALG:MIN revokes every index below MIN)
ace anchor sign identity.sa --seq 1 --revoke ML-DSA-65:1 -o 1.stmt
# Authorize an out-of-tree key (for example, a new algorithm not yet in the tree)
ace anchor sign identity.sa --seq 2 --previous 1.stmt --authorize "FN-DSA-512:0:$PUBLIC_HEX" -o 2.stmt
# Replace the anchor (for example, to increase --count); statement sequence numbers under the new anchor keep increasing
ace anchor sign identity.sa --seq 3 --previous 2.stmt --next "$(ace anchor record identity.sa -n www.example.com --count 128)" -o 3.stmt
ace anchor sign identity.sa --count 128 --seq 4 --previous 3.stmt --revoke P-256:1 -o 4.stmt
# Concatenate in chronological order into the statement bundle, published at https://www.example.com/.well-known/ace-anchor/statement
cat 1.stmt 2.stmt 3.stmt 4.stmt > statement.bundle
```

The statement bundle starts from the earliest anchor any client may have pinned. The client skips statements that do not belong to its current anchor and statements older than the sequence number it has already accepted, and applies the remaining statements one by one; a rejected statement fails the whole verification. Out-of-tree keys have no proof record; the client specifies them with `-a ALG -d DOMAIN -i INDEX --public HEX`.

**Step 7: Integrate into applications.** The verification logic is in the standalone `crates/ace-anchor`, which needs no root entropy and does not depend on operating system services:

- **C/C++:** `ace_anchor_verify` and `ace_anchor_bound` in `libace_ffi` (`crates/ace-ffi/include/ace.h`). `examples/anchor-client/anchor_client.c` is a complete example: `anchor_client PIN_FILE ANCHOR_RECORD|- PROOF_RECORD PUBLIC_KEY_HEX [STATEMENT_BUNDLE]`.
- **JavaScript:** `make wasm` produces `target/wasm/node` (Node) and `extensions/firefox/wasm` (browser). It exports `certificate_key(der)` (extracts the algorithm, public key and DNS names from a certificate), `bound(anchor, server_name, names)` and `verify(pin, anchor, proofs, alg, domain, index, public_key, statement)` (all proof records in one call), the latter returning whether it is accepted, the reason, and the state to store, which for a held pin is returned also when the key is refused, as it may carry a revocation. A `wasm-bindgen` command matching the version pinned in the crate is required (see the Makefile comments).
- **Firefox extension prototype (`extensions/firefox`):** The user enables checking site by site. For enabled sites, the extension checks all types of HTTPS and WebSocket requests and cancels plaintext HTTP requests; it queries the anchor and proof over DoH, fetches the statement bundle from `/.well-known/ace-anchor/statement`, and blocks when verification fails or the check errors. The first pin uses only certificates that Firefox itself trusts and that meet its Certificate Transparency policy; DNS lookups and statement fetches time out after 10 seconds. The state is written only by the background script, and checks for the same site run sequentially. To load it: run `make wasm`, then temporarily load `extensions/firefox/manifest.json` in `about:debugging`. Limitations: Firefox provides the certificate only after the response headers are received, by which time the request has already been sent, so the extension can only block the response; the domain names of sites with checking enabled are sent to the DoH server (the extension declares `browsingActivity`); Chrome extensions cannot obtain the certificate; keys outside the tree, authorized only by a statement, are not supported by the extension, which blocks them. It passes `web-ext lint`, and the background script is tested against mocked browser APIs; **it has not yet been tested in a real Firefox**.

**Limitations:**

- This design cannot defend against an attacker who already controlled DNS before the first pin, or who obtained a misissued certificate that also contains the anchor label; the latter case would appear in the transparency logs. The strength of the certificate method equals the CA's domain validation of the anchor label; using CAA records to restrict which CAs may issue is recommended.
- If the root entropy leaks, the anchor and all keys become invalid at once.
- Ed25519 and P-256 leaves no longer provide protection once quantum computers arrive, because the private keys can be computed from the committed public keys. At that point the classical algorithms should be revoked with statements such as `--revoke Ed25519:18446744073709551615`.
- A client that never obtains a given revocation statement will still accept the corresponding key; an attacker can withhold statements but cannot forge or roll them back.
- Pinning an anchor carries an HPKP-like risk (if the operator loses the recovery artifact, it can no longer authorize new keys). It is suitable for ACE's own clients, such as cross-organization agents, and should not be enabled by default in general-purpose clients such as browsers.

**Tests:** `tests/integration/test_anchor.sh` (`make test`) demonstrates in real TLS handshakes that a forged TLSA record passes standard DANE but not the anchor, and covers key changes, revocation, out-of-tree authorization, anchor replacement, the statement bundle, certificate binding and the C interface; `tests/integration/test_anchor_wasm.sh` (`make test-wasm`) covers the WebAssembly module and the extension; `tests/e2e/test_trust_chain.sh` (`make test-e2e`) runs the full flow in Docker with a BIND signed zone, `delv` validation, a real Nginx and `aced`, and simulates an attacker able to sign the zone.

### 3. Merkle Tree Certificates (MTC)

**Concept.** In MTC (IETF PLANTS working group draft `draft-ietf-plants-merkle-tree-certs`), a CA writes a batch of certificate entries into a Merkle tree, and clients verify certificates using the tree roots (landmarks) published by the CA or cosigner signatures. Certificates no longer carry a post-quantum signature for every level, making them markedly smaller than post-quantum X.509 certificate chains. Clients use Trust Anchor Identifiers (`draft-ietf-tls-trust-anchor-ids`) to tell the server which MTC CAs they trust.

**Relationship to ACE.** MTC solves the size problem of CA certificates and still has the CA vouch for the domain name; the ACE anchor has the domain owner vouch for its own future keys, without each key change having to go through a CA. The two can be layered: the key in the MTC is an ACE-derived ML-DSA key used by the server via the Provider; when the MTC also contains the anchor label, it can serve as the certificate for the anchor's first pin.

**Ecosystem status (2026-12).** The draft is at version -06. OpenSSL implements MTC -06 and Trust Anchor IDs -06 on the `feature/merkle-tree-certificates` branch, not yet in a release; mainstream browsers have not enabled it by default; the PLANTS working group provides a demo CA (`mtc-demo`). The following steps are based on these implementations; `tests/mtc/Dockerfile` pins the commits used.

**Step 1: Obtain the ACE public key.**

```sh
URI='ace://sa=/opt/ace/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0'
openssl pkey -in "$URI" -pubout -outform DER | base64 | tr -d '\n' > spki.b64
ace anchor label /opt/ace/identity.sa -n www.example.com   # when binding the anchor; -d and --count as in part 2
```

**Step 2: Issuance by the MTC CA.** Submit the public key and domain name to the CA. With the demo CA, add an entry to `Entries` in the configuration (`PublicKey` is the SPKI from the previous step, `DNSNames` are the server name and the anchor label), then issue:

```sh
mtc-demo generate -config mtc.json -out ca      # outputs ca/ca_cert.pem and ca/cert_<entry>_<serial>.pem
openssl x509 -in ca/cert_4_0.pem -noout -pubkey  # check: should match the ACE public key
```

**Step 3: Serve the MTC from the server.** The OpenSSL MTC branch carries MTC in `SSL_CREDENTIAL`: `SSL_parse_certificates_with_properties` reads the MTC and pairs it by public key with the private key, and `SSL_CTX_add1_credential` adds it to the context. `s_server -tai_keys` accepts only PEM private keys and cannot use `ace://` URIs, so `tests/mtc/mtc_server.c` provides a server example of about 100 lines: the private key is opened from an `ace://` URI through `OSSL_STORE`, the MTC is added as a credential, and an ordinary certificate is configured in addition for clients that do not support MTC.

```sh
openssl req -new -x509 -key "$URI" -subj "/CN=www.example.com" -days 365 -out fallback.pem
# Arguments: port, private key URI, MTC, ordinary certificate, number of connections to handle
mtc_server 8443 "$URI" ca/cert_4_0.pem fallback.pem 1000
```

**Step 4: Client verification.**

```sh
openssl s_client -connect www.example.com:8443 -tls1_3 -mtc_cas ca/ca_cert.pem -verify_return_error </dev/null
```

`Verify return code: 0 (ok)` indicates that the MTC was verified against the trusted CA, and the `CertificateVerify` in the handshake was signed with ML-DSA-65 by the ACE key. Clients that do not trust this MTC CA see only the ordinary certificate.

**Step 5: Pin the anchor with the MTC.** When the DNS names in the MTC contain both the server name and the anchor label, this is the same as method 2 in part 2, step 4:

```sh
ace anchor verify --anchor "$ANCHOR_RECORD" --state www.pin --server-name www.example.com \
    --san www.example.com --san ka-....www.example.com --proof "$PROOF_RECORD" --public "$PUBLIC_HEX"
```

**Tests:** `tests/mtc/test_mtc.sh` (`make test-mtc`) builds the OpenSSL MTC branch and the PLANTS demo CA in Docker and verifies in turn: the MTC is issued for exactly the ACE public key; a server holding the key via the Provider completes an MTC handshake; clients that do not trust, or trust a different, MTC CA are rejected; keys of other identities cannot use this MTC; and names in the MTC can bind the ACE anchor and cannot bind other anchors.

## Operations

### Rotating the Credential

`ace rotate` re-wraps the same root entropy. All public keys, certificates and DNS records stay unchanged, so you can change the passphrase when personnel change, move to a stronger Sealing Profile, or move from a passphrase to TPM or KMS.

```sh
read -rs ACE_PASSPHRASE && export ACE_PASSPHRASE              # current passphrase
read -rs ACE_PASSPHRASE_NEW && export ACE_PASSPHRASE_NEW      # new passphrase
ace rotate /opt/ace/identity.sa /opt/ace/identity.new.sa
ACE_PASSPHRASE="$ACE_PASSPHRASE_NEW" ace inspect /opt/ace/identity.new.sa
mv /opt/ace/identity.new.sa /opt/ace/identity.sa
unset ACE_PASSPHRASE ACE_PASSPHRASE_NEW
```

Use `inspect` to confirm that the new credential works and the fingerprints are unchanged before replacing the original file. If the artifact is read by a service account such as `aced`, set the new file's owner and permissions to match the original before replacing it. Input and output may also be the same path: in that case the write is atomic and preserves the original file's owner and permissions, but before running it you must make sure the new credential can be obtained again. When the output is a different path, the target file must not already exist. The output path cannot be a symbolic link. If you are told the file was replaced but the directory sync failed, **the new credential is already in effect and must be kept**. The artifact and its directory should be owned by root; the service account needs only read permission. The new credential can also be specified with `ACE_CRED_SOURCE_NEW`, in the same format as `ACE_CRED_SOURCE`. When `--profile` is not specified, the artifact keeps its profile. The `auth_index` is kept.

A running `aced` is unaffected, but its credential must be updated before its next restart.

**Rotating the credential is not revocation.** Copies of the old artifact can still be opened with the old credential and yield the same identity, so old copies and backups must also be destroyed. If the old artifact and old credential may both have leaked, create a new identity and replace the certificates and DNS records.

### Providing the Credential with TPM, HSM or KMS

| `ACE_CRED_SOURCE` | Credential source |
|---|---|
| `env:NAME`, `file:PATH`, `fd:N` | Environment variable, file, file descriptor |
| `tpm2:HANDLE,SALT,NAME[,pcr:SEL]` | Reads the object `HANDLE` sealed in the TPM through a salted, encrypted session. `SALT` is the persistent salting key, and `NAME` is the file (absolute path) holding that key's name, saved at enrollment. `pcr:` is optional and specifies a PCR policy, for example `pcr:sha256:7`. Requires tpm2-tools 5 |
| `exec:/PROGRAM` | Standard output of the specified program; must be an absolute path, not run through a shell, no arguments passed |

`tpm2:` and `exec:` are for `ace` and `aced`. Do not use them in an Nginx that loads `ace://sa=` directly: the Nginx master reaps child processes itself, which may cause reading the credential to fail.

TPM, HSM and KMS protect the unsealing credential; they do not perform ACE's signing. After unsealing, the root entropy still resides in `aced`'s memory. When signing by hardware is required, see "Importing Derived Private Keys into an HSM" below.

**TPM.** The bus between a discrete TPM chip and the CPU can be physically probed. Each `tpm2:` read establishes a session salted with `SALT` and with response encryption enabled, so the credential crosses the bus as ciphertext. Before establishing the session, `tpm2_startauthsession` checks that the name of `SALT` matches the `NAME` file, so a device on the bus cannot impersonate that key. The sealed object cannot have a password, because password authorization would cross the bus in plaintext.

Seal a random credential in the TPM, bound to the current PCR 7:

```sh
umask 077
# Salting key: an ECC primary key under the owner hierarchy, persisted at 0x81000001, with its name saved
tpm2_createprimary -C o -G ecc -c srk.ctx
tpm2_evictcontrol -C o -c srk.ctx 0x81000001
tpm2_readpublic -c 0x81000001 -n /etc/ace/srk.name
# Random credential, bound to PCR 7, persisted at 0x81000002
openssl rand -hex 32 > credential
tpm2_startauthsession -S session.ctx
tpm2_policypcr -S session.ctx -l sha256:7 -L pcr.policy
tpm2_flushcontext session.ctx
tpm2_create -C 0x81000001 -L pcr.policy -a "fixedtpm|fixedparent" \
    -i credential -u sealed.pub -r sealed.priv
tpm2_load -C 0x81000001 -u sealed.pub -r sealed.priv -c sealed.ctx
tpm2_evictcontrol -C o -c sealed.ctx 0x81000002

# Make the offline recovery artifact first, then switch to the TPM
source=tpm2:0x81000002,0x81000001,/etc/ace/srk.name,pcr:sha256:7
read -rs ACE_PASSPHRASE && export ACE_PASSPHRASE              # current passphrase
read -rs ACE_PASSPHRASE_NEW && export ACE_PASSPHRASE_NEW      # offline recovery passphrase
ace rotate identity.sa recovery.sa
ACE_PASSPHRASE="$ACE_PASSPHRASE_NEW" ace inspect recovery.sa
ACE_CRED_SOURCE_NEW=$source ace rotate identity.sa identity.sa
ACE_CRED_SOURCE=$source ace inspect identity.sa
unset ACE_PASSPHRASE ACE_PASSPHRASE_NEW
```

The enrollment process itself sends the credential and the name of `SALT` across the bus, so it must be performed at a trusted time and in a trusted environment. The sealed object has no password, so while PCR 7 is unchanged, any process that can open `/dev/tpmrm0` (for example, members of the `tss` group) can read the credential; only `aced`'s account should have this access. After confirming that both artifacts can be opened and their fingerprints match, destroy the temporary `credential` file and any artifact copies that can still be opened with the original passphrase. A change to the Secure Boot policy changes PCR 7 and causes the TPM to refuse unsealing; replacing the motherboard or TPM also makes the credential unusable. In that case, reconfigure using the offline recovery artifact. **Without an offline recovery artifact, the identity cannot be recovered.** `recovery.sa` and the recovery passphrase should be stored offline separately; together they are equivalent to the complete identity.

The earlier `tpm2:HANDLE[,AUTH]` form is no longer supported: it read the credential through an unencrypted session, so the credential crossed the bus in plaintext. `tests/hardware/test_tpm2.sh` uses swtpm to record all TPM commands and responses, confirming that the old form exposes the credential in plaintext and the current form does not.

**HSM (PKCS#11).** `deploy/credential/pkcs11.sh` uses a non-exportable AES-256 key in the HSM to decrypt the credential with AES-GCM, and requires OpenSC's `pkcs11-tool`. See the script comments for settings. The PIN is read from `ACE_PKCS11_PIN_FILE` and passed to `pkcs11-tool` via an environment variable, so it does not appear in process arguments.

```sh
# Generate a non-exportable AES key in the HSM (the PIN appears only in an environment variable)
ACE_PKCS11_PIN=$(cat /etc/ace/pkcs11.pin) pkcs11-tool --module "$ACE_PKCS11_MODULE" \
    --login --pin env:ACE_PKCS11_PIN --keygen --key-type AES:32 --id 01 --label ace-credential --sensitive
# Generate a random credential and write it encrypted to ACE_PKCS11_BLOB, without displaying the credential
/opt/ace/libexec/pkcs11.sh seal
ACE_CRED_SOURCE_NEW=exec:/opt/ace/libexec/pkcs11.sh ace rotate identity.sa identity.sa
```

As with the TPM, make the offline recovery artifact first. This script has been tested with SoftHSM and has not yet been tested on a real HSM.

**KMS.** `deploy/credential/aws-kms.sh` uses the AWS CLI to decrypt the credential; see the script comments for the required preparation. `ACE_KMS_KEY_ID` must be set to the ARN of the KMS key used to encrypt the credential; KMS rejects files encrypted under other keys. Other KMS or key management services can use a program of the same form. `aced` needs access to KMS at startup; signing after startup does not depend on KMS. Disabling the KMS key therefore only prevents later unsealing and does not stop a running `aced`; to stop signing immediately, `aced` must also be stopped. Likewise, make the offline recovery artifact first.

For systemd configuration, see `deploy/systemd/aced-tpm2.conf` and `deploy/systemd/aced-kms.conf`.

### Isolating Root Entropy with aced

With `ace://sa=`, the root entropy resides in the process that loads the Provider, for example Nginx's master and workers. With `ace://agent=`, the root entropy resides only in the `aced` process; business processes do not need the artifact or passphrase and can only request the operations the policy allows. `aced` provides public keys, signing, decapsulation and X25519 agreement, and does not offer export of the root entropy, seeds or private keys.

```sh
aced --sa /etc/ace/identity.sa --socket /run/ace/aced.sock --policy /etc/ace/policy.conf
```

Credential sources are the same as for `ace`. The Nginx private key configuration becomes:

```nginx
ssl_certificate_key "ace://agent=/run/ace/aced.sock?id=default&alg=ML-DSA-65&domain=tls-server&index=0";
```

`id` corresponds to `aced --id`, defaulting to `default`. As long as the algorithm, domain and index are unchanged, the public key is unchanged and existing certificates remain valid.

The policy denies by default. Each line allows one caller to use one key; all fields must match exactly, and wildcards are not supported:

```text
uid=0 ops=public alg=ML-DSA-65 domain=tls-server index=0
uid=33 ops=sign alg=ML-DSA-65 domain=tls-server index=0
```

At least one of `uid` and `gid` must be given; when both are given, both must match. `gid` is the calling process's primary group. The caller identity is provided by the kernel (`SO_PEERCRED` on Linux, `getpeereid` on macOS). The Nginx master reads the public key and the workers perform signing, so both lines above are usually needed. `ops` can be `public`, `sign` (which also covers signing a digest, as ECDSA and RSA keys do), `decapsulate`, `agree`. An `X25519MLKEM768` key is the ML-KEM-768 and X25519 keys at the same domain and index, so `decapsulate` on it also uses those two keys. The reverse holds too: `agree` on X25519, or `decapsulate` on ML-KEM-768, at that domain and index opens one half of every hybrid secret sent to it; do not grant them to a caller that must not read hybrid traffic. See `deploy/aced/policy.conf` for a complete example and `deploy/systemd/aced.service` for the systemd unit.

**Changing the policy without a restart.** After editing the policy, send `aced` SIGHUP (`systemctl reload aced`). The new policy is read and checked in full and then replaces the old one at once; requests already admitted finish under the old one. A policy that cannot be read, does not parse, does not fit the listener (uid/gid rules on a socket, `key=` rules on vsock) or, when signed, does not verify or does not carry a greater serial, is refused with a log line, and the current policy stays in force. Replace the file atomically (write a new file, then rename it), so that a reload never reads half of it.

**Audit log.** `--audit FILE` appends one JSON object per line (the file is created with mode 0600, never through a symlink): every request with its time, caller (uid and gid, or caller key), identity, operation, algorithm, domain, index, decision (`allow` or `deny`), result, and the SHA-256 of the request data (never the data itself); connections refused because the caller is not in the policy; and every policy change with its serial.

```json
{"alg":"ML-DSA-65","caller":{"gid":33,"uid":33},"data_sha256":"…","decision":"allow","domain":"tls-server","event":"request","id":"default","index":0,"op":"Sign","result":"ok","time":1796342400.12}
```

**Signed policies and many nodes.** With `--policy-signer`, `aced` accepts only a policy signed by the administrator's ML-DSA-65 key, in `POLICY.sig` beside the policy, and the policy must carry a line `serial=N`; a reload must carry a greater serial than the policy in force, so that while `aced` runs an older signed policy cannot be put back (after a restart any signed policy is accepted; see "Verification Status and Known Gaps" in the [design document](WHITEPAPER.md#verification-status-and-known-gaps)). The administrator's key is a caller key; it stays off the nodes:

```sh
ace agent-key -o admin.key                      # once, on the administrator's machine
ace policy signer admin.key > policy-signer.pub # copied to every node
ace policy sign admin.key policy.conf           # writes policy.conf.sig after each change
```

```sh
aced --sa /etc/ace/identity.sa --socket /run/ace/aced.sock --policy /etc/ace/policy.conf \
     --policy-signer /etc/ace/policy-signer.pub --audit /var/log/ace/audit.jsonl
```

To run many nodes, give each one the same artifact (or its own, for separate identities) and copy the signed `policy.conf` and `policy.conf.sig` to all of them, then reload. Nodes need no other coordination: every key is derived from the root entropy, so there is no key state to replicate, and every node serves the same public keys. Whoever can write the policy file on a node can no longer grant access by editing it; they can only withhold a newer signed policy or, for the next restart, put back an older one.

Deployments must meet the following conditions:

- `aced` uses a dedicated account, which business processes must not use. The artifact, passphrase and policy file must not be writable by business accounts, and the artifact and passphrase must not be readable by business accounts.
- The directory containing the socket must be writable only by the `aced` account and root, to prevent other accounts from impersonating `aced`.
- When used in a container, `aced` sees the mapped uid, and the policy must be written using that value.
- Authorization is per account. Processes under the same account have the same permissions; AI agents that need to be distinguished should use different accounts.
- `sign` allows signing arbitrary messages, not limited to TLS handshakes; for ECDSA and RSA keys it allows signing any digest, without the message.
- A `gid` rule matches every user that can switch to that group as primary group. In user namespaces, unmapped accounts all appear as uid 65534; do not use that value in the policy.
- After a business process is compromised, the attacker can still request signatures within the policy until the policy is changed and reloaded; but they cannot obtain the root entropy or use keys outside the policy. root is outside the scope of this isolation.

Each request uses one connection, with a request limit of 1 MiB and a 2-second limit on sending and receiving for one exchange; at most 64 connections are processed concurrently per uid, and one account cannot occupy another account's connections. While `aced` is stopped, new TLS handshakes fail; after it restarts, Nginx recovers without a reload.

### Re-keying a Fleet with ace-migrate

`ace-migrate` (`crates/ace-migrate`) replaces the key files of nginx servers with ACE-derived keys. `make` does not build it: run `cargo build --release --manifest-path crates/ace-migrate/Cargo.toml`.

```sh
ace-migrate inventory --nginx-conf /etc/nginx/nginx.conf --endpoint www.example.com:443 --format md -o inventory.md
ace-migrate inventory --nginx-conf /etc/nginx/nginx.conf --path /etc/ssl -o inventory.json
ace-migrate plan --inventory inventory.json --artifact /opt/ace/identity.sa \
    --acme-directory https://acme-v02.api.letsencrypt.org/directory --webroot /var/www/acme -o plan.json
ace-migrate apply plan.json --dry-run
ace-migrate apply plan.json --acme-email ops@example.com [--nsupdate HOST:PORT --tsig-key FILE --zone ZONE]
```

- `inventory` lists certificates and key files from paths, nginx configurations (with their includes) and live endpoints, with findings: `quantum-vulnerable`, `chrome-p256-ca` (a CA in the chain uses a P-256 key), `p256-server-key`, `expires-soon`, `key-file-exposed`, `key-file-on-disk`, and whether `X25519MLKEM768` is negotiated.
- `plan` gives each nginx key file an unused index of an `ace://` key (P-256 by default, which public CAs and browsers accept; ML-DSA-65 for internal services) and a certificate source: self-signed, a CSR for another CA, or ACME http-01. The plan is JSON and can be edited.
- `apply` issues the certificate from the ACE key, backs up and rewrites `ssl_certificate` and `ssl_certificate_key`, runs `nginx -t`, reloads, and checks that the endpoint serves the ACE key. On failure it restores the configuration and continues with the next server; a second run skips verified servers. `--nsupdate` publishes TLSA records next to the old ones (RFC 2136 with TSIG).
- Old key files are never deleted: the result log lists those no configuration names any more (in any `*_certificate_key` directive, in any context), to be destroyed once the operator confirms. If a configuration cannot be parsed (for example it is not UTF-8), no old key is listed.
- The environment variables `ACE`, `OPENSSL`, `NGINX`, `NSUPDATE` and `ACE_PROVIDER` name the tools, and `nginx -t` needs the credential when the configuration uses `ace://sa=` URIs.

Tested in Docker (`make test-migrate`) with nginx, pebble (Let's Encrypt's test ACME server) and BIND: findings, a real http-01 issuance, self-signed issuance, rollback of a server whose configuration fails, resumption, and TLSA records that validate with DNSSEC. Not tested against a public CA or DNS provider; nginx only.

### Using ACE Keys through PKCS#11

Software that speaks PKCS#11 but not `ace://` URIs (OpenSSL's pkcs11-provider, `ssh-keygen -D` and pkcs11-tool, tested; p11-kit and Java SunPKCS11, not yet tested) loads `libace_pkcs11` (`make pkcs11`, in `crates/ace-pkcs11`). Private keys never leave the agent or the derivation.

`ACE_PKCS11_CONFIG` names a file with one key per line, using the provider's URIs:

```text
label=web uri=ace://agent=/run/ace/aced.sock?id=default&alg=P-256&domain=tls-server&index=0
label=pq  uri=ace://agent=/run/ace/aced.sock?id=default&alg=ML-DSA-65&domain=tls-server&index=0
label=dev uri=ace://sa=/opt/ace/identity.sa?alg=Ed25519&domain=signing&index=0
```

```sh
pkcs11-tool --module libace_pkcs11.so -O        # .dylib on macOS
pkcs11-tool --module libace_pkcs11.so --sign --id <CKA_ID> -m ECDSA-SHA256 -i msg -o sig --signature-format openssl
# with pkcs11-provider configured with pkcs11-module-path = /path/libace_pkcs11.so
openssl s_server -cert web.crt -key "pkcs11:token=ACE;object=web;type=private"
```

- One read-only token, `ACE`, with a private and a public key object per line: P-256, P-384, RSA, Ed25519, ML-DSA-44/65/87 (P-384 and RSA only through an agent that holds them). `CKA_ID` is the SHA-1 of the public key.
- Mechanisms: `CKM_ECDSA` and `CKM_ECDSA_SHA256/384/512`; `CKM_RSA_PKCS` (DigestInfo input) and `CKM_SHA256/384/512_RSA_PKCS`; `CKM_RSA_PKCS_PSS` and `CKM_SHA256/384/512_RSA_PKCS_PSS` with a salt as long as the digest and MGF1 of the same hash; `CKM_EDDSA` (pure Ed25519); `CKM_ML_DSA` (PKCS#11 3.2, deterministic, optional context). Anything else is refused rather than signed differently.
- There is no PIN: `C_Login` accepts any and none is required. Who may sign is the `aced` policy (a denial is `CKR_FUNCTION_REJECTED`); for `ace://sa=` lines it is whoever can unseal the artifact.
- Public keys are read at `C_Initialize`; a key that cannot be opened fails the initialization.

Tested in Docker (`tests/pkcs11/test_pkcs11.sh`, `make test-pkcs11`): public keys against `ace inspect` and the agent's keys, signatures of every mechanism verified with OpenSSL, refusals, the attribute and signature length protocols, concurrent signing, and TLS 1.3 handshakes with P-256 and RSA through pkcs11-provider. Not tested: Java SunPKCS11, p11-kit, signing through ssh-agent (OpenSSH 10.0 skips Ed25519 PKCS#11 keys), and agents over vsock.

### Running aced in AWS Nitro Enclaves

`aced` inside the enclave serves over vsock. The parent instance cannot read enclave memory, and cannot obtain the root entropy even with root. The credential is released by KMS: the key policy allows only an enclave whose image measurement (PCR0) matches to decrypt. The artifact, policy and encrypted credential are all packaged into the image and counted in PCR0, so the parent instance cannot replace them.

There is no uid on vsock; callers authenticate with an ML-DSA-65 key generated by `ace agent-key`. `aced` sends a random challenge for each connection, the caller signs the challenge together with the request, and the signature cannot be used on other connections. The policy specifies callers with `key=`; policies on vsock can only use `key=`, and policies on Unix sockets can only use `uid=`/`gid=`:

```text
key=<64 hex characters output by ace agent-key> ops=public,sign alg=ML-DSA-65 domain=tls-server index=0
```

```nginx
ssl_certificate_key "ace://agent=vsock:16:5000?id=default&key=/etc/ace/nginx.key&alg=ML-DSA-65&domain=tls-server&index=0";
```

The caller key is read when the URI is opened. After the Nginx master reads it as root, the workers use the key in memory, so the key file can be readable by root only.

Deployment steps (files in `deploy/enclave/`):

1. Build per `bin/kmstool-enclave-cli/build.sh` in [aws-nitro-enclaves-sdk-c](https://github.com/aws/aws-nitro-enclaves-sdk-c), and place `kmstool_enclave_cli` and `libnsm.so` in `deploy/enclave/build/`.
2. On the parent instance, generate a key for each caller: `ace agent-key -o /etc/ace/nginx.key`, and write the output `key=` line into `deploy/enclave/build/policy.conf`.
3. Enroll the identity on a trusted machine. This machine also holds the offline recovery artifact and passphrase, and must be able to reach the KMS Encrypt API:

   ```sh
   umask 077
   ACE_CRED=$(openssl rand -hex 32) && export ACE_CRED
   read -rs ACE_PASSPHRASE && export ACE_PASSPHRASE      # offline recovery passphrase
   ACE_CRED_SOURCE_NEW=env:ACE_CRED ace rotate recovery.sa deploy/enclave/build/identity.sa
   printf %s "$ACE_CRED" | aws kms encrypt --key-id KEY_ARN --plaintext fileb:///dev/stdin \
       --query CiphertextBlob --output text | base64 -d > deploy/enclave/build/credential.kms
   unset ACE_CRED ACE_PASSPHRASE
   ```

4. Build the image: `docker build -f deploy/enclave/Dockerfile -t ace-enclave .`, then run `nitro-cli build-enclave --docker-uri ace-enclave:latest --output-file ace.eif` and note the PCR0 in the output.
5. Set the KMS key policy according to `deploy/enclave/kms-key-policy.json`, setting `ImageSha384` to PCR0.
6. On the parent instance, start the KMS vsock-proxy (`nitro-enclaves-vsock-proxy.service`, port 8000), run `nitro-cli run-enclave --eif-path ace.eif --enclave-cid 16 --cpu-count 2 --memory 1024`, then run `deploy/enclave/parent.sh 16` to send the instance role's temporary AWS credentials.

Security boundaries:

- The parent instance can cause denial of service by not starting the enclave, not forwarding connections, or sending wrong AWS credentials. What it sends is only parsed, not executed; whether decryption succeeds is decided by KMS based on the attestation document.
- Caller keys are stored on the parent instance, where the parent's root can read them and thereby request signatures within the policy. The enclave prevents the root entropy and keys outside the policy from being taken, but does not prevent abuse of authorized keys. Remote callers can keep their keys on their own machines, with the parent instance forwarding connections.
- Replies are neither signed nor encrypted. The parent instance can tamper with or drop replies and can see shared secrets obtained by decapsulation or agreement, but cannot make `aced` perform operations for unauthorized callers. Signature results should be checked by the consumer against the known public key; a TLS peer checks this automatically.
- Callers on vsock are indistinguishable before authentication. At most 256 unauthenticated connections are allowed; when the pool is full the oldest is closed, so a process holding connections for a long time cannot block callers that authenticate promptly; after authentication, each caller key is limited to 64 connections. Any process on the parent instance that can open vsock can connect to `aced`. Continuously opening connections at high rate can still affect availability; in testing, a process holding 80 connections and reconnecting immediately after each disconnect did not push the success rate of legitimate requests below 9/10.
- A KMS key administrator can modify the key policy and remove the attestation condition, so administrators should not also hold permissions on the parent instance. The template does not delegate key authorization to IAM, so IAM policies cannot grant additional decrypt permission.
- Upgrading the image changes PCR0. First add the new value to the key policy, then remove the old value after switching over; otherwise a vulnerable old image can still obtain the credential.
- An enclave is not equivalent to an HSM with physical protection. When you need to defend against people with physical access to the server, use an HSM.
- Using different artifacts for the enclave and the HSM is recommended. Otherwise, once the root entropy in the enclave leaks, the keys imported into the HSM can be re-derived.
- Remote attestation of public keys, i.e. writing the public key digest into the attestation document, is not yet implemented.

Tested locally (`tests/hardware/test_enclave.sh`, `test_enclave_boot.sh`, using vsock loopback in place of the enclave): signing via vsock with a caller key; keys outside the policy, unsigned requests and algorithms outside the policy are rejected; running `start.sh` with the image layout, malicious content sent by the parent instance is not executed inside the enclave, and the credential program deletes the AWS credentials after use. The image builds. KMS is replaced by a mock program.

**Not yet verified on a real Nitro instance.** The official README does not state whether `kmstool_enclave_cli` attaches an attestation document to its requests; the following must each be confirmed on AWS:

1. After starting in production mode (not `--debug-mode`), `aced` can unseal and sign.
2. After modifying any file in the image and rebuilding, PCR0 changes, KMS refuses to decrypt, and `aced` cannot start.
3. When started with `--debug-mode`, the credential cannot be obtained.
4. Requests from the parent instance's root without a caller key, or using keys outside the policy, are rejected.
5. `aws kms encrypt` in the enrollment command can read the credential from standard input.

### Importing Derived Private Keys into an HSM

`ace wrap-key` encrypts one derived private key to the HSM's RSA public key; after import it becomes a non-exportable key and signing is done by the HSM. The online machine needs only the HSM, not the artifact or passphrase; compromise of a single device affects only the keys imported into it. If a device fails, the same key can be re-derived from the offline artifact and imported, with public key and certificate unchanged.

Perform this in an offline environment. The HSM's RSA public key is a DER-format SubjectPublicKeyInfo of at least 3072 bits; its SHA-256 must be obtained from the HSM side through a trusted channel, to prevent the public key file from being replaced in transit:

```sh
ace wrap-key recovery.sa -a P-256 -d tls-server -i 0 \
    --to hsm-wrap.der --to-sha256 <SHA-256 obtained from the HSM side> -o tls.wrapped
```

The output uses the PKCS#11 `CKM_RSA_AES_KEY_WRAP` format: first an AES-256 key wrapped with RSA-OAEP (SHA-256, MGF1-SHA-256), followed by the PKCS#8 private key wrapped with that AES key per RFC 5649. Call `C_UnwrapKey` on the HSM with this mechanism, with the template setting `CKA_SENSITIVE=TRUE`, `CKA_EXTRACTABLE=FALSE`, `CKA_SIGN=TRUE`. HSMs that do not support this combined mechanism can do it in two steps: unwrap the first `rsa-oaep-bytes` bytes with `CKM_RSA_PKCS_OAEP` to obtain the AES key, kept inside the HSM; unwrap the rest with `CKM_AES_KEY_WRAP_PAD` to obtain the private key. After import, check against the public key from the command output or `ace inspect`.

Limitations:

- Only P-256 and Ed25519 are supported. Transport is protected by RSA, and sending an ML-DSA private key this way would be no more secure than RSA, so post-quantum algorithms are rejected. Importing post-quantum private keys requires the HSM to support PKCS#11 3.2 ML-KEM wrapping, which is not yet implemented.
- The private key existed in plaintext in the offline environment, and the HSM will not regard it as locally generated. For scenarios that require the private key never to have left the HSM, use a separate key generated by the HSM.
- Tested with SoftHSM (`tests/hardware/test_wrap_key.sh`): after import the P-256 private key is non-exportable, and HSM signatures verify with the derived public key; Ed25519 is checked by unwrapping with OpenSSL. SoftHSM does not support RSA-OAEP unwrapping with SHA-256, so the RSA part is done by OpenSSL in the test. Not yet tested on a real HSM.

### Hardware Tests

`make test-hardware` runs the TPM, HSM, KMS and enclave tests above in a Linux container: swtpm in place of the TPM, SoftHSM in place of the HSM, and vsock loopback in place of the enclave. The container is started with `--privileged` so that vsock can be used.

### Complete Example: An AI Agent Calling an Internal Service

```sh
docker build -f examples/agent-service/Dockerfile -t ace-agent-service .
docker run --rm --network none ace-agent-service
```

The example runs in a network-isolated container. The agent and the service use different artifacts, `aced` instances and system accounts, and publish TLSA records through a signed DNSSEC zone without using a CA. The agent verifies the service with DANE; the service decides which agent certificates to accept based on DNSSEC-validated records. The script performs the following steps in order, and exits with failure if any step does not behave as expected:

1. Issue identities and publish records.
2. Call the service after completing DNSSEC, DANE and mutual TLS verification.
3. Reject other accounts, other domains, an impersonating service, and records tampered with after signing.
4. Change the agent key: old and new keys coexist, and the old key is withdrawn after switching over.
5. Rotate the credential: keys, certificates and records stay unchanged.
6. Revoke the agent's access, separately by withdrawing the DNS record and by removing the `aced` policy.

The "agent" in the example is a script that demonstrates the identity flow and contains no large language model. The agent's TLSA record reuses the naming format of server records; this is only a convention in the example, not a standard for client identity. After the record is withdrawn, the example immediately resynchronizes the trust list and restarts the service; real deployments must implement synchronization themselves and close existing connections.

