#!/bin/sh
# Merkle Tree Certificates with an ACE key, end to end (run by run.sh in the
# ace-mtc-test image):
#   1. ace derives an ML-DSA-65 key and the anchor's certificate label.
#   2. The PLANTS demo CA logs that key with the names example.com and the
#      label, and issues a standalone MTC cosigned by the CA.
#   3. A TLS 1.3 server holds the key only through the ace:// provider URI
#      and serves the MTC; OpenSSL's s_client verifies it against the MTC CA.
#   4. The MTC's names bind the ACE anchor for a first pin.
# Plus the failures that must happen.
set -eu

workdir=$(mktemp -d)
server_pid=
trap '[ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true; rm -rf "$workdir"' EXIT
cd "$workdir"
fail() {
    echo "test_mtc: $1" >&2
    [ ! -f server.log ] || cat server.log >&2
    exit 1
}

cat > openssl.cnf <<CNF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
alg_section = algorithm_sect
[provider_sect]
default = default_sect
ace = ace_sect
[default_sect]
activate = 1
[ace_sect]
activate = 1
module = /src/providers/openssl/build/ace_provider.so
[algorithm_sect]
default_properties = "?provider=default"
CNF
export OPENSSL_CONF="$workdir/openssl.cnf" ACE_PASSPHRASE=mtc-e2e
ACE=/src/target/release/ace

"$ACE" init -o identity.sa --profile mobile >/dev/null
uri="ace://sa=$workdir/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0"
spki=$(openssl pkey -in "$uri" -pubout -outform DER | base64 -w0)
label=$("$ACE" anchor label identity.sa -n example.com --count 8)

# The demo CA: its cosigners and CA certificate as shipped, four other
# subscribers' entries, then ours.
jq --arg spki "$spki" --arg label "$label" '
  .Version = "plants-06"
  | .Entries = [
      { "Repeat": 4, "PublicKey": .Entries[0].PublicKey,
        "NotBefore": "2020-01-01T00:00:00Z", "NotAfter": "2030-12-31T23:59:59Z",
        "DNSNames": ["other.example"], "KeyUsage": ["DigitalSignature"], "ExtKeyUsage": ["ServerAuth"],
        "Checkpoints": ["standalone"] },
      { "PublicKey": $spki,
        "NotBefore": "2020-01-01T00:00:00Z", "NotAfter": "2030-12-31T23:59:59Z",
        "DNSNames": ["example.com", $label], "KeyUsage": ["DigitalSignature"], "ExtKeyUsage": ["ServerAuth"],
        "Checkpoints": ["standalone"],
        "Certificates": [ { "Checkpoint": "standalone", "Cosigners": ["32473.1"] } ] }
    ]' /opt/mtc-demo.json > mtc.json
mtc-demo generate -config mtc.json -out ca >/dev/null || fail "the demo CA did not issue"
cred=ca/cert_4_0.pem
[ -f "$cred" ] && [ -f ca/ca_cert.pem ] || fail "no certificate for our entry: $(ls ca)"
# The MTC certifies exactly the ACE key and names.
got=$(openssl x509 -in "$cred" -noout -pubkey | openssl pkey -pubin -outform DER | base64 -w0)
[ "$got" = "$spki" ] || fail "the MTC certifies another key"
names=$(openssl x509 -in "$cred" -noout -ext subjectAltName | tr ',' '\n' | sed -n 's/^ *DNS://p')

# An ordinary self-signed certificate for the same key, which no client trusts.
openssl req -new -x509 -key "$uri" -subj "/CN=example.com" -days 1 -out fallback.pem
port=$((20000 + $$ % 10000))
mtc_server "$port" "$uri" "$cred" fallback.pem 3 > server.log 2>&1 &
server_pid=$!
for _ in $(seq 50); do grep -q ready server.log && break; sleep 0.1; done
grep -q ready server.log || fail "the server did not start"

connect() {
    openssl s_client -connect "127.0.0.1:$port" -tls1_3 -verify_return_error -ign_eof "$@" </dev/null > client.log 2>&1
}
# A client that trusts the MTC CA: the handshake verifies and the server's
# CertificateVerify comes from the ACE key.
connect -mtc_cas ca/ca_cert.pem || { cat client.log >&2; fail "the MTC handshake failed"; }
grep -q "Verify return code: 0 (ok)" client.log || fail "the MTC did not verify"
grep -qi "mldsa65\|ML-DSA-65" client.log || fail "the server did not sign with ML-DSA-65"
grep -q "served by an ACE key" client.log || fail "no application data"
# A client that does not trust the MTC CA gets the untrusted fallback.
if connect; then fail "a client that trusts no MTC CA accepted the server"; fi
# A client that trusts another MTC CA (a fresh demo CA with other cosigner keys).
jq '.ID = "32473.9" | .Cosigners[0].CosignerID = "32473.9"
    | .Cosigners[0].PrivateKey = .Cosigners[4].PrivateKey
    | .Entries[1].Certificates[0].Cosigners = ["32473.9"]' mtc.json > other.json
mtc-demo generate -config other.json -out other >/dev/null
if connect -mtc_cas other/ca_cert.pem; then fail "an MTC CA that did not issue the certificate was accepted"; fi
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
server_pid=

# The MTC is for the ACE key, so another identity's key cannot serve it.
ACE_PASSPHRASE=other "$ACE" init -o other.sa --profile mobile >/dev/null
if ACE_PASSPHRASE=other mtc_server "$port" "ace://sa=$workdir/other.sa?alg=ML-DSA-65&domain=tls-server&index=0" \
    "$cred" fallback.pem 1 >/dev/null 2>&1; then
    fail "the MTC was served with a key it does not certify"
fi

# The MTC's names bind the ACE anchor: a first pin that rests on the MTC CA.
anchor=$("$ACE" anchor record identity.sa -n example.com --count 8)
proof=$("$ACE" anchor proof identity.sa -n example.com -a ML-DSA-65 -i 0 --count 8)
public=$("$ACE" inspect identity.sa -a ML-DSA-65 | sed -n 's/^public: //p')
set --
for n in $names; do set -- "$@" --san "$n"; done
"$ACE" anchor verify --anchor "$anchor" --server-name example.com "$@" --proof "$proof" --public "$public" \
    >/dev/null || fail "the MTC's names did not bind the anchor"
if ACE_PASSPHRASE=other "$ACE" anchor verify --anchor "$(ACE_PASSPHRASE=other "$ACE" anchor record other.sa -n example.com --count 8)" \
    --server-name example.com "$@" --proof "$proof" --public "$public" 2>/dev/null; then
    fail "the MTC bound another anchor"
fi

echo "test_mtc: ok"
