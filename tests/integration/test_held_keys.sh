#!/bin/sh
# ECDSA and RSA through the provider: derived P-256 keys, directly and
# through aced, and P-384 and RSA keys that an agent holds (the
# held_key_agent example). Each key's public part must be the right one,
# certificates must verify, TLS handshakes must use the expected schemes,
# and signature parameters the agent does not implement must be refused.
set -eu

: "${OPENSSL:?set OPENSSL to the OpenSSL 3.5 binary}"
: "${ACE:?set ACE to the ace binary}"
: "${ACED:?set ACED to the aced binary}"
: "${PROVIDER:?set PROVIDER to ace_provider.so or .dylib}"
: "${HELD_AGENT:?set HELD_AGENT to the held_key_agent example}"

workdir=$(mktemp -d)
pids=
trap 'for p in $pids; do kill "$p" 2>/dev/null || true; done; rm -rf "$workdir"' EXIT
cd "$workdir"
fail() {
    echo "test_held_keys: $1" >&2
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
module = ${PROVIDER}
[algorithm_sect]
default_properties = "?provider=default"
CNF
export OPENSSL_CONF="$workdir/openssl.cnf" ACE_PASSPHRASE=held-keys
port=$((19000 + $$ % 1000))

wait_for() { # pattern file
    for _ in $(seq 50); do grep -q "$1" "$2" 2>/dev/null && return 0; sleep 0.1; done
    fail "timed out waiting for $1 in $2"
}
# A TLS server for one connection with key $1 and certificate $2; then the
# client's view of it, with extra client options after $2.
handshake() {
    key=$1 cert=$2
    shift 2
    "$OPENSSL" s_server -accept "127.0.0.1:$port" -cert "$cert" -key "$key" -naccept 1 -www \
        > server.log 2>&1 &
    server=$!
    wait_for ACCEPT server.log
    "$OPENSSL" s_client -connect "127.0.0.1:$port" -CAfile "$cert" -verify_return_error "$@" \
        </dev/null > client.log 2>&1 || true
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
    # The certificate verifies before the server signs; only a verified
    # server signature shows that the handshake went through.
    grep -q "Verify return code: 0 (ok)" client.log && grep -q "Peer signature type:" client.log
}
certify() { # key out
    "$OPENSSL" req -new -x509 -key "$1" -subj "/CN=held.test" -days 1 -out "$2" 2>/dev/null &&
        "$OPENSSL" verify -CAfile "$2" "$2" >/dev/null
}
spki() { "$OPENSSL" pkey "$@" -pubout -outform DER 2>/dev/null | od -An -tx1 | tr -d ' \n'; }

# Derived P-256, from the artifact.
"$ACE" init -o identity.sa --profile mobile >/dev/null
p256="ace://sa=$workdir/identity.sa?alg=P-256&domain=tls-server&index=0"
public=$("$ACE" inspect identity.sa -a P-256 | sed -n 's/^public: //p')
case "$(spki -in "$p256")" in *"$public") ;; *) fail "the provider's P-256 key is not the derived one" ;; esac
certify "$p256" p256.crt || fail "P-256 certificate"
handshake "$p256" p256.crt -tls1_3 || fail "P-256 handshake"
grep -q "Peer signature type: ecdsa_secp256r1_sha256" client.log || fail "P-256 signature scheme"

# The same key through aced: sign is needed for digests too.
me=$(id -u)
start_aced() { # ops
    echo "uid=$me ops=$1 alg=P-256 domain=tls-server index=0" > policy
    : > aced.log
    "$ACED" --sa identity.sa --socket "$workdir/aced.sock" --policy policy 2> aced.log &
    aced=$!
    pids="$pids $aced"
    wait_for serving aced.log
}
via_aced="ace://agent=$workdir/aced.sock?id=default&alg=P-256&domain=tls-server&index=0"
start_aced public,sign
handshake "$via_aced" p256.crt -tls1_3 || fail "P-256 handshake through aced"
kill "$aced"; wait "$aced" 2>/dev/null || true
start_aced public
if handshake "$via_aced" p256.crt -tls1_3; then fail "aced signed a digest with only public allowed"; fi
grep -q "denied" aced.log || fail "the refused digest was not logged"
kill "$aced"; wait "$aced" 2>/dev/null || true

# Keys ACE does not derive, held by an agent.
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem 2>/dev/null
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.pem 2>/dev/null
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out small.pem 2>/dev/null
for k in rsa p384 small; do "$OPENSSL" pkcs8 -topk8 -nocrypt -in $k.pem -outform DER -out $k.der; done
"$HELD_AGENT" "$workdir/held.sock" RSA=rsa.der P-384=p384.der RSA=small.der > agent.log 2>&1 &
pids="$pids $!"
wait_for serving agent.log
held() { echo "ace://agent=$workdir/held.sock?id=default&alg=$1&domain=tls-server&index=${2:-0}"; }

for alg in RSA P-384; do
    f=$([ "$alg" = RSA ] && echo rsa || echo p384)
    [ "$(spki -in "$(held "$alg")")" = "$(spki -in "$f.pem")" ] || fail "$alg: the agent's public key differs"
    certify "$(held "$alg")" "$f.crt" || fail "$alg certificate"
    handshake "$(held "$alg")" "$f.crt" -tls1_3 || fail "$alg TLS 1.3 handshake"
done
handshake "$(held RSA)" rsa.crt -tls1_3 && grep -q "Peer signature type: rsa_pss_rsae_sha256" client.log ||
    fail "RSA TLS 1.3 scheme"
handshake "$(held P-384)" p384.crt -tls1_3 && grep -q "Peer signature type: ecdsa_secp384r1_sha384" client.log ||
    fail "P-384 TLS 1.3 scheme"
handshake "$(held RSA)" rsa.crt -tls1_2 -sigalgs RSA+SHA256 && grep -q "Peer signature type: rsa_pkcs1_sha256" client.log ||
    fail "RSA PKCS#1 v1.5 in TLS 1.2"
"$OPENSSL" x509 -in rsa.crt -noout -text | grep -q "sha256WithRSAEncryption" || fail "RSA certificate signature"
"$OPENSSL" x509 -in p384.crt -noout -text | grep -q "ecdsa-with-SHA384" || fail "P-384 certificate signature"

# Signatures over a digest verify with the original public keys.
printf 'held key message' | "$OPENSSL" dgst -sha256 -binary > digest
"$OPENSSL" pkey -in rsa.pem -pubout -out rsa.pub
"$OPENSSL" pkeyutl -sign -inkey "$(held RSA)" -in digest -out pss.sig \
    -pkeyopt digest:sha256 -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:digest || fail "PSS sign"
"$OPENSSL" pkeyutl -verify -pubin -inkey rsa.pub -in digest -sigfile pss.sig \
    -pkeyopt digest:sha256 -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:digest >/dev/null || fail "PSS verify"
"$OPENSSL" pkeyutl -sign -inkey "$(held RSA)" -in digest -out pkcs1.sig -pkeyopt digest:sha256 || fail "PKCS#1 sign"
"$OPENSSL" pkeyutl -verify -pubin -inkey rsa.pub -in digest -sigfile pkcs1.sig -pkeyopt digest:sha256 >/dev/null ||
    fail "PKCS#1 verify"

# What the agent does not implement is refused, not signed differently.
if "$OPENSSL" pkeyutl -sign -inkey "$(held RSA)" -in digest -out x.sig -pkeyopt digest:sha256 \
    -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:20 2>/dev/null; then
    fail "a PSS salt length other than the digest's was accepted"
fi
if "$OPENSSL" pkeyutl -sign -inkey "$(held RSA)" -in digest -out x.sig -pkeyopt digest:sha256 \
    -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_mgf1_md:sha512 2>/dev/null; then
    fail "an MGF1 hash other than the digest's was accepted"
fi
# A salt length given as a number is the digest length or refused, checked
# against the digest the signature finally uses.
"$OPENSSL" pkeyutl -sign -inkey "$(held RSA)" -in digest -out pss32.sig -pkeyopt digest:sha256 \
    -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:32 || fail "PSS with salt 32 over SHA-256"
"$OPENSSL" pkeyutl -verify -pubin -inkey rsa.pub -in digest -sigfile pss32.sig -pkeyopt digest:sha256 \
    -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:32 >/dev/null || fail "PSS salt 32 verify"
printf 'held key message' | "$OPENSSL" dgst -sha384 -binary > digest384
if "$OPENSSL" pkeyutl -sign -inkey "$(held RSA)" -in digest384 -out x.sig -pkeyopt digest:sha384 \
    -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:32 2>/dev/null; then
    fail "a 32-byte salt was accepted with SHA-384"
fi
# Without a digest, OpenSSL signs RSA input as it is; this provider refuses.
if "$OPENSSL" pkeyutl -sign -inkey "$(held RSA)" -in digest -out x.sig 2>/dev/null; then
    fail "RSA signed raw input"
fi
printf 'held key message' | "$OPENSSL" dgst -sha1 -binary > sha1
if "$OPENSSL" pkeyutl -sign -inkey "$(held P-384)" -in sha1 -out x.sig -pkeyopt digest:sha1 2>/dev/null; then
    fail "an ECDSA signature over SHA-1 was made"
fi
if "$OPENSSL" pkey -in "$(held RSA 1)" -pubout >/dev/null 2>&1; then
    fail "an RSA key below 2048 bits was used"
fi
# Derived keys of these algorithms do not exist.
if "$OPENSSL" pkey -in "ace://sa=$workdir/identity.sa?alg=RSA&domain=tls-server&index=0" -pubout >/dev/null 2>&1; then
    fail "an RSA key was derived"
fi

echo "test_held_keys: ok"
