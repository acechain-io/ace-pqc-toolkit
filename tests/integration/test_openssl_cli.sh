#!/bin/sh
set -eu

: "${OPENSSL:?set OPENSSL to the OpenSSL 3.5 binary}"
: "${ACE:?set ACE to the ace binary}"
: "${PROVIDER:?set PROVIDER to ace_provider.so or .dylib}"
: "${PROVIDER_TEST:?set PROVIDER_TEST to the built provider_test.c}"
: "${FFI_DIR:?set FFI_DIR to the directory containing libace_ffi}"

workdir=$(mktemp -d)
server_pid=
trap '[ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true; rm -rf "$workdir"' EXIT

export ACE_PASSPHRASE="${ACE_PASSPHRASE:-correct-horse-battery-staple-2026}"
if [ "$(uname -s)" = "Darwin" ]; then
    export DYLD_LIBRARY_PATH="${FFI_DIR}${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
else
    export LD_LIBRARY_PATH="${FFI_DIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

cat > "$workdir/openssl.cnf" <<EOF
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
alg_section = algorithm_sect
ssl_conf = ssl_sect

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

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
Groups = X25519MLKEM768:X25519:prime256v1
MinProtocol = TLSv1.2
EOF
export OPENSSL_CONF="$workdir/openssl.cnf"

"$OPENSSL" list -providers | grep -q "ACE PQC Toolkit Provider"

"$ACE" init -o "$workdir/identity.sa" --profile mobile
"$ACE" inspect "$workdir/identity.sa" > "$workdir/default.txt"
grep -q "algorithm: ML-DSA-65" "$workdir/default.txt"
grep -q "algorithm: Ed25519" "$workdir/default.txt"
inspect_ml=$("$ACE" inspect "$workdir/identity.sa" -a ML-DSA-65 -d tls-server -i 0)
inspect_ed=$("$ACE" inspect "$workdir/identity.sa" -a Ed25519 -d tls-server -i 0)
uri_ml=$(printf '%s\n' "$inspect_ml" | sed -n 's/^uri: //p')
uri_ed=$(printf '%s\n' "$inspect_ed" | sed -n 's/^uri: //p')
pub=$(printf '%s\n' "$inspect_ml" | sed -n 's/^public: //p')
fp=$(printf '%s\n' "$inspect_ml" | sed -n 's/^fingerprint: //p')
printf '%s\n' "$fp" | grep -E -q '^[0-9a-f]{64}$'
calc=$(perl -e 'print pack("H*", shift)' "$pub" | "$OPENSSL" dgst -sha256 | awk '{print $NF}')
[ "$calc" = "$fp" ]
"$ACE" dns "$workdir/identity.sa" -n example.com -a ML-DSA-65 -d tls-server -i 0 --xid > "$workdir/dns.txt"
grep -F -q "_xid.example.com. IN HTTPS 1 ." "$workdir/dns.txt"
grep -F -q "xid-fp=\"$fp\"" "$workdir/dns.txt"
grep -F -q 'xid-sig="ML-DSA-65"' "$workdir/dns.txt"
grep -F -q 'xid-context="tls-server:0"' "$workdir/dns.txt"
for alg in ML-DSA-44 ML-DSA-65 ML-DSA-87 Ed25519; do
    "$OPENSSL" pkey -in "ace://sa=$workdir/identity.sa?alg=$alg&domain=tls-server&index=0" \
        -pubout -outform DER -out "$workdir/spki.der"
    spki=$("$OPENSSL" dgst -sha256 "$workdir/spki.der" | awk '{print $NF}')
    [ "$("$ACE" dns "$workdir/identity.sa" -n example.com -a $alg --port 8443)" \
        = "_8443._tcp.example.com. IN TLSA 3 1 1 $spki" ]
done
printf '%s\n' "$uri_ml" | grep -F -q "alg=ML-DSA-65"
printf '%s\n' "$uri_ed" | grep -F -q "alg=Ed25519"
"$ACE" inspect "$workdir/identity.sa" -a P-256 > "$workdir/p256.txt"
grep -q "^uri: ace://sa=.*alg=P-256&" "$workdir/p256.txt"
OPENSSL="$OPENSSL" ACE_PROVIDER="$PROVIDER" ACE_FFI_DIR="$FFI_DIR" \
    "$ACE" issue "$workdir/identity.sa" -n ace-mldsa -o "$workdir/issued.crt" \
    > "$workdir/issue.txt"
"$OPENSSL" verify -CAfile "$workdir/issued.crt" "$workdir/issued.crt" >/dev/null
grep -q 'ssl_certificate_key "ace://sa=' "$workdir/issue.txt"
grep -q 'ssl_conf_command Groups X25519MLKEM768;' "$workdir/issue.txt"
grep -q 'ssl_conf_command SignatureAlgorithms mldsa65;' "$workdir/issue.txt"
OPENSSL="$OPENSSL" ACE_PROVIDER="$PROVIDER" ACE_FFI_DIR="$FFI_DIR" \
    "$ACE" issue "$workdir/identity.sa" --csr -n ace-mldsa -o "$workdir/issued.csr" \
    > "$workdir/csr.txt"
grep -q 'BEGIN CERTIFICATE REQUEST' "$workdir/issued.csr"

"$PROVIDER_TEST" "$uri_ed" "$uri_ml"

# init keeps an existing identity, and rotate only replaces its own input.
if "$ACE" init -o "$workdir/identity.sa" 2>/dev/null; then
    echo "ace init replaced an existing identity" >&2
    exit 1
fi
"$ACE" init -o "$workdir/other.sa" --profile mobile >/dev/null
if ACE_PASSPHRASE_NEW=x "$ACE" rotate "$workdir/identity.sa" "$workdir/other.sa" 2>/dev/null; then
    echo "ace rotate replaced another identity" >&2
    exit 1
fi

# A file named like the URI must never be used instead of the key.
key_hash() {
    "$OPENSSL" pkey -in "$1" -pubout -outform DER 2>/dev/null | "$OPENSSL" dgst -sha256
}
mkdir "$workdir/cwd"
genuine=$(key_hash "$uri_ed")
(
    cd "$workdir/cwd"
    "$OPENSSL" genpkey -algorithm ED25519 -out planted.pem 2>/dev/null
    for name in "$uri_ed" "$(printf '%s' "$uri_ed" | sed 's|^ace://|ace:|')"; do
        mkdir -p "$(dirname "$name")"
        cp planted.pem "$name"
    done
    [ "$(key_hash "$uri_ed")" = "$genuine" ]
    OPENSSL="$OPENSSL" ACE_PROVIDER="$PROVIDER" ACE_FFI_DIR="$FFI_DIR" \
        "$ACE" issue "$workdir/identity.sa" -a Ed25519 -n planted -o "$workdir/planted.crt" >/dev/null
)
issued=$("$OPENSSL" x509 -in "$workdir/planted.crt" -noout -pubkey \
    | "$OPENSSL" pkey -pubin -outform DER | "$OPENSSL" dgst -sha256)
[ "$issued" = "$genuine" ]

# Each key has one accepted spelling. Anything ambiguous is refused.
base="ace://sa=$workdir/identity.sa?alg=Ed25519"
"$OPENSSL" pkey -in "$base&domain=signing&index=4294967295" -noout
for query in 'domain=signing&index=-1' 'domain=signing&index=+1' 'domain=signing&index=%201' 'domain=signing&index=' \
    'domain=signing&index=4294967296' 'domain=signing&index=18446744073709551616' 'domain=signing%00x&index=0' 'domain=signing%zz&index=0' \
    'domain=signing%4&index=0' 'domain=signing&index=5&index=0' 'domain=signing&index=0&extra=1' \
    'domain=signing&index=0&' 'domain=signing&index=0&id=x' 'domain=signing' 'index=0'; do
    if "$OPENSSL" pkey -in "$base&$query" -noout 2>/dev/null; then
        echo "accepted an ambiguous URI: $query" >&2
        exit 1
    fi
done
if (cd / && "$OPENSSL" pkey -in "ace:sa=$workdir/identity.sa?alg=Ed25519&domain=signing&index=0" -noout 2>/dev/null); then
    echo "accepted a URI without //" >&2
    exit 1
fi

# X25519 agreement with an ordinary peer key, in both directions.
kex="ace://sa=$workdir/identity.sa?alg=X25519&domain=encryption&index=0"
"$OPENSSL" genpkey -algorithm X25519 -out "$workdir/peer.pem" 2>/dev/null
"$OPENSSL" pkey -in "$workdir/peer.pem" -pubout -out "$workdir/peer.pub"
"$OPENSSL" pkey -in "$kex" -pubout -out "$workdir/kex.pub"
"$OPENSSL" pkeyutl -derive -inkey "$kex" -peerkey "$workdir/peer.pub" -out "$workdir/kex1"
"$OPENSSL" pkeyutl -derive -inkey "$workdir/peer.pem" -peerkey "$workdir/kex.pub" -out "$workdir/kex2"
cmp "$workdir/kex1" "$workdir/kex2"

"$OPENSSL" req -new -x509 -key "$uri_ml" -subj "/CN=ace-mldsa" -days 1 -out "$workdir/mldsa.crt"
"$OPENSSL" verify -CAfile "$workdir/mldsa.crt" "$workdir/mldsa.crt" >/dev/null
"$OPENSSL" req -new -x509 -key "$uri_ed" -subj "/CN=ace-ed25519" -days 1 -out "$workdir/ed.crt"
"$OPENSSL" verify -CAfile "$workdir/ed.crt" "$workdir/ed.crt" >/dev/null

printf 'ace' > "$workdir/msg"
"$OPENSSL" pkeyutl -sign -inkey "$uri_ml" -rawin -in "$workdir/msg" -out "$workdir/ml.sig"
"$OPENSSL" pkeyutl -verify -inkey "$uri_ml" -rawin -in "$workdir/msg" -sigfile "$workdir/ml.sig"
"$OPENSSL" pkeyutl -sign -inkey "$uri_ed" -rawin -in "$workdir/msg" -out "$workdir/ed.sig"
"$OPENSSL" pkeyutl -verify -inkey "$uri_ed" -rawin -in "$workdir/msg" -sigfile "$workdir/ed.sig"

"$OPENSSL" s_server -accept 127.0.0.1:18443 \
    -cert "$workdir/mldsa.crt" -key "$uri_ml" \
    -tls1_3 -groups X25519MLKEM768 -naccept 3 -www \
    >"$workdir/server.log" 2>&1 &
server_pid=$!

i=0
while [ "$i" -lt 50 ]; do
    if grep -q "ACCEPT" "$workdir/server.log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$server_pid" 2>/dev/null; then
        echo "s_server exited before accept" >&2
        cat "$workdir/server.log" >&2
        exit 1
    fi
    i=$((i + 1))
    sleep 0.1
done

body=$(printf 'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n' \
    | "$OPENSSL" s_client -connect 127.0.0.1:18443 -tls1_3 -groups X25519MLKEM768 -ign_eof 2>&1 \
    || true)

# DANE accepts the published key and rejects any other. The certificate is
# for another name, which RFC 7671 says DANE-EE ignores.
tlsa=$("$ACE" dns "$workdir/identity.sa" -n example.com --port 18443 | sed 's/.* TLSA //')
other=$(printf '%s' "$tlsa" | tr '0-9a-f' '1-9a-f0')
dane() {
    "$OPENSSL" s_client -connect 127.0.0.1:18443 -tls1_3 -groups X25519MLKEM768 \
        -dane_tlsa_domain example.com -dane_tlsa_rrdata "3 1 1 ${1#3 1 1 }" \
        -dane_ee_no_namechecks -verify_return_error </dev/null >"$workdir/dane.log" 2>&1
}
dane "$tlsa" || { cat "$workdir/dane.log" >&2; exit 1; }
if dane "3 1 1 ${other#* * * }"; then
    echo "DANE accepted an unpublished key" >&2
    exit 1
fi
wait "$server_pid" || true

echo "$body" | grep -q "TLSv1.3"
echo "$body" | grep -q "X25519MLKEM768"
echo "$body" | grep -E -q "ML-DSA|mldsa"

# Rotation in place changes the credential and keeps the key.
printf 'rotated-credential\n' > "$workdir/new-credential"
ACE_CRED_SOURCE_NEW="file:$workdir/new-credential" \
    "$ACE" rotate "$workdir/identity.sa" "$workdir/identity.sa" --profile mobile >/dev/null
if "$ACE" inspect "$workdir/identity.sa" >/dev/null 2>&1; then
    echo "the old credential opened the rotated artifact" >&2
    exit 1
fi
rotated=$(ACE_CRED_SOURCE="file:$workdir/new-credential" \
    "$ACE" inspect "$workdir/identity.sa" -a ML-DSA-65 | sed -n 's/^fingerprint: //p')
[ "$rotated" = "$fp" ]

echo "openssl provider handshake ok"
