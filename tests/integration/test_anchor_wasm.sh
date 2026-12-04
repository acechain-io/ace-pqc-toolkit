#!/bin/sh
# The WebAssembly verifier and the Firefox extension's decision logic, in
# Node, on certificates, records and statements made by ace.
set -eu

: "${OPENSSL:?set OPENSSL to the OpenSSL 3.5 binary}"
: "${ACE:?set ACE to the ace binary}"
: "${ACE_PROVIDER:?set ACE_PROVIDER to ace_provider.so or .dylib}"
: "${WASM_NODE:?set WASM_NODE to the Node build of ace_anchor_wasm.js}"

here=$(cd "$(dirname "$0")" && pwd)
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"
export OPENSSL ACE_PROVIDER

owner() { ACE_PASSPHRASE=wasm-owner "$ACE" "$@"; }
attacker() { ACE_PASSPHRASE=wasm-attacker "$ACE" "$@"; }
owner init -o owner.sa --profile mobile >/dev/null
attacker init -o attacker.sa --profile mobile >/dev/null
label=$(owner anchor label owner.sa -n example.com --count 8)

cert() { # who artifact index out [san]
    "$1" issue "$2" -o "$4.pem" -n example.com -i "$3" --days 1 ${5:+--san "$5"} >/dev/null
    "$OPENSSL" x509 -in "$4.pem" -outform DER -out "$4.der"
}
cert owner owner.sa 0 owner0 "$label"
cert owner owner.sa 1 owner1 "$label"
cert owner owner.sa 0 unbound
cert owner owner.sa 8 owner8
cert attacker attacker.sa 0 attacker "$(attacker anchor label attacker.sa -n example.com --count 8)"
owner anchor sign owner.sa --count 8 --seq 1 --revoke ML-DSA-65:1 -o revoke.stmt >/dev/null
# A hand-over to a tree of 16 per algorithm, which holds index 8.
owner anchor sign owner.sa --count 8 --seq 2 --previous revoke.stmt \
    --next "$(owner anchor record owner.sa -n example.com --count 16 | sed 's/^[^"]*//')" -o next.stmt >/dev/null
cat revoke.stmt next.stmt > bundle.stmt
head -c 9000 /dev/urandom > garbage.stmt

txt() { sed 's/^[^"]*//'; }
cat > data.json <<JSON
{
  "label": "$label",
  "anchor": $(owner anchor record owner.sa -n example.com --count 8 | txt | sed 's/"/\\"/g; s/^/"/; s/$/"/'),
  "proof0": $(owner anchor proof owner.sa -n example.com -a ML-DSA-65 -i 0 --count 8 | txt | sed 's/"/\\"/g; s/^/"/; s/$/"/'),
  "proof1": $(owner anchor proof owner.sa -n example.com -a ML-DSA-65 -i 1 --count 8 | txt | sed 's/"/\\"/g; s/^/"/; s/$/"/'),
  "attackerAnchor": $(attacker anchor record attacker.sa -n example.com --count 8 | txt | sed 's/"/\\"/g; s/^/"/; s/$/"/'),
  "attackerProof": $(attacker anchor proof attacker.sa -n example.com -a ML-DSA-65 -i 0 --count 8 | txt | sed 's/"/\\"/g; s/^/"/; s/$/"/'),
  "proof8Next": $(owner anchor proof owner.sa -n example.com -a ML-DSA-65 -i 8 --count 16 | txt | sed 's/"/\\"/g; s/^/"/; s/$/"/'),
  "owner0Public": "$(owner inspect owner.sa -a ML-DSA-65 -i 0 | sed -n 's/^public: //p')"
}
JSON
node "$here/anchor_wasm.test.cjs" "$WASM_NODE" "$here/../../extensions/firefox/anchor-check.js" "$workdir"
node "$here/extension.test.cjs" "$WASM_NODE" "$here/../../extensions/firefox" "$workdir"
