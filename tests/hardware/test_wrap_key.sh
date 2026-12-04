#!/bin/sh
# ace wrap-key. P-256 is imported into SoftHSM, checked to be non-extractable,
# and must sign for the public key ace derives. Ed25519 is unwrapped with
# OpenSSL, because pkcs11-tool cannot unwrap an Ed25519 key.
#
# SoftHSM cannot unwrap with RSA-OAEP over SHA-256, so the RSA key stands in
# for the HSM's and its part is decrypted by OpenSSL. The AES key then goes
# into the token to unwrap the private key. Only a test may do that: on a
# real HSM the AES key never leaves it.
set -eu

: "${ACE:?set ACE to the ace binary}"

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"

fail() {
    echo "test_wrap_key: $1" >&2
    exit 1
}

mkdir tokens
printf 'directories.tokendir = %s/tokens\n' "$workdir" > softhsm2.conf
export SOFTHSM2_CONF="$workdir/softhsm2.conf"
PKCS11_PROVIDER_MODULE=/usr/lib/softhsm/libsofthsm2.so
softhsm2-util --init-token --free --label ace --pin 1234 --so-pin 5678 >/dev/null
export P11PIN=1234
p11() { pkcs11-tool --module "$PKCS11_PROVIDER_MODULE" --login --pin env:P11PIN "$@" </dev/null; }
unhex() { perl -e 'print pack("H*", shift)' "$1"; }

export ACE_PASSPHRASE=wrap-key-test
"$ACE" init -o identity.sa --profile mobile >/dev/null
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out hsm.pem 2>/dev/null
openssl pkey -in hsm.pem -pubout -outform DER -out hsm.der
digest=$(sha256sum hsm.der | cut -c1-64)

# Returns the AES key of a wrapped file in hex, and leaves the rest in $1.kwp.
open_rsa_part() {
    bytes=$(sed -n 's/^rsa-oaep-bytes: //p' "$1.out")
    [ "$bytes" = 384 ] || fail "unexpected RSA part length $bytes"
    head -c "$bytes" "$1" > "$1.rsa"
    tail -c +$((bytes + 1)) "$1" > "$1.kwp"
    openssl pkeyutl -decrypt -inkey hsm.pem -pkeyopt rsa_padding_mode:oaep \
        -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 -in "$1.rsa" |
        od -An -tx1 | tr -d ' \n'
}

# P-256 through the token.
"$ACE" wrap-key identity.sa -a P-256 -d signing -i 4 --to hsm.der --to-sha256 "$digest" \
    -o p256.wrapped > p256.wrapped.out
aes=$(open_rsa_part p256.wrapped)
unhex "$aes" > aes.bin
p11 --write-object aes.bin --type secrkey --key-type AES:32 --id 20 --usage-wrap >/dev/null 2>&1
p11 --unwrap -m AES-KEY-WRAP-PAD --id 20 -i p256.wrapped.kwp --key-type EC:prime256v1 \
    --application-id 10 --application-label imported --sensitive >/dev/null 2>&1 ||
    fail "SoftHSM did not unwrap the P-256 key"
p11 --list-objects --type privkey 2>/dev/null | grep -A5 'label: *imported' > attrs
grep -q 'Access: *sensitive' attrs || fail "imported key is not sensitive"
if p11 --wrap -m AES-KEY-WRAP-PAD --id 20 --application-id 10 -o out.bin >/dev/null 2>&1; then
    fail "the token let the imported key out"
fi

public=$(sed -n 's/^public: //p' p256.wrapped.out)
[ "$public" = "$("$ACE" inspect identity.sa -a P-256 -d signing -i 4 | sed -n 's/^public: //p')" ] ||
    fail "wrap-key printed another public key than inspect"
unhex "3059301306072a8648ce3d020106082a8648ce3d030107034200$public" > p256.pub.der
openssl pkey -pubin -inform DER -in p256.pub.der -out p256.pub.pem
echo "signed in the token" > message
# SoftHSM crashes OpenSSL at exit unless the provider skips C_Finalize.
cat > pkcs11.cnf <<CNF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
pkcs11-module-path = $PKCS11_PROVIDER_MODULE
pkcs11-module-quirks = no-deinit
activate = 1
CNF
OPENSSL_CONF=pkcs11.cnf timeout 30 openssl dgst -sha256 \
    -sign "pkcs11:token=ace;id=%10;type=private?pin-value=1234" -out message.sig message </dev/null
openssl dgst -sha256 -verify p256.pub.pem -signature message.sig message >/dev/null ||
    fail "the imported key is not the derived key"

# Ed25519 through OpenSSL.
"$ACE" wrap-key identity.sa -a Ed25519 -d signing --to hsm.der --to-sha256 "$digest" \
    -o ed.wrapped > ed.wrapped.out
aes=$(open_rsa_part ed.wrapped)
openssl enc -d -id-aes256-wrap-pad -K "$aes" -iv A65959A6 -in ed.wrapped.kwp -out ed.p8.der
got=$(openssl pkey -inform DER -in ed.p8.der -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')
[ "$got" = "$(sed -n 's/^public: //p' ed.wrapped.out)" ] || fail "Ed25519 key does not match"
[ "$got" = "$("$ACE" inspect identity.sa -a Ed25519 -d signing | sed -n 's/^public: //p')" ] ||
    fail "Ed25519 key is not the derived key"

# Refusals.
if "$ACE" wrap-key identity.sa -a P-256 -d signing --to hsm.der \
    --to-sha256 0000000000000000000000000000000000000000000000000000000000000000 -o x 2>/dev/null; then
    fail "a key with another digest was used"
fi
if "$ACE" wrap-key identity.sa -a ML-DSA-65 -d signing --to hsm.der --to-sha256 "$digest" -o x 2>/dev/null; then
    fail "an ML-DSA key was wrapped with RSA"
fi
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null | openssl pkey -pubout -outform DER -out small.der
if "$ACE" wrap-key identity.sa -a P-256 -d signing --to small.der \
    --to-sha256 "$(sha256sum small.der | cut -c1-64)" -o x 2>/dev/null; then
    fail "a 2048-bit RSA key was accepted"
fi
if "$ACE" wrap-key identity.sa -a P-256 -d signing --to hsm.der --to-sha256 "$digest" -o p256.wrapped >/dev/null 2>&1; then
    fail "an existing file was overwritten"
fi
[ ! -e x ] || fail "a refused wrap left a file"

echo "test_wrap_key: ok"
