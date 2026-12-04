#!/bin/sh
# deploy/credential/pkcs11.sh with SoftHSM as the token.
set -eu

: "${ACE:?set ACE to the ace binary}"

here=$(cd "$(dirname "$0")" && pwd)
program="$here/../../deploy/credential/pkcs11.sh"
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"

fail() {
    echo "test_pkcs11_credential: $1" >&2
    exit 1
}

mkdir tokens
printf 'directories.tokendir = %s/tokens\n' "$workdir" > softhsm2.conf
export SOFTHSM2_CONF="$workdir/softhsm2.conf"
softhsm2-util --init-token --free --label ace --pin 1234 --so-pin 5678 >/dev/null
printf 1234 > pin
export ACE_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so ACE_PKCS11_KEY_ID=01 \
    ACE_PKCS11_PIN_FILE="$workdir/pin" ACE_PKCS11_TOKEN=ace ACE_PKCS11_BLOB="$workdir/credential.p11"
ACE_PKCS11_PIN=1234 pkcs11-tool --module "$ACE_PKCS11_MODULE" --login --pin env:ACE_PKCS11_PIN \
    --keygen --key-type AES:32 --id 01 --label ace-credential --sensitive >/dev/null 2>&1

sh "$program" seal
[ "$(wc -c < credential.p11)" -eq 92 ] || fail "unexpected blob size"
sh "$program" seal 2>/dev/null && fail "seal overwrote the blob"
ln -s "$workdir/elsewhere" planted.p11
ACE_PKCS11_BLOB="$workdir/planted.p11" sh "$program" seal 2>/dev/null && fail "seal replaced a symlink"
[ ! -e elsewhere ] || fail "seal wrote through a symlink"
[ -z "$(ls | grep -E '^(credential|planted)\.p11\.' || true)" ] || fail "seal left temporary files: $(ls)"
[ "$(sh "$program" | wc -c)" -eq 64 ] || fail "decrypted credential is not 64 hex characters"
[ "$(sh "$program")" = "$(sh "$program")" ] || fail "credential changed between reads"

export ACE_CRED_SOURCE="exec:$program"
"$ACE" init -o identity.sa --profile mobile >/dev/null
first=$("$ACE" inspect identity.sa -a Ed25519 | grep '^public:')
[ "$("$ACE" inspect identity.sa -a Ed25519 | grep '^public:')" = "$first" ] || fail "identity changed"

# Rotating from a passphrase to the token keeps every key.
env -u ACE_CRED_SOURCE ACE_PASSPHRASE=old-passphrase "$ACE" init -o old.sa --profile mobile >/dev/null
before=$(env -u ACE_CRED_SOURCE ACE_PASSPHRASE=old-passphrase "$ACE" inspect old.sa -a Ed25519 | grep '^public:')
env -u ACE_CRED_SOURCE ACE_PASSPHRASE=old-passphrase ACE_CRED_SOURCE_NEW="exec:$program" \
    "$ACE" rotate old.sa new.sa --profile mobile >/dev/null
[ "$("$ACE" inspect new.sa -a Ed25519 | grep '^public:')" = "$before" ] || fail "rotation changed the identity"

# A wrong PIN or a changed blob gives no credential.
printf 9999 > bad-pin
if ACE_PKCS11_PIN_FILE="$workdir/bad-pin" "$ACE" inspect identity.sa >/dev/null 2>&1; then
    fail "opened with a wrong PIN"
fi
cp credential.p11 good.p11
last=$(tail -c 1 credential.p11 | od -An -tu1 | tr -d ' ')
head -c 91 good.p11 > credential.p11
printf "\\$(printf %o $(( (last + 1) % 256 )))" >> credential.p11
if "$ACE" inspect identity.sa >/dev/null 2>&1; then
    fail "opened with a changed blob"
fi

echo "test_pkcs11_credential: ok"
