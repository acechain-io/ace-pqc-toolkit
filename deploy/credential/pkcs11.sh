#!/bin/sh
# Credential program for ACE_CRED_SOURCE=exec:/opt/ace/libexec/pkcs11.sh
#
# Decrypts the credential with an AES-256 key that stays in a PKCS#11 token,
# such as an HSM, and prints it. The file holds IV(12) || AES-GCM ciphertext.
#
#   ACE_PKCS11_MODULE    the token's PKCS#11 library
#   ACE_PKCS11_KEY_ID    CKA_ID of the AES key, in hex
#   ACE_PKCS11_PIN_FILE  file holding the user PIN
#   ACE_PKCS11_TOKEN     token label, if the module has more than one token
#   ACE_PKCS11_BLOB      encrypted credential, default /etc/ace/credential.p11
#
# "pkcs11.sh seal" encrypts a new random credential into ACE_PKCS11_BLOB
# without printing it. Then switch to it with
#   ACE_CRED_SOURCE_NEW=exec:/opt/ace/libexec/pkcs11.sh ace rotate IN OUT
set -eu

blob=${ACE_PKCS11_BLOB:-/etc/ace/credential.p11}
aad=4143452d435245442d5631 # "ACE-CRED-V1"
ACE_PKCS11_PIN=$(cat "$ACE_PKCS11_PIN_FILE")
export ACE_PKCS11_PIN

# The PIN goes through the environment: arguments are visible to other users.
p11() {
    pkcs11-tool --module "$ACE_PKCS11_MODULE" ${ACE_PKCS11_TOKEN:+--token-label "$ACE_PKCS11_TOKEN"} \
        --login --pin env:ACE_PKCS11_PIN --id "$ACE_PKCS11_KEY_ID" -m AES-GCM \
        --aad "$aad" --tag-bits-len 128 "$@"
}
hex() { od -An -tx1 | tr -d ' \n'; }

case "${1:-}" in
"")
    iv=$(head -c 12 "$blob" | hex)
    [ ${#iv} -eq 24 ] || { echo "pkcs11.sh: $blob is too short" >&2; exit 1; }
    # Progress lines go to standard error; standard output is the credential.
    tail -c +13 "$blob" | p11 --decrypt --iv "$iv" -i /dev/stdin -o /dev/stdout
    ;;
seal)
    umask 077
    # Unpredictable names: a name others can guess lets them plant a symlink.
    tmp=$(mktemp "$blob.XXXXXX")
    ct=$(mktemp "$blob.XXXXXX")
    trap 'rm -f "$tmp" "$ct"' EXIT
    head -c 12 /dev/urandom > "$tmp"
    iv=$(hex < "$tmp")
    # 32 random bytes as hex, so the credential has no newline in it.
    # pkcs11-tool truncates its output file, so it gets one of its own.
    head -c 32 /dev/urandom | hex |
        p11 --encrypt --iv "$iv" -i /dev/stdin -o "$ct" >/dev/null 2>&1
    cat "$ct" >> "$tmp"
    [ "$(wc -c < "$tmp")" -eq $((12 + 64 + 16)) ] || { echo "pkcs11.sh: encryption failed" >&2; exit 1; }
    # ln never replaces an existing name, a symlink included.
    ln "$tmp" "$blob" 2>/dev/null || { echo "pkcs11.sh: $blob exists" >&2; exit 1; }
    ;;
*)
    echo "usage: pkcs11.sh [seal]" >&2
    exit 2
    ;;
esac
