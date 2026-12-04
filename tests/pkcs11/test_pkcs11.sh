#!/bin/sh
# The PKCS#11 module (crates/ace-pkcs11) with pkcs11-tool and OpenSSL's
# pkcs11-provider: derived P-256, Ed25519 and ML-DSA-65 keys through aced,
# RSA and P-384 keys held by the held_key_agent example, and an Ed25519 key
# from the artifact itself. Public keys must be the agents' keys, every
# mechanism's signatures must verify with OpenSSL, and what the module or
# aced does not allow must be refused.
set -eu

: "${OPENSSL:?set OPENSSL to the OpenSSL 3.5 binary}"
: "${ACE:?set ACE to the ace binary}"
: "${ACED:?set ACED to the aced binary}"
: "${HELD_AGENT:?set HELD_AGENT to the held_key_agent example}"
: "${PKCS11_MODULE:?set PKCS11_MODULE to libace_pkcs11.so}"
: "${P11_CHECK:?set P11_CHECK to the p11_check example}"
: "${PKCS11_PROVIDER:?set PKCS11_PROVIDER to OpenSSL pkcs11-provider (pkcs11.so)}"
PKCS11_TOOL=${PKCS11_TOOL:-pkcs11-tool}

workdir=$(mktemp -d)
pids=
trap 'for p in $pids; do kill "$p" 2>/dev/null || true; done; rm -rf "$workdir"' EXIT
cd "$workdir"
fail() {
    echo "test_pkcs11: $1" >&2
    exit 1
}
wait_for() { # pattern file
    for _ in $(seq 50); do grep -q "$1" "$2" 2>/dev/null && return 0; sleep 0.1; done
    fail "timed out waiting for $1 in $2"
}
hex() { od -An -tx1 | tr -d ' \n'; }
unhex() { perl -e 'local $/; $_ = <STDIN>; s/\s//g; print pack("H*", $_)'; }
tool() { "$PKCS11_TOOL" --module "$PKCS11_MODULE" "$@" 2>> tool.log; }

# The derived keys are served by aced; the module has no artifact or passphrase.
passphrase=pkcs11-test
ACE_PASSPHRASE=$passphrase "$ACE" init -o identity.sa --profile mobile >/dev/null
derived() { ACE_PASSPHRASE=$passphrase "$ACE" inspect identity.sa -a "$1" | sed -n 's/^public: //p'; }
me=$(id -u)
cat > policy <<POLICY
uid=$me ops=public,sign alg=P-256 domain=tls-server index=0
uid=$me ops=public,sign alg=Ed25519 domain=tls-server index=0
uid=$me ops=public,sign alg=ML-DSA-65 domain=tls-server index=0
uid=$me ops=public alg=Ed25519 domain=signing index=0
POLICY
ACE_PASSPHRASE=$passphrase "$ACED" --sa identity.sa --socket "$workdir/aced.sock" --policy policy 2> aced.log &
pids="$pids $!"
wait_for serving aced.log

"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem 2>/dev/null
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.pem 2>/dev/null
for k in rsa p384; do
    "$OPENSSL" pkcs8 -topk8 -nocrypt -in $k.pem -outform DER -out $k.der
    "$OPENSSL" pkey -in $k.pem -pubout -out $k.expected.pub
done
"$HELD_AGENT" "$workdir/held.sock" RSA=rsa.der P-384=p384.der > agent.log 2>&1 &
pids="$pids $!"
wait_for serving agent.log

aced="ace://agent=$workdir/aced.sock?id=default"
held="ace://agent=$workdir/held.sock?id=default"
cat > ace-pkcs11.conf <<CONF
# label=NAME uri=ace://...
label=p256 uri=$aced&alg=P-256&domain=tls-server&index=0
label=ed25519 uri=$aced&alg=Ed25519&domain=tls-server&index=0
label=mldsa65 uri=$aced&alg=ML-DSA-65&domain=tls-server&index=0
label=denied uri=$aced&alg=Ed25519&domain=signing&index=0
label=rsa uri=$held&alg=RSA&domain=tls-server&index=0
label=p384 uri=$held&alg=P-384&domain=tls-server&index=0
CONF
export ACE_PKCS11_CONFIG="$workdir/ace-pkcs11.conf"
unset ACE_PASSPHRASE ACE_CRED_SOURCE

# Objects: a private and a public key per label.
tool --list-objects > objects || fail "list objects"
for label in p256 ed25519 mldsa65 denied rsa p384; do
    [ "$(grep -c "label: *$label\$" objects)" = 2 ] || fail "$label: expected a private and a public key object"
done
grep -q "Access: *sensitive, always sensitive, never extractable" objects || fail "private keys are not marked sensitive"
# pkcs11-tool picks the signing key by CKA_ID.
id_of() {
    awk -v l="$1" '/^Private Key Object/ { p = 1 } /^Public Key Object/ { p = 0 }
        p && $1 == "label:" { m = ($2 == l) } p && m && $1 == "ID:" { print $2; exit }' objects
}
tool --list-mechanisms > mechanisms || fail "list mechanisms"
for m in ECDSA ECDSA-SHA256 RSA-PKCS SHA256-RSA-PKCS RSA-PKCS-PSS SHA384-RSA-PKCS-PSS EDDSA mechtype-0x1D; do
    grep -q "^  $m, .*sign" mechanisms || fail "mechanism $m is not listed"
done

# Public keys are the agents' keys; CKA_ID is the SHA-1 of the public key.
for label in p256 ed25519 rsa p384; do
    tool --read-object --type pubkey --label $label -o $label.read || fail "$label: read public key"
    "$OPENSSL" pkey -pubin -in $label.read -out $label.pub || fail "$label: public key does not parse"
done
for k in p256 ed25519; do
    alg=$([ $k = p256 ] && echo P-256 || echo Ed25519)
    case "$("$OPENSSL" pkey -pubin -in $k.pub -outform DER | hex)" in
        *"$(derived $alg)") ;;
        *) fail "$k: the public key is not the derived one" ;;
    esac
done
for k in rsa p384; do
    cmp -s $k.pub $k.expected.pub || fail "$k: the public key is not the agent's"
done
mldsa=$("$P11_CHECK" "$PKCS11_MODULE" value mldsa65) || fail "read the ML-DSA-65 public key"
[ "$mldsa" = "$(derived ML-DSA-65)" ] || fail "mldsa65: the public key is not the derived one"
# SubjectPublicKeyInfo for ML-DSA-65 (RFC 9881) around the raw key.
echo "308207b2300b0609608648016503040312038207a100$mldsa" | unhex > mldsa65.der
"$OPENSSL" pkey -pubin -inform DER -in mldsa65.der -out mldsa65.pub || fail "ML-DSA-65 public key"
sha1() { unhex | "$OPENSSL" dgst -sha1 -r | cut -d' ' -f1; }
[ "$(id_of p256)" = "$(derived P-256 | sha1)" ] || fail "p256: CKA_ID is not the SHA-1 of the EC point"
[ "$(id_of mldsa65)" = "$(echo "$mldsa" | sha1)" ] || fail "mldsa65: CKA_ID is not the SHA-1 of the public key"

# Every mechanism; each signature verifies with OpenSSL against the public key.
printf 'signed through PKCS#11' > msg
for h in sha256 sha384 sha512; do "$OPENSSL" dgst -$h -binary msg > $h.digest; done
sign() { # label mechanism input output [pkcs11-tool options]
    label=$1 mech=$2 in=$3 sig=$4
    shift 4
    tool --sign --id "$(id_of "$label")" -m "$mech" -i "$in" -o "$sig" "$@" || fail "$label: $mech failed"
}
verify_digest() { # pub digest-name digest sig [pkeyutl options]
    pub=$1 h=$2 digest=$3 sig=$4
    shift 4
    "$OPENSSL" pkeyutl -verify -pubin -inkey "$pub" -in "$digest" -sigfile "$sig" -pkeyopt digest:"$h" "$@" \
        >/dev/null || fail "$sig does not verify"
}
for k in p256 p384; do
    for h in sha256 sha384 sha512; do
        sign $k ECDSA $h.digest $k.$h.raw --signature-format openssl
        verify_digest $k.pub $h $h.digest $k.$h.raw
        H=$(echo $h | tr a-z A-Z)
        sign $k ECDSA-$H msg $k.$h.sig --signature-format openssl
        "$OPENSSL" dgst -$h -verify $k.pub -signature $k.$h.sig msg >/dev/null || fail "$k ECDSA-$H does not verify"
    done
done
# PKCS#1 v1.5: CKM_RSA_PKCS takes a DigestInfo.
printf '3031300d060960864801650304020105000420' | unhex | cat - sha256.digest > sha256.info
sign rsa RSA-PKCS sha256.info rsa.pkcs1.raw
verify_digest rsa.pub sha256 sha256.digest rsa.pkcs1.raw
for h in sha256 sha384 sha512; do
    H=$(echo $h | tr a-z A-Z)
    sign rsa $H-RSA-PKCS msg rsa.$h.pkcs1
    "$OPENSSL" dgst -$h -verify rsa.pub -signature rsa.$h.pkcs1 msg >/dev/null || fail "$H-RSA-PKCS does not verify"
    sign rsa RSA-PKCS-PSS $h.digest rsa.$h.pss.raw --hash-algorithm $H --mgf MGF1-$H
    verify_digest rsa.pub $h $h.digest rsa.$h.pss.raw -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:digest
    sign rsa $H-RSA-PKCS-PSS msg rsa.$h.pss
    "$OPENSSL" dgst -$h -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -verify rsa.pub \
        -signature rsa.$h.pss msg >/dev/null || fail "$H-RSA-PKCS-PSS does not verify"
done
sign ed25519 EDDSA msg ed25519.sig
"$OPENSSL" pkeyutl -verify -pubin -inkey ed25519.pub -rawin -in msg -sigfile ed25519.sig >/dev/null ||
    fail "EDDSA does not verify"
"$P11_CHECK" "$PKCS11_MODULE" mldsa mldsa65 pkcs11-context < msg > mldsa65.sig || fail "ML-DSA-65 sign"
"$OPENSSL" pkeyutl -verify -pubin -inkey mldsa65.pub -rawin -in msg -sigfile mldsa65.sig \
    -pkeyopt context-string:pkcs11-context >/dev/null || fail "ML-DSA-65 does not verify"
if "$OPENSSL" pkeyutl -verify -pubin -inkey mldsa65.pub -rawin -in msg -sigfile mldsa65.sig >/dev/null 2>&1; then
    fail "the ML-DSA-65 context was ignored"
fi

# Refusals: what the module would have to sign differently, and what aced denies.
refused() { # expected-error label mechanism input [options]
    expected=$1 label=$2 mech=$3 in=$4
    shift 4
    : > tool.log
    if tool --sign --id "$(id_of "$label")" -m "$mech" -i "$in" -o refused.sig "$@"; then
        fail "$label with $mech was allowed"
    fi
    grep -q "$expected" tool.log || { cat tool.log >&2; fail "$label with $mech: expected $expected"; }
}
refused CKR_MECHANISM_PARAM_INVALID rsa RSA-PKCS-PSS sha256.digest --hash-algorithm SHA256 --mgf MGF1-SHA256 --salt-len 20
refused CKR_MECHANISM_PARAM_INVALID rsa RSA-PKCS-PSS sha256.digest --hash-algorithm SHA256 --mgf MGF1-SHA512
refused CKR_MECHANISM_INVALID rsa SHA1-RSA-PKCS msg
refused CKR_MECHANISM_INVALID p256 ECDSA-SHA1 msg
refused CKR_DATA_INVALID rsa RSA-PKCS sha256.digest
printf '3021300906052b0e03021a05000414' | unhex | cat - sha256.digest | head -c 35 > sha1.info
refused CKR_DATA_INVALID rsa RSA-PKCS sha1.info
refused CKR_DATA_LEN_RANGE p256 ECDSA sha1.info
refused CKR_KEY_TYPE_INCONSISTENT p256 SHA256-RSA-PKCS msg
# aced allows only public for this key; CKR_FUNCTION_REJECTED is 0x200.
refused "(0x200)" denied EDDSA msg
grep -q 'denied .*op=Sign alg=Ed25519 domain="signing"' aced.log || fail "aced did not log the denial"
# Exact return codes, the attribute and signature length protocols, threads.
"$P11_CHECK" "$PKCS11_MODULE" checks p256 mldsa65 > checks.log || fail "p11_check checks"

# An Ed25519 key from the artifact itself signs exactly as aced does.
echo "label=direct uri=ace://sa=$workdir/identity.sa?alg=Ed25519&domain=tls-server&index=0" > direct.conf
ACE_PKCS11_CONFIG="$workdir/direct.conf" ACE_PASSPHRASE=$passphrase \
    "$PKCS11_TOOL" --module "$PKCS11_MODULE" --sign -m EDDSA --id "$(id_of ed25519)" -i msg -o direct.sig \
    2>> tool.log || fail "sign with an ace://sa= key"
cmp -s direct.sig ed25519.sig || fail "the ace://sa= key signs differently from aced"
if ACE_PKCS11_CONFIG="$workdir/direct.conf" "$PKCS11_TOOL" --module "$PKCS11_MODULE" -O >/dev/null 2>&1; then
    fail "an ace://sa= key was opened without the credential"
fi

# OpenSSH reads the keys it supports.
ssh-keygen -D "$PKCS11_MODULE" > ssh.keys 2>/dev/null || fail "ssh-keygen -D"
grep -qF "$(ssh-keygen -i -m PKCS8 -f p256.pub)" ssh.keys || fail "ssh-keygen -D: P-256 key"
grep -qF "$(ssh-keygen -i -m PKCS8 -f rsa.pub)" ssh.keys || fail "ssh-keygen -D: RSA key"

# OpenSSL's pkcs11-provider: certificates and TLS handshakes with pkcs11: URIs.
cat > openssl.cnf <<CNF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
alg_section = algorithm_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = $PKCS11_PROVIDER
pkcs11-module-path = $PKCS11_MODULE
activate = 1
[algorithm_sect]
default_properties = "?provider=default"
CNF
export OPENSSL_CONF="$workdir/openssl.cnf"
port=$((19000 + $$ % 1000))
handshake() { # label expected-signature-type
    key="pkcs11:token=ACE;object=$1;type=private"
    "$OPENSSL" req -new -x509 -key "$key" -subj "/CN=pkcs11.test" -days 1 -out $1.crt 2>/dev/null ||
        fail "$1: certificate"
    "$OPENSSL" verify -CAfile $1.crt $1.crt >/dev/null || fail "$1: certificate does not verify"
    "$OPENSSL" x509 -in $1.crt -noout -pubkey > $1.crt.pub
    cmp -s $1.pub $1.crt.pub || fail "$1: the certificate is not for the key"
    "$OPENSSL" s_server -accept "127.0.0.1:$port" -cert $1.crt -key "$key" -naccept 1 -www > server.log 2>&1 &
    server=$!
    wait_for ACCEPT server.log
    "$OPENSSL" s_client -connect "127.0.0.1:$port" -CAfile $1.crt -verify_return_error -tls1_3 \
        </dev/null > client.log 2>&1 || true
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
    grep -q "Verify return code: 0 (ok)" client.log && grep -q "Peer signature type: $2" client.log ||
        { cat client.log server.log >&2; fail "$1: TLS handshake"; }
}
handshake p256 ecdsa_secp256r1_sha256
handshake rsa rsa_pss_rsae_sha256

echo "test_pkcs11: ok"
