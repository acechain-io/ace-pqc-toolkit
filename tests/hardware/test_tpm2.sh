#!/bin/sh
# The tpm2: credential source against swtpm. The swtpm log records every
# command and response, which is what a probe on the bus to a discrete TPM
# would see, so the test checks that the credential never appears there.
set -eu

: "${ACE:?set ACE to the ace binary}"

workdir=$(mktemp -d)
cleanup() {
    [ ! -f "$workdir/swtpm.pid" ] || kill "$(cat "$workdir/swtpm.pid")" 2>/dev/null || true
    rm -rf "$workdir"
}
trap cleanup EXIT
cd "$workdir"

fail() {
    echo "test_tpm2: $1" >&2
    exit 1
}

swtpm socket --tpm2 --tpmstate dir="$workdir" --flags not-need-init,startup-clear \
    --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
    --log file="$workdir/swtpm.log",level=20 --pid file="$workdir/swtpm.pid" --daemon
export TPM2TOOLS_TCTI=swtpm:port=2321

credential=ace-tpm2-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
credential_hex=$(printf %s "$credential" | od -An -tx1 | tr -d ' \n' | tr a-f A-F)

mark() { wc -l < swtpm.log; }
# Hex dump lines written since line $1, joined into one string.
leaked_since() {
    tail -n +"$1" swtpm.log | grep -E '^( [0-9A-F]{2})+ *$' | tr -d ' \n' | grep -q "$credential_hex"
}

# Enrollment: a salting key with its name saved, and the credential sealed
# under PCR 7 and, separately, with no policy.
tpm2_createprimary -C o -G ecc -c srk.ctx -Q
tpm2_evictcontrol -C o -c srk.ctx 0x81000001 -Q
tpm2_flushcontext -t
tpm2_readpublic -c 0x81000001 -n "$workdir/srk.name" -Q
tpm2_startauthsession -S policy.ctx
tpm2_policypcr -S policy.ctx -l sha256:7 -L pcr.policy -Q
tpm2_flushcontext policy.ctx
seal() {
    printf %s "$credential" | tpm2_create -C 0x81000001 -a "fixedtpm|fixedparent$2" -i- \
        -u sealed.pub -r sealed.priv $3 -Q
    tpm2_load -C 0x81000001 -u sealed.pub -r sealed.priv -c sealed.ctx -Q
    tpm2_evictcontrol -C o -c sealed.ctx "$1" -Q
    tpm2_flushcontext -t
}
seal 0x81000002 "" "-L pcr.policy"
seal 0x81000003 "|userwithauth" ""

ACE_PASSPHRASE=$credential "$ACE" init -o identity.sa --profile mobile >/dev/null
expected=$(ACE_PASSPHRASE=$credential "$ACE" inspect identity.sa -a Ed25519 | grep '^public:')

# The way ace read the credential before: tpm2_unseal with its own session.
start=$(mark)
[ "$(tpm2_unseal -c 0x81000002 -p pcr:sha256:7)" = "$credential" ] || fail "plain unseal failed"
leaked_since "$start" || fail "the log does not show a plain unseal, so it cannot show a leak"

for source in \
    "tpm2:0x81000002,0x81000001,$workdir/srk.name,pcr:sha256:7" \
    "tpm2:0x81000003,0x81000001,$workdir/srk.name"
do
    start=$(mark)
    got=$(ACE_CRED_SOURCE=$source "$ACE" inspect identity.sa -a Ed25519 | grep '^public:') \
        || fail "unseal failed: $source"
    [ "$got" = "$expected" ] || fail "wrong identity: $source"
    if leaked_since "$start"; then
        fail "credential crossed the bus in clear: $source"
    fi
done
[ -z "$(ls -A "${TMPDIR:-/tmp}" | grep '^ace-tpm2-' || true)" ] || fail "session directory left behind"

# SIGTERM while the session is open: ace finishes the unseal, flushes the
# session and removes its directory, and only then exits. A slow stand-in for
# tpm2_unseal holds the session open long enough.
mkdir -p shim tmp
printf '#!/bin/sh\nsleep 2\nexec %s "$@"\n' "$(command -v tpm2_unseal)" > shim/tpm2_unseal
chmod 755 shim/tpm2_unseal
PATH="$workdir/shim:$PATH" TMPDIR="$workdir/tmp" \
    ACE_CRED_SOURCE="tpm2:0x81000003,0x81000001,$workdir/srk.name" "$ACE" inspect identity.sa >/dev/null 2>&1 &
ace_pid=$!
sleep 1
kill -TERM "$ace_pid"
wait "$ace_pid" 2>/dev/null || true
[ -z "$(ls -A tmp)" ] || fail "SIGTERM left the session directory behind: $(ls tmp)"
[ -z "$(tpm2_getcap handles-saved-session)$(tpm2_getcap handles-loaded-session)" ] ||
    fail "SIGTERM left a TPM session open"

# A salting key with another name is refused before anything is unsealed.
cp srk.name other.name
printf '\001' | dd of=other.name bs=1 seek=10 conv=notrunc 2>/dev/null
if ACE_CRED_SOURCE="tpm2:0x81000002,0x81000001,$workdir/other.name,pcr:sha256:7" \
    "$ACE" inspect identity.sa >/dev/null 2>&1; then
    fail "a salting key with the wrong name was used"
fi

# A changed PCR 7 makes the TPM refuse.
tpm2_pcrextend 7:sha256=0000000000000000000000000000000000000000000000000000000000000000
if ACE_CRED_SOURCE="tpm2:0x81000002,0x81000001,$workdir/srk.name,pcr:sha256:7" \
    "$ACE" inspect identity.sa >/dev/null 2>&1; then
    fail "unsealed after PCR 7 changed"
fi

echo "test_tpm2: ok"
