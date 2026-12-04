#!/bin/sh
set -eu

: "${OPENSSL:?set OPENSSL to the OpenSSL 3.5 binary}"
: "${ACE:?set ACE to the ace binary}"
: "${ACED:?set ACED to the aced binary}"
: "${PROVIDER:?set PROVIDER to ace_provider.so or .dylib}"
: "${FFI_DIR:?set FFI_DIR to the directory containing libace_ffi}"

workdir=$(mktemp -d)
aced_pid=
server_pid=
cleanup() {
    [ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true
    [ -z "$aced_pid" ] || kill -9 "$aced_pid" 2>/dev/null || true
    rm -rf "$workdir"
}
trap cleanup EXIT

if [ "$(uname -s)" = "Darwin" ]; then
    export DYLD_LIBRARY_PATH="${FFI_DIR}${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
else
    export LD_LIBRARY_PATH="${FFI_DIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

cat > "$workdir/openssl.cnf" <<CNF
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
export OPENSSL_CONF="$workdir/openssl.cnf"

fail() {
    echo "test_aced: $1" >&2
    cat "$workdir/aced.log" >&2
    exit 1
}

sock="$workdir/aced.sock"
sa="$workdir/identity.sa"
passphrase=aced-integration-test
unset ACE_PASSPHRASE ACE_CRED_SOURCE

start_aced() {
    : > "$workdir/aced.log"
    ACE_PASSPHRASE=$passphrase "$ACED" --sa "$sa" --socket "$sock" \
        --policy "$workdir/policy" "$@" 2> "$workdir/aced.log" &
    aced_pid=$!
    i=0
    until grep -q "serving" "$workdir/aced.log"; do
        kill -0 "$aced_pid" 2>/dev/null || fail "aced did not start"
        i=$((i + 1))
        [ "$i" -lt 100 ] || fail "aced was not ready in time"
        sleep 0.1
    done
}

stop_aced() {
    kill -9 "$aced_pid"
    wait "$aced_pid" 2>/dev/null || true
    aced_pid=
}

uri() {
    echo "ace://agent=$sock?id=${4:-default}&alg=$1&domain=$2&index=$3"
}

sign() {
    "$OPENSSL" pkeyutl -sign -inkey "$1" -rawin -in "$workdir/msg" -out "$2" 2> "$workdir/err"
}

refused() {
    if sign "$1" "$workdir/refused.sig"; then
        fail "$2 was allowed"
    fi
    grep -q "$3" "$workdir/err" || { cat "$workdir/err" >&2; fail "$2: expected '$3'"; }
}

printf 'ace' > "$workdir/msg"
ACE_PASSPHRASE=$passphrase "$ACE" init -o "$sa" --profile mobile > /dev/null
for alg in ML-DSA-65 ML-DSA-87 Ed25519; do
    ACE_PASSPHRASE=$passphrase sign "ace://sa=$sa?alg=$alg&domain=tls-server&index=0" "$workdir/$alg.direct"
done

me=$(id -u)
cat > "$workdir/policy" <<POLICY
uid=$me ops=public,sign alg=ML-DSA-65 domain=tls-server index=0
uid=$me ops=public,sign alg=ML-DSA-87 domain=tls-server index=0
uid=$me ops=public,sign alg=Ed25519 domain=tls-server index=0
uid=$me ops=public alg=Ed25519 domain=authentication index=0
uid=$me ops=public,decapsulate alg=ML-KEM-768 domain=encryption index=0
POLICY
start_aced
# The client side has neither the passphrase nor the artifact from here on.
mv "$sa" "$sa.away"

for alg in ML-DSA-65 ML-DSA-87 Ed25519; do
    sign "$(uri $alg tls-server 0)" "$workdir/$alg.agent" || fail "$alg sign failed"
    cmp "$workdir/$alg.direct" "$workdir/$alg.agent" || fail "$alg differs from direct mode"
done

refused "$(uri Ed25519 agent 0)" "another domain" "denied by aced policy"
refused "$(uri Ed25519 tls-server 1)" "another index" "denied by aced policy"
refused "$(uri ML-DSA-44 tls-server 0)" "another algorithm" "denied by aced policy"
refused "$(uri Ed25519 tls-server 0 other)" "another id" "denied by aced policy"
if sign "$(uri Ed25519 authentication 0)" "$workdir/refused.sig"; then
    fail "sign with a public-only rule was allowed"
fi
grep -q 'op=Sign alg=Ed25519 domain="authentication"' "$workdir/aced.log" || fail "denied sign was not logged"
refused "ace://agent=$sock?alg=Ed25519&domain=tls-server&index=0" "missing id" "missing id"

kem=$(uri ML-KEM-768 encryption 0)
"$OPENSSL" pkeyutl -encap -inkey "$kem" -out "$workdir/ct" -secret "$workdir/ss1"
"$OPENSSL" pkeyutl -decap -inkey "$kem" -in "$workdir/ct" -secret "$workdir/ss2"
cmp "$workdir/ss1" "$workdir/ss2" || fail "ML-KEM secrets differ"

key=$(uri ML-DSA-65 tls-server 0)
"$OPENSSL" req -new -x509 -key "$key" -subj "/CN=aced" -days 1 -out "$workdir/aced.crt"
"$OPENSSL" verify -CAfile "$workdir/aced.crt" "$workdir/aced.crt" > /dev/null
"$OPENSSL" s_server -accept 127.0.0.1:18444 -cert "$workdir/aced.crt" -key "$key" \
    -tls1_3 -groups X25519MLKEM768 -www > "$workdir/server.log" 2>&1 &
server_pid=$!
i=0
until grep -q "ACCEPT" "$workdir/server.log"; do
    kill -0 "$server_pid" 2>/dev/null || { cat "$workdir/server.log" >&2; fail "s_server exited"; }
    i=$((i + 1))
    [ "$i" -lt 50 ] || fail "s_server was not ready in time"
    sleep 0.1
done
handshake() {
    "$OPENSSL" s_client -connect 127.0.0.1:18444 -tls1_3 -groups X25519MLKEM768 \
        -CAfile "$workdir/aced.crt" -verify_return_error < /dev/null > "$workdir/client.log" 2>&1
}
handshake || { cat "$workdir/client.log" >&2; fail "TLS handshake failed"; }
grep -q "X25519MLKEM768" "$workdir/client.log" || fail "hybrid group was not negotiated"

# A second aced must not take over a live socket.
mv "$sa.away" "$sa"
if ACE_PASSPHRASE=$passphrase "$ACED" --sa "$sa" --socket "$sock" \
    --policy "$workdir/policy" 2> "$workdir/second.log"; then
    fail "a second aced replaced a live socket"
fi
grep -q "cannot listen" "$workdir/second.log" || fail "second aced failed for another reason"
handshake || fail "the first aced stopped serving"

# Without aced the server process cannot sign. After a restart it can again.
stop_aced
if handshake; then
    fail "handshake succeeded without aced"
fi
[ -S "$sock" ] || fail "expected a stale socket"
start_aced
handshake || { cat "$workdir/client.log" >&2; fail "handshake failed after aced restarted"; }
stop_aced

# A regular file at the socket path is never removed.
rm -f "$sock"
echo keep > "$sock"
if ACE_PASSPHRASE=$passphrase "$ACED" --sa "$sa" --socket "$sock" \
    --policy "$workdir/policy" 2> /dev/null; then
    fail "aced replaced a regular file"
fi
[ "$(cat "$sock")" = keep ] || fail "aced modified a regular file"
rm -f "$sock"

echo "uid=$((me + 1)) ops=public,sign alg=Ed25519 domain=tls-server index=0" > "$workdir/policy"
start_aced
refused "$(uri Ed25519 tls-server 0)" "an unlisted uid" "aced unavailable or connection refused"
grep -q "refused uid=$me " "$workdir/aced.log" || fail "refused uid was not logged"
stop_aced
rm -f "$sock"

# Waits until PATTERN appears N times in the aced log.
wait_log() {
    i=0
    until [ "$(grep -c "$1" "$workdir/aced.log")" -ge "$2" ]; do
        i=$((i + 1))
        [ "$i" -lt 100 ] || fail "aced did not log '$1' $2 times"
        sleep 0.1
    done
}
ed=$(uri Ed25519 tls-server 0)
ml=$(uri ML-DSA-65 tls-server 0)

# SIGHUP reloads the policy: a rule added or removed takes effect without a
# restart, and a policy that does not parse leaves the current one in force.
audit="$workdir/audit.jsonl"
echo "uid=$me ops=public,sign alg=Ed25519 domain=tls-server index=0" > "$workdir/policy"
start_aced --audit "$audit"
sign "$ed" "$workdir/s" || fail "Ed25519 sign failed"
refused "$ml" "ML-DSA-65 before it is granted" "denied by aced policy"
echo "uid=$me ops=public,sign alg=ML-DSA-65 domain=tls-server index=0" >> "$workdir/policy"
kill -HUP "$aced_pid"
wait_log "policy reloaded" 1
sign "$ml" "$workdir/s" || fail "ML-DSA-65 was not granted by a reload"
echo "uid=$me ops=everything" > "$workdir/policy"
kill -HUP "$aced_pid"
wait_log "policy reload refused" 1
sign "$ml" "$workdir/s" || fail "a bad policy replaced the current one"
echo "uid=$me ops=public,sign alg=Ed25519 domain=tls-server index=0" > "$workdir/policy"
kill -HUP "$aced_pid"
wait_log "policy reloaded" 2
refused "$ml" "ML-DSA-65 after it is revoked" "denied by aced policy"
kill -0 "$aced_pid" || fail "aced exited on SIGHUP"

# The audit log has one JSON line per request and per policy change.
msg_sha=$("$OPENSSL" dgst -sha256 -r "$workdir/msg" | cut -c1-64)
i=0
until [ "$(grep -c '"decision":"deny"' "$audit")" -ge 2 ]; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || fail "the audit log does not have both denied requests"
    sleep 0.1
done
grep -q '"decision":"allow"' "$audit" || fail "no allowed request in the audit log"
grep -q "\"uid\":$me" "$audit" || fail "the audit log does not name the caller"
grep -q "$msg_sha" "$audit" || fail "the audit log does not hash the signed data"
[ "$(grep -c '"event":"policy"' "$audit")" -eq 2 ] || fail "the audit log does not have two policy changes"
grep -v '^{.*}$' "$audit" && fail "the audit log has a line that is not a JSON object"
if [ "$(uname -s)" = "Darwin" ]; then mode=$(stat -f %Lp "$audit"); else mode=$(stat -c %a "$audit"); fi
[ "$mode" = 600 ] || fail "the audit log is mode $mode"
stop_aced
rm -f "$sock"

# A SIGHUP while aced is still starting (here, waiting for its credential)
# waits for the server and becomes a reload; it must not end the process,
# which systemd would not restart.
printf '#!/bin/sh\nsleep 1\nprintf %%s %s\n' "$passphrase" > "$workdir/slow-credential"
chmod 700 "$workdir/slow-credential"
: > "$workdir/aced.log"
ACE_CRED_SOURCE="exec:$workdir/slow-credential" "$ACED" --sa "$sa" --socket "$sock" \
    --policy "$workdir/policy" 2> "$workdir/aced.log" &
aced_pid=$!
sleep 0.5
kill -0 "$aced_pid" || fail "aced did not wait for its credential"
kill -HUP "$aced_pid"
wait_log "serving" 1
wait_log "policy reloaded" 1
kill -0 "$aced_pid" || fail "a SIGHUP during unsealing ended aced"
stop_aced
rm -f "$sock"

# A signed policy: aced takes only a policy the administrator signed, and a
# reload only a newer one.
"$ACE" agent-key -o "$workdir/admin.key" > /dev/null
"$ACE" agent-key -o "$workdir/intruder.key" > /dev/null
"$ACE" policy signer "$workdir/admin.key" > "$workdir/admin.pub"
signed="--policy-signer $workdir/admin.pub"
printf 'serial=5\nuid=%s ops=public,sign alg=Ed25519 domain=tls-server index=0\n' "$me" > "$workdir/policy"
if ACE_PASSPHRASE=$passphrase "$ACED" --sa "$sa" --socket "$sock" --policy "$workdir/policy" \
    $signed 2> "$workdir/unsigned.log"; then
    fail "aced took an unsigned policy"
fi
grep -q "policy.sig" "$workdir/unsigned.log" || fail "unsigned policy refused for another reason"
"$ACE" policy sign "$workdir/intruder.key" "$workdir/policy" > /dev/null
if ACE_PASSPHRASE=$passphrase "$ACED" --sa "$sa" --socket "$sock" --policy "$workdir/policy" \
    $signed 2> "$workdir/unsigned.log"; then
    fail "aced took a policy signed by another key"
fi
grep -q "does not verify" "$workdir/unsigned.log" || fail "foreign signature refused for another reason"
rm -f "$sock"
"$ACE" policy sign "$workdir/admin.key" "$workdir/policy" > /dev/null
start_aced $signed
sign "$ed" "$workdir/s" || fail "a signed policy was not applied"
# Changed after signing.
echo "uid=$me ops=public,sign alg=ML-DSA-65 domain=tls-server index=0" >> "$workdir/policy"
kill -HUP "$aced_pid"
wait_log "policy reload refused" 1
refused "$ml" "a rule added after signing" "denied by aced policy"
# Signed, but not newer.
"$ACE" policy sign "$workdir/admin.key" "$workdir/policy" > /dev/null
kill -HUP "$aced_pid"
wait_log "policy reload refused" 2
refused "$ml" "a signed policy with the same serial" "denied by aced policy"
sed 's/^serial=5$/serial=6/' "$workdir/policy" > "$workdir/policy.new"
mv "$workdir/policy.new" "$workdir/policy"
"$ACE" policy sign "$workdir/admin.key" "$workdir/policy" > /dev/null
kill -HUP "$aced_pid"
wait_log "policy reloaded" 1
sign "$ml" "$workdir/s" || fail "a newer signed policy was not applied"
stop_aced

echo "aced ok"
