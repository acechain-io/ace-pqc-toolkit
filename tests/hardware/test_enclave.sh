#!/bin/sh
# aced on vsock, as inside an enclave, with the loopback CID standing in for
# the enclave. Callers prove themselves with keys made by ace agent-key; no
# uid crosses vsock. Needs a container started with --privileged.
set -eu

: "${OPENSSL:?set OPENSSL to the OpenSSL 3.5 binary}"
: "${ACE:?set ACE to the ace binary}"
: "${ACED:?set ACED to the aced binary}"
: "${PROVIDER:?set PROVIDER to ace_provider.so}"
: "${FFI_DIR:?set FFI_DIR to the directory containing libace_ffi}"

workdir=$(mktemp -d)
aced_pid=
cleanup() {
    [ -z "$aced_pid" ] || kill "$aced_pid" 2>/dev/null || true
    rm -rf "$workdir"
}
trap cleanup EXIT
cd "$workdir"

fail() {
    echo "test_enclave: $1" >&2
    [ ! -f aced.log ] || cat aced.log >&2
    exit 1
}

export LD_LIBRARY_PATH="$FFI_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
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
module = $PROVIDER
[algorithm_sect]
default_properties = "?provider=default"
CNF
export OPENSSL_CONF="$workdir/openssl.cnf"

port=$((20000 + $$ % 10000))
# The credential comes from a program, as the attested KMS release would.
printf '#!/bin/sh\necho enclave-credential\n' > release.sh
chmod 700 release.sh
ACE_PASSPHRASE=enclave-credential "$ACE" init -o identity.sa --profile mobile >/dev/null

caller=$("$ACE" agent-key -o caller.key)
other=$("$ACE" agent-key -o other.key)
[ "$("$ACE" agent-key caller.key)" = "$caller" ] || fail "agent-key reads another id"
[ "$caller" != "$other" ] || fail "two keys have one id"
[ "$(stat -c %a caller.key)" = 600 ] || fail "caller key is not mode 600"
echo "$caller ops=public,sign alg=ML-DSA-65 domain=tls-server index=0" > policy.conf
uid_policy="uid=$(id -u) ops=sign alg=ML-DSA-65 domain=tls-server index=0"
echo "$uid_policy" > uid-policy.conf

# Each listener takes only the rules it can check.
if ACE_CRED_SOURCE="exec:$workdir/release.sh" "$ACED" --sa identity.sa --vsock "$port" \
    --policy uid-policy.conf 2>/dev/null; then
    fail "vsock started with uid rules"
fi
if ACE_CRED_SOURCE="exec:$workdir/release.sh" "$ACED" --sa identity.sa --socket "$workdir/s.sock" \
    --policy policy.conf 2>/dev/null; then
    fail "a socket started with key rules"
fi

ACE_CRED_SOURCE="exec:$workdir/release.sh" "$ACED" --sa identity.sa --vsock "$port" \
    --policy policy.conf 2> aced.log &
aced_pid=$!
uri() {
    printf 'ace://agent=vsock:1:%s?id=default&key=%s&alg=ML-DSA-65&domain=tls-server&index=0' "$port" "$1"
}
local_uri="ace://sa=$workdir/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0"
for _ in $(seq 50); do
    "$OPENSSL" pkey -in "$(uri "$workdir/caller.key")" -pubout -out agent.pub 2>/dev/null && break
    sleep 0.1
done
[ -s agent.pub ] || fail "no public key over vsock"
ACE_PASSPHRASE=enclave-credential "$OPENSSL" pkey -in "$local_uri" -pubout -out local.pub
cmp -s agent.pub local.pub || fail "vsock serves another key"

echo "signed in the enclave" > message
"$OPENSSL" pkeyutl -sign -rawin -inkey "$(uri "$workdir/caller.key")" -in message -out message.sig ||
    fail "signing over vsock failed"
"$OPENSSL" pkeyutl -verify -rawin -pubin -inkey local.pub -in message -sigfile message.sig >/dev/null ||
    fail "signature does not verify"

# A key not in the policy is refused.
if "$OPENSSL" pkeyutl -sign -rawin -inkey "$(uri "$workdir/other.key")" -in message -out other.sig 2>/dev/null; then
    fail "a key outside the policy signed"
fi
grep -q "denied key=${other#key=}" aced.log || fail "no denial logged for the other key"

# A caller with no key, which on a socket would be identified by its uid,
# gets nothing: it can only send an unsigned request.
python3 - "$port" <<'PY' || fail "an unsigned request was served"
import socket, struct, sys
s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s.settimeout(5)
s.connect((1, int(sys.argv[1])))
def frame():
    n = struct.unpack(">I", s.recv(4, socket.MSG_WAITALL))[0]
    return s.recv(n, socket.MSG_WAITALL)
assert len(frame()) == 32
def field(b): return struct.pack(">I", len(b)) + b
# A plain version 1 request, as sent to a Unix socket.
body = bytes([1, 2]) + struct.pack(">Q", 0) + field(b"default") + field(b"ML-DSA-65") \
    + field(b"tls-server") + field(b"") + field(b"message")
s.sendall(struct.pack(">I", len(body)) + body)
reply = frame()
sys.exit(0 if reply[:1] != b"\x00" else 1)
PY
grep -q "without a valid caller signature" aced.log || fail "no denial logged for the unsigned request"

# A process with no caller key holds 80 connections open and reconnects as
# soon as one is shut. Callers that answer the challenge still get through,
# and aced logs the churn as a few summary lines.
python3 - "$port" <<'PY' &
import selectors, socket, sys, time
sel = selectors.DefaultSelector()
def connect():
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    try:
        s.connect((1, int(sys.argv[1])))
    except OSError:
        s.close()
        return
    sel.register(s, selectors.EVENT_READ)
end = time.time() + 8
while time.time() < end:
    while len(sel.get_map()) < 80:
        connect()
    for key, _ in sel.select(0.05):
        try:
            data = key.fileobj.recv(4096)
        except OSError:
            data = b""
        if not data:
            sel.unregister(key.fileobj)
            key.fileobj.close()
PY
hog=$!
sleep 1
ok=0
for _ in $(seq 10); do
    "$OPENSSL" pkey -in "$(uri "$workdir/caller.key")" -pubout -out /dev/null 2>/dev/null && ok=$((ok + 1))
done
kill "$hog" 2>/dev/null || true
wait "$hog" 2>/dev/null || true
[ "$ok" -ge 9 ] || fail "only $ok of 10 authorized requests got through while connections were held"
lines=$(grep -c "unauthenticated vsock connections" aced.log || true)
[ "$lines" -le 20 ] || fail "$lines log lines for the held connections"

# The caller key cannot sign for keys the policy does not list.
if "$OPENSSL" pkey -in "ace://agent=vsock:1:$port?id=default&key=$workdir/caller.key&alg=Ed25519&domain=tls-server&index=0" \
    -pubout >/dev/null 2>&1; then
    fail "a key outside the rule was served"
fi
# key= is only for agent URIs, and vsock needs it.
if ACE_PASSPHRASE=enclave-credential "$OPENSSL" pkey -in "$local_uri&key=$workdir/caller.key" -pubout >/dev/null 2>&1; then
    fail "key= was accepted on a sealed-artifact URI"
fi
if "$OPENSSL" pkey -in "ace://agent=vsock:1:$port?id=default&alg=ML-DSA-65&domain=tls-server&index=0" \
    -pubout >/dev/null 2>&1; then
    fail "vsock worked without a caller key"
fi

echo "test_enclave: ok"
