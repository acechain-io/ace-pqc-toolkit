#!/bin/sh
set -eu

export PATH="/opt/ace/bin:/opt/ace/nginx/sbin:${PATH}"
export LD_LIBRARY_PATH="/opt/ace/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export OPENSSL_CONF="${OPENSSL_CONF:-/opt/ace/openssl_ace.cnf}"
if [ -z "${ACE_PASSPHRASE:-}${ACE_CRED_SOURCE:-}" ]; then
    echo "ace-demo: set ACE_PASSPHRASE or ACE_CRED_SOURCE" >&2
    exit 1
fi

mkdir -p /opt/ace/sa /opt/ace/certs

# The identity outlives the container when /opt/ace/sa is a volume.
if [ ! -e /opt/ace/sa/identity.sa ]; then
    ace init -o /opt/ace/sa/identity.sa
fi

openssl req -new -x509 \
    -key "ace://sa=/opt/ace/sa/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0" \
    -subj "/CN=ace-mldsa" \
    -days 3650 \
    -out /opt/ace/certs/mldsa.crt

openssl req -new -x509 \
    -key "ace://sa=/opt/ace/sa/identity.sa?alg=Ed25519&domain=tls-server&index=0" \
    -subj "/CN=ace-ed25519" \
    -days 3650 \
    -out /opt/ace/certs/ed25519.crt

nginx -c /opt/ace/nginx.conf &
nginx_pid=$!

i=0
while [ "$i" -lt 50 ]; do
    if kill -0 "$nginx_pid" 2>/dev/null; then
        if timeout 2 openssl s_client -connect 127.0.0.1:8443 -tls1_3 </dev/null 2>&1 | grep -q "CONNECTED"; then
            break
        fi
    else
        echo "ace-demo: nginx exited before the handshake check" >&2
        exit 1
    fi
    i=$((i + 1))
    sleep 0.1
done

check_server() {
    port=$1
    label=$2
    body=$( (printf 'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n'; sleep 1) \
        | timeout 10 openssl s_client -connect "127.0.0.1:${port}" -tls1_3 -groups X25519MLKEM768 2>&1 \
        || true)
    echo "$body" | grep -q "TLSv1.3" || {
        echo "ace-demo: ${label} did not negotiate TLSv1.3" >&2
        echo "$body" >&2
        exit 1
    }
    echo "$body" | grep -q "X25519MLKEM768" || {
        echo "ace-demo: ${label} did not negotiate X25519MLKEM768" >&2
        echo "$body" >&2
        exit 1
    }
    echo "$body" | grep -E -q "${label}" || {
        echo "ace-demo: ${label} certificate signature was not reported" >&2
        echo "$body" >&2
        exit 1
    }
    echo "$body" | grep -q "ace-pqc-toolkit pq tls" || {
        echo "ace-demo: ${label} HTTP body missing" >&2
        echo "$body" >&2
        exit 1
    }
    echo "ace-demo: ${port} ok"
}

check_server 8443 "ML-DSA|mldsa"
check_server 8444 "Ed25519|ed25519"

trap 'kill "$nginx_pid" 2>/dev/null || true' INT TERM
wait "$nginx_pid"
