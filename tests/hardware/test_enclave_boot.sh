#!/bin/sh
# Boots deploy/enclave/start.sh as the enclave image would, on the vsock
# loopback. A stand-in for kmstool_enclave_cli plays KMS: there is no Nitro
# hypervisor or KMS here, so attestation itself is not tested. Installs into
# /opt/ace and /etc/ace, so it runs only in the throwaway test container.
set -eu

: "${OPENSSL:?set OPENSSL to the OpenSSL 3.5 binary}"
: "${ACE:?set ACE to the ace binary}"
: "${ACED:?set ACED to the aced binary}"
: "${PROVIDER:?set PROVIDER to ace_provider.so}"
: "${FFI_DIR:?set FFI_DIR to the directory containing libace_ffi}"
[ -f /.dockerenv ] || { echo "test_enclave_boot: run this in the test container" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
enclave="$here/../../deploy/enclave"
workdir=$(mktemp -d)
boot_pid=
cleanup() {
    [ -z "$boot_pid" ] || pkill -P "$boot_pid" 2>/dev/null || true
    [ -z "$boot_pid" ] || kill "$boot_pid" 2>/dev/null || true
    pkill -x aced 2>/dev/null || true
    rm -rf "$workdir" /opt/ace /etc/ace /run/ace
}
trap cleanup EXIT
cd "$workdir"

fail() {
    echo "test_enclave_boot: $1" >&2
    [ ! -f boot.log ] || cat boot.log >&2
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

# The image contents, as the Dockerfile lays them out.
credential=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
mkdir -p /opt/ace/bin /opt/ace/libexec /etc/ace
cp "$ACED" /opt/ace/bin/aced
cp "$enclave/start.sh" "$enclave/kms-attested.sh" /opt/ace/libexec/
ACE_PASSPHRASE=$credential "$ACE" init -o /etc/ace/identity.sa --profile mobile >/dev/null
caller=$("$ACE" agent-key -o caller.key)
echo "$caller ops=public,sign alg=ML-DSA-65 domain=tls-server index=0" > /etc/ace/policy.conf
head -c 200 /dev/urandom > /etc/ace/credential.kms

# KMS stand-in: checks what it is asked, and answers only for the right blob.
cat > /opt/ace/bin/kmstool_enclave_cli <<KMS
#!/bin/sh
printf '%s\n' "\$@" > $workdir/kmstool.args
expected="decrypt --region eu-west-1 --proxy-port 8000 --aws-access-key-id AKIAEXAMPLE --aws-secret-access-key se/cr+et= --aws-session-token tok/en+== --ciphertext \$(base64 -w0 /etc/ace/credential.kms)"
[ "\$*" = "\$expected" ] || exit 1
printf 'PLAINTEXT: %s\n' "\$(printf %s $credential | base64 -w0)"
KMS
chmod 755 /opt/ace/bin/kmstool_enclave_cli

boot() {
    rm -rf /run/ace
    sh /opt/ace/libexec/start.sh > boot.log 2>&1 &
    boot_pid=$!
    for _ in $(seq 50); do
        printf '%s\n' "$1" | socat -u - VSOCK-CONNECT:1:5001 2>/dev/null && return 0
        sleep 0.1
    done
    fail "start.sh did not take the AWS credentials"
}

# The parent sends credentials that try to run commands in the enclave.
boot 'AWS_REGION=eu-west-1;touch /tmp/pwned
AWS_ACCESS_KEY_ID=$(touch /tmp/pwned)
AWS_SECRET_ACCESS_KEY=`touch /tmp/pwned`
AWS_SESSION_TOKEN=x"; touch /tmp/pwned; "'
wait "$boot_pid" 2>/dev/null && fail "aced started with rejected credentials"
boot_pid=
grep -q "incomplete AWS credentials" boot.log || fail "the credentials were not refused by kms-attested.sh"
[ ! -e "$workdir/kmstool.args" ] || fail "kmstool ran with rejected credentials"
[ ! -e /tmp/pwned ] || fail "the parent ran a command in the enclave"
[ ! -e /run/ace/aws.env ] || fail "AWS credentials were left behind"

boot 'AWS_REGION=eu-west-1
AWS_ACCESS_KEY_ID=AKIAEXAMPLE
AWS_SECRET_ACCESS_KEY=se/cr+et=
AWS_SESSION_TOKEN=tok/en+=='
uri="ace://agent=vsock:1:5000?id=default&key=$workdir/caller.key&alg=ML-DSA-65&domain=tls-server&index=0"
for _ in $(seq 100); do
    "$OPENSSL" pkey -in "$uri" -pubout -out agent.pub 2>/dev/null && break
    sleep 0.1
done
[ -s agent.pub ] || fail "the booted enclave does not serve the identity"
ACE_PASSPHRASE=$credential "$OPENSSL" pkey -in "ace://sa=/etc/ace/identity.sa?alg=ML-DSA-65&domain=tls-server&index=0" \
    -pubout -out local.pub
cmp -s agent.pub local.pub || fail "the enclave serves another identity"
echo "booted" > message
"$OPENSSL" pkeyutl -sign -rawin -inkey "$uri" -in message -out message.sig || fail "signing failed"
"$OPENSSL" pkeyutl -verify -rawin -pubin -inkey local.pub -in message -sigfile message.sig >/dev/null ||
    fail "signature does not verify"
[ ! -e /run/ace/aws.env ] || fail "AWS credentials stayed in the enclave after use"

echo "test_enclave_boot: ok"
