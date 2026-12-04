#!/bin/sh
# Builds ace in a Linux container and runs the tests that need a TPM, a
# PKCS#11 token or vsock: swtpm, SoftHSM and the vsock loopback stand in for
# them. vsock needs --privileged. Pass test names to run only those.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
tests=${*:-tpm2 pkcs11_credential kms_credential wrap_key enclave enclave_boot cli_hardening}

docker build -q -t ace-hwtest "$root/tests/hardware" >/dev/null
docker run --rm --privileged \
    -v "$root:/src:ro" \
    -v ace-hwtest-cargo:/usr/local/cargo/registry \
    -e TESTS="$tests" \
    ace-hwtest sh -c '
set -eu
mkdir /work
cd /src
tar --exclude=./target --exclude=./sa-mig --exclude=./crates/ace-samig \
    --exclude=./providers/openssl/build -cf - . | tar -xf - -C /work
cd /work
make OPENSSL_PREFIX=/usr all >/dev/null
export ACE=/work/target/release/ace ACED=/work/target/release/aced \
    PROVIDER=/work/providers/openssl/build/ace_provider.so FFI_DIR=/work/target/release \
    OPENSSL=/usr/bin/openssl
for t in $TESTS; do
    sh "tests/hardware/test_$t.sh"
done
'
