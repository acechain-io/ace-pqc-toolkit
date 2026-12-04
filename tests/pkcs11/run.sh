#!/bin/sh
# Builds ace, aced, the held-key test agent and the PKCS#11 module in a
# Linux container with pkcs11-tool (OpenSC) and OpenSSL's pkcs11-provider,
# and runs tests/pkcs11/test_pkcs11.sh. The image is the hardware tests' one.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)

docker build -q -t ace-hwtest "$root/tests/hardware" >/dev/null
docker run --rm \
    -v "$root:/src:ro" \
    -v ace-hwtest-cargo:/usr/local/cargo/registry \
    ace-hwtest sh -c '
set -eu
mkdir /work
cd /src
tar --exclude=./target --exclude=./sa-mig --exclude=./crates/ace-samig \
    --exclude=./providers/openssl/build -cf - . | tar -xf - -C /work
cd /work
export CARGO_TARGET_DIR=/work/target
for crate in ace-cli aced; do
    cargo build -q --release --locked --manifest-path crates/$crate/Cargo.toml
done
cargo build -q --release --locked --example held_key_agent --manifest-path crates/ace-core/Cargo.toml
cargo build -q --release --locked --lib --example p11_check --manifest-path crates/ace-pkcs11/Cargo.toml
OPENSSL=/usr/bin/openssl ACE=/work/target/release/ace ACED=/work/target/release/aced \
    HELD_AGENT=/work/target/release/examples/held_key_agent \
    PKCS11_MODULE=/work/target/release/libace_pkcs11.so \
    P11_CHECK=/work/target/release/examples/p11_check \
    PKCS11_PROVIDER=$(ls /usr/lib/*/ossl-modules/pkcs11.so) \
    sh tests/pkcs11/test_pkcs11.sh
'
