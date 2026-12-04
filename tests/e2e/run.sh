#!/bin/sh
# Builds the deployment image and the trust-chain test image on top of it,
# then runs tests/e2e/test_trust_chain.sh.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
docker build -q -t ace-pqc-toolkit-nginx -f "$root/deploy/docker/Dockerfile" "$root" >/dev/null
docker build -q -t ace-trust-chain-test -f "$root/tests/e2e/Dockerfile" "$root" >/dev/null
docker run --rm --ulimit memlock=-1:-1 ace-trust-chain-test
