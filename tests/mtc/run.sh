#!/bin/sh
# Builds the MTC test image (OpenSSL's MTC branch, the PLANTS demo CA, and
# ace against that OpenSSL) and runs tests/mtc/test_mtc.sh in it.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
docker build -q -t ace-mtc-test -f "$root/tests/mtc/Dockerfile" "$root" >/dev/null
docker run --rm ace-mtc-test
