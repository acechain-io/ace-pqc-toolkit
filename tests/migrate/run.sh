#!/bin/sh
# Builds the deployment image and the migration test image on top of it,
# then runs tests/migrate/test_migrate.sh.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
docker build -q -t ace-pqc-toolkit-nginx -f "$root/deploy/docker/Dockerfile" "$root" >/dev/null
docker build -q -t ace-migrate-test -f "$root/tests/migrate/Dockerfile" "$root" >/dev/null
docker run --rm --ulimit memlock=-1:-1 ace-migrate-test
