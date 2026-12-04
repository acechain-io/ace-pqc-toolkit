#!/bin/sh
# ace holds REV and credentials while it runs. A crash must not write them to
# a core file: ace makes itself non-dumpable at start, as aced does.
set -eu

: "${ACE:?set ACE to the ace binary}"

workdir=$(mktemp -d)
pid=
trap '[ -z "$pid" ] || kill -9 "$pid" 2>/dev/null || true; rm -rf "$workdir"' EXIT
cd "$workdir"

fail() {
    echo "test_cli_hardening: $1" >&2
    exit 1
}

ulimit -c unlimited
# The test needs a kernel that writes core files into the working directory.
sh -c 'kill -ABRT $$' 2>/dev/null || true
ls core* >/dev/null 2>&1 || fail "no core file from a plain abort; core_pattern is $(cat /proc/sys/kernel/core_pattern)"
rm -f core*

printf 'old-credential-4b1d' > old
printf 'new-credential-9e07' > new
ACE_CRED_SOURCE=file:$workdir/old "$ACE" init -o identity.sa --profile mobile >/dev/null
# Slow Argon2 parameters keep rotate busy, with REV and both credentials in memory.
ACE_CRED_SOURCE=file:$workdir/old ACE_CRED_SOURCE_NEW=file:$workdir/new \
    "$ACE" rotate identity.sa rotated.sa --profile paranoid &
pid=$!
sleep 1
kill -ABRT "$pid"
wait "$pid" 2>/dev/null || true
pid=
if ls core* >/dev/null 2>&1; then
    fail "ace wrote a core file while it held REV and the credentials"
fi

echo "test_cli_hardening: ok"
