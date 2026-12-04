#!/bin/sh
# ace anchor over a real TLS handshake. An attacker who can forge DNSSEC, as a
# quantum attacker could, publishes its own TLSA record: standard DANE accepts
# it, a client that pinned the anchor does not. Then rotation, revocation,
# authorization of a key outside the tree, and a hand-over to a new anchor.
set -eu

: "${OPENSSL:?set OPENSSL to the OpenSSL 3.5 binary}"
: "${ACE:?set ACE to the ace binary}"
: "${PROVIDER:?set PROVIDER to ace_provider.so or .dylib}"
: "${FFI_DIR:?set FFI_DIR to the directory containing libace_ffi}"
: "${ANCHOR_CLIENT:?set ANCHOR_CLIENT to examples/anchor-client built against libace_ffi}"

workdir=$(mktemp -d)
server_pid=
trap '[ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true; rm -rf "$workdir"' EXIT
cd "$workdir"

fail() {
    echo "test_anchor: $1" >&2
    exit 1
}

if [ "$(uname -s)" = "Darwin" ]; then
    export DYLD_LIBRARY_PATH="${FFI_DIR}${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
else
    export LD_LIBRARY_PATH="${FFI_DIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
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
module = ${PROVIDER}
[algorithm_sect]
default_properties = "?provider=default"
CNF
export OPENSSL_CONF="$workdir/openssl.cnf"

export ACE_PASSPHRASE=anchor-test-owner
"$ACE" init -o owner.sa --profile mobile >/dev/null
ACE_PASSPHRASE=anchor-test-attacker "$ACE" init -o attacker.sa --profile mobile >/dev/null

port=$((18000 + $$ % 1000))
anchor=$("$ACE" anchor record owner.sa -n example.com --count 8)
proof0=$("$ACE" anchor proof owner.sa -n example.com -a ML-DSA-65 -i 0 --count 8)
case "$anchor" in "_ace-anchor.example.com. IN TXT \"v=ace-anchor1; h=sha256; size=41; root="*) ;;
    *) fail "unexpected anchor record: $anchor" ;; esac

# Serves the ML-DSA-65 key at index $2 of artifact $1, for one connection.
serve() {
    [ -z "$server_pid" ] || { kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; }
    key="ace://sa=$workdir/$1?alg=ML-DSA-65&domain=tls-server&index=$2"
    pass=$3
    ACE_PASSPHRASE=$pass "$OPENSSL" req -new -x509 -key "$key" -subj "/CN=example.com" -days 1 -out "$1.crt"
    ACE_PASSPHRASE=$pass "$OPENSSL" s_server -accept "127.0.0.1:$port" -cert "$1.crt" -key "$key" \
        -tls1_3 -naccept 2 -www > server.log 2>&1 &
    server_pid=$!
    for _ in $(seq 50); do
        grep -q ACCEPT server.log 2>/dev/null && return 0
        sleep 0.1
    done
    fail "s_server did not start"
}
# Standard DANE with the TLSA record $1, then the server's key as DER SPKI.
connect() {
    "$OPENSSL" s_client -connect "127.0.0.1:$port" -tls1_3 -dane_tlsa_domain example.com \
        -dane_tlsa_rrdata "$1" -dane_ee_no_namechecks -verify_return_error </dev/null > dane.log 2>&1 || return 1
    "$OPENSSL" s_client -connect "127.0.0.1:$port" -tls1_3 </dev/null 2>/dev/null |
        "$OPENSSL" x509 -pubkey -noout | "$OPENSSL" pkey -pubin -outform DER -out server.spki
}
tlsa() { "$ACE" dns "$1" -n example.com --port "$port" | sed 's/.* TLSA //'; }

# The owner: standard DANE and the anchor both accept.
serve owner.sa 0 anchor-test-owner
connect "$(tlsa owner.sa)" || fail "DANE refused the owner"
"$ACE" anchor verify --anchor "$anchor" --proof "$proof0" --spki server.spki > out || fail "anchor refused the owner"
grep -q "is in the anchor's tree" out || fail "unexpected verify output"

# The attacker forged DNSSEC and published its own TLSA record.
serve attacker.sa 0 anchor-test-attacker
forged=$(ACE_PASSPHRASE=anchor-test-attacker tlsa attacker.sa)
connect "$forged" || fail "standard DANE should accept a forged record; the test setup is wrong"
if "$ACE" anchor verify --anchor "$anchor" --proof "$proof0" --spki server.spki 2>/dev/null; then
    fail "the owner's proof vouched for the attacker's key"
fi
attacker_proof=$(ACE_PASSPHRASE=anchor-test-attacker "$ACE" anchor proof attacker.sa -n example.com \
    -a ML-DSA-65 -i 0 --count 8)
if "$ACE" anchor verify --anchor "$anchor" --proof "$attacker_proof" --spki server.spki 2>/dev/null; then
    fail "a proof from the attacker's own tree was accepted"
fi
attacker_anchor=$(ACE_PASSPHRASE=anchor-test-attacker "$ACE" anchor record attacker.sa -n example.com --count 8)
[ "$attacker_anchor" != "$anchor" ] || fail "two identities have one anchor"
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
server_pid=

public() { "$ACE" inspect owner.sa -a "$1" -i "$2" | sed -n 's/^public: //p'; }

# Rotation to index 1 needs no new anchor.
proof1=$("$ACE" anchor proof owner.sa -n example.com -a ML-DSA-65 -i 1 --count 8)
"$ACE" anchor verify --anchor "$anchor" --proof "$proof1" --public "$(public ML-DSA-65 1)" >/dev/null ||
    fail "the rotated key was refused"
if "$ACE" anchor verify --anchor "$anchor" --proof "$proof1" --public "$(public ML-DSA-65 0)" 2>/dev/null; then
    fail "a proof for index 1 vouched for index 0"
fi

# A first pin that rests on a certificate: the owner asks for a certificate
# that also names the anchor's label, so a CA validates it and Certificate
# Transparency logs it. Here a self-signed certificate stands in for the CA's.
label=$("$ACE" anchor label owner.sa -n example.com --count 8)
case "$label" in ka-*.example.com) ;; *) fail "unexpected label $label" ;; esac
ACE_PROVIDER=$PROVIDER OPENSSL=$OPENSSL "$ACE" issue owner.sa -o bound.crt -n example.com --san "$label" --days 1 >/dev/null
names() { "$OPENSSL" x509 -in "$1" -noout -ext subjectAltName | tr ',' '\n' | sed -n 's/^ *DNS://p'; }
set --
for n in $(names bound.crt); do set -- "$@" --san "$n"; done
[ $# -eq 4 ] || fail "the certificate does not carry both names"
"$ACE" anchor verify --anchor "$anchor" --state bound.pin --server-name example.com "$@" \
    --proof "$proof1" --public "$(public ML-DSA-65 1)" >/dev/null || fail "a bound first pin was refused"
if "$ACE" anchor verify --anchor "$attacker_anchor" --server-name example.com "$@" \
    --proof "$attacker_proof" --public "$(ACE_PASSPHRASE=anchor-test-attacker "$ACE" inspect attacker.sa -a ML-DSA-65 -i 0 | sed -n 's/^public: //p')" 2>/dev/null; then
    fail "the certificate bound another anchor"
fi
if "$ACE" anchor verify --anchor "$anchor" --server-name example.org "$@" \
    --proof "$proof1" --public "$(public ML-DSA-65 1)" 2>/dev/null; then
    fail "the label bound another server name"
fi
if "$ACE" anchor verify --anchor "$anchor" --server-name example.com --san example.com \
    --proof "$proof1" --public "$(public ML-DSA-65 1)" 2>/dev/null; then
    fail "a certificate without the label bound the anchor"
fi
if "$ACE" anchor verify --anchor "$anchor" --server-name example.com --san "$label" \
    --proof "$proof1" --public "$(public ML-DSA-65 1)" 2>/dev/null; then
    fail "a certificate for the label alone, not for the server, bound the anchor"
fi
set --
# Names go into OpenSSL's config: nothing that adds a name or expands a variable.
for bad in "--san a.example.com,DNS:evil.example" "--san \$ENV::HOME" "-n x,DNS:evil.example --san $label" \
    "-n example.com+O=Evil" "-n example.com\\\\O=Evil"; do
    # shellcheck disable=SC2086
    if ACE_PROVIDER=$PROVIDER OPENSSL=$OPENSSL "$ACE" issue owner.sa -o bad.crt -n example.com $bad --days 1 >/dev/null 2>&1; then
        fail "issue took $bad"
    fi
done
[ ! -e bad.crt ] || fail "a refused issue left a certificate"

# The client pins the anchor in a state file, then sees a revocation of index 0.
"$ACE" anchor verify --anchor "$anchor" --state pin --proof "$proof1" --public "$(public ML-DSA-65 1)" >/dev/null ||
    fail "first pin failed"
"$ACE" anchor sign owner.sa --count 8 --seq 1 --revoke ML-DSA-65:1 -o revoke.stmt >/dev/null
if "$ACE" anchor verify --state pin --proof "$proof0" --public "$(public ML-DSA-65 0)" \
    --statement revoke.stmt 2>/dev/null; then
    fail "a revoked key was accepted"
fi
# The revocation came with the revoked key: it is kept all the same.
grep -qx "revoke=ML-DSA-65:1" pin || fail "a revocation that came with the revoked key was lost"
if "$ACE" anchor verify --state pin --proof "$proof0" --public "$(public ML-DSA-65 0)" 2>/dev/null; then
    fail "a revoked key was accepted once its statement was withheld"
fi
"$ACE" anchor verify --state pin --proof "$proof1" --public "$(public ML-DSA-65 1)" \
    --statement revoke.stmt >/dev/null || fail "revocation hit the current key"
grep -qx "revoke=ML-DSA-65:1" pin || fail "the pin did not keep the revocation"
# The revocation sticks without any statement.
if "$ACE" anchor verify --state pin --proof "$proof0" --public "$(public ML-DSA-65 0)" 2>/dev/null; then
    fail "the pin forgot the revocation"
fi
if "$ACE" anchor sign owner.sa --count 8 --seq 2 --revoke ml-dsa-65:1 -o typo.stmt 2>/dev/null; then
    fail "a misspelt revocation was signed"
fi
[ ! -e typo.stmt ] || fail "a refused statement left a file"
cp revoke.stmt changed.stmt
printf '\001' | dd of=changed.stmt bs=1 seek=100 conv=notrunc 2>/dev/null
if "$ACE" anchor verify --anchor "$anchor" --proof "$proof1" --public "$(public ML-DSA-65 1)" \
    --statement changed.stmt 2>/dev/null; then
    fail "a changed statement was accepted"
fi
if "$ACE" anchor verify --anchor "$attacker_anchor" --proof "$proof1" \
    --public "$(public ML-DSA-65 1)" --statement revoke.stmt 2>/dev/null; then
    fail "a statement was accepted under another anchor"
fi

# Keys outside the tree: an index beyond --count, and an algorithm this build
# does not have. A statement that forgets the revocation is refused.
ed=$(public Ed25519 100)
future=$(head -c 897 /dev/urandom | od -An -tx1 | tr -d ' \n')
"$ACE" anchor sign owner.sa --count 8 --seq 2 --authorize "Ed25519:100:$ed" -o forgetful.stmt >/dev/null
if "$ACE" anchor verify --state pin -a Ed25519 -i 100 --public "$ed" --statement forgetful.stmt 2>/dev/null; then
    fail "a statement that drops a revocation was accepted"
fi
"$ACE" anchor sign owner.sa --count 8 --seq 2 --previous revoke.stmt \
    --authorize "Ed25519:100:$ed" --authorize "FN-DSA-512:0:$future" -o authorize.stmt >/dev/null
if "$ACE" anchor sign owner.sa --count 8 --seq 2 --previous authorize.stmt -o x.stmt 2>/dev/null; then
    fail "--previous allowed a sequence number that does not grow"
fi
for key in "Ed25519 100 $ed" "FN-DSA-512 0 $future"; do
    set -- $key
    if "$ACE" anchor verify --anchor "$anchor" -a "$1" -i "$2" --public "$3" 2>/dev/null; then
        fail "$1 outside the tree was accepted without a statement"
    fi
    "$ACE" anchor verify --state pin -a "$1" -i "$2" --public "$3" --statement authorize.stmt > out ||
        fail "$1 was not authorized"
    grep -q "authorized by statement seq 2" out || fail "unexpected verify output for $1"
done
if "$ACE" anchor verify --state pin -a Ed25519 -i 100 --public "$(public Ed25519 99)" \
    --statement authorize.stmt 2>/dev/null; then
    fail "an authorization vouched for another key"
fi
# An older statement is passed over: it neither applies nor moves the pin back.
"$ACE" anchor verify --state pin --proof "$proof1" --public "$(public ML-DSA-65 1)" \
    --statement revoke.stmt >/dev/null || fail "an old statement in the bundle broke verification"
grep -qx "seq=2" pin || fail "an older statement moved the pin back"
if "$ACE" anchor verify --state pin -a FN-DSA-512 -i 0 --public "$future" --statement revoke.stmt 2>/dev/null; then
    fail "an authorization was taken from a statement that does not carry it"
fi
# An algorithm known only from an authorization can be revoked later.
"$ACE" anchor sign owner.sa --count 8 --seq 3 --previous authorize.stmt --revoke FN-DSA-512:1 -o fn.stmt >/dev/null ||
    fail "an authorized algorithm could not be revoked"

# Hand-over to a new anchor, here a larger tree from the same root. It holds
# index 0 again; the revocation must follow.
next=$("$ACE" anchor record owner.sa -n example.com --count 16)
"$ACE" anchor sign owner.sa --count 8 --seq 3 --previous authorize.stmt --next "$next" -o next.stmt >/dev/null
proof12=$("$ACE" anchor proof owner.sa -n example.com -a ML-DSA-65 -i 12 --count 16)
proof0_next=$("$ACE" anchor proof owner.sa -n example.com -a ML-DSA-65 -i 0 --count 16)
if "$ACE" anchor verify --state pin --proof "$proof12" --public "$(public ML-DSA-65 12)" 2>/dev/null; then
    fail "a key of the next tree was accepted without the hand-over"
fi
# The anchor record already names the next anchor: a pinned client follows
# the hand-over all the same, as the record counts only for a first pin.
"$ACE" anchor verify --state pin --anchor "$next" --proof "$proof12" --public "$(public ML-DSA-65 12)" \
    --statement next.stmt > out || fail "the hand-over was refused"
grep -q "^root=$(printf '%s' "$next" | sed 's/.*root=//; s/".*//')" pin || fail "the pin did not move to the next anchor"
"$ACE" anchor verify --state pin --proof "$proof12" --public "$(public ML-DSA-65 12)" >/dev/null ||
    fail "the next anchor does not hold its own key"
if "$ACE" anchor verify --state pin --proof "$proof0_next" --public "$(public ML-DSA-65 0)" 2>/dev/null; then
    fail "the hand-over revived a revoked index"
fi
if "$ACE" anchor verify --state pin --anchor "$anchor" --proof "$proof1" --public "$(public ML-DSA-65 1)" 2>/dev/null; then
    fail "--anchor replaced the pinned anchor"
fi
# Sequence numbers continue across the hand-over.
if "$ACE" anchor sign owner.sa --count 16 --seq 3 --previous next.stmt --revoke P-256:1 -o reused.stmt 2>/dev/null; then
    fail "the new anchor reused a sequence number of the old one"
fi
"$ACE" anchor sign owner.sa --count 16 --seq 4 --previous next.stmt --revoke P-256:1 -o after.stmt >/dev/null ||
    fail "the new anchor could not sign"

# The site publishes its statements since the first anchor, oldest first. A
# client pinned before any of them follows the chain to the new anchor.
cat revoke.stmt authorize.stmt next.stmt after.stmt > bundle.stmt
"$ACE" anchor verify --anchor "$anchor" --state late.pin --proof "$proof1" --public "$(public ML-DSA-65 1)" >/dev/null ||
    fail "late client: first pin refused"
"$ACE" anchor verify --state late.pin --proof "$proof12" --public "$(public ML-DSA-65 12)" \
    --statement bundle.stmt >/dev/null || fail "late client: the chain was refused"
grep -qx "seq=4" late.pin && grep -qx "revoke=ML-DSA-65:1" late.pin && grep -qx "revoke=P-256:1" late.pin ||
    fail "late client: the pin did not follow the chain"
if "$ACE" anchor verify --state late.pin --proof "$proof0_next" --public "$(public ML-DSA-65 0)" \
    --statement bundle.stmt 2>/dev/null; then
    fail "late client: the chain revived a revoked index"
fi
"$ACE" anchor verify --state pin --proof "$proof12" --public "$(public ML-DSA-65 12)" \
    --statement bundle.stmt >/dev/null || fail "a client past the hand-over refused the bundle"
grep -qx "seq=4" pin || fail "a client past the hand-over did not take the new statement"

# The same checks through the C API, as a native client makes them.
"$ANCHOR_CLIENT" c.pin "$anchor" "$proof1" "$(public ML-DSA-65 1)" >/dev/null || fail "C: first pin refused"
if "$ANCHOR_CLIENT" c.pin - "$proof0" "$(public ML-DSA-65 0)" >/dev/null; then :; else fail "C: index 0 refused before its revocation"; fi
# The revocation comes with the revoked key: refused, and kept all the same.
if "$ANCHOR_CLIENT" c.pin - "$proof0" "$(public ML-DSA-65 0)" revoke.stmt >/dev/null; then
    fail "C: a revoked key was accepted with its revocation"
fi
grep -qx "revoke=ML-DSA-65:1" c.pin || fail "C: a revocation that came with the revoked key was lost"
if "$ANCHOR_CLIENT" c.pin - "$proof0" "$(public ML-DSA-65 0)" >/dev/null; then fail "C: a revoked key was accepted"; fi
if "$ANCHOR_CLIENT" c.pin - "$proof1" "$(public ML-DSA-65 1)" forgetful.stmt >/dev/null; then
    fail "C: a statement that drops a revocation was accepted"
fi
attacker_pk=$(ACE_PASSPHRASE=anchor-test-attacker "$ACE" inspect attacker.sa -a ML-DSA-65 -i 1 | sed -n 's/^public: //p')
if "$ANCHOR_CLIENT" c.pin - "$proof1" "$attacker_pk" >/dev/null; then fail "C: the attacker's key was accepted"; fi
# Another anchor record does not move the pin: the record counts only for a first pin.
cp c.pin c.pin.before
"$ANCHOR_CLIENT" c.pin "$attacker_anchor" "$proof1" "$(public ML-DSA-65 1)" >/dev/null ||
    fail "C: a forged anchor record broke a pinned client"
grep -qx "$(grep '^root=' c.pin.before)" c.pin || fail "C: another anchor replaced the pinned one"
if "$ANCHOR_CLIENT" c.pin "$attacker_anchor" "$proof1" "$attacker_pk" >/dev/null; then
    fail "C: the attacker's key was accepted through a forged anchor record"
fi
# Another statement with the sequence number already accepted is refused.
"$ACE" anchor sign owner.sa --count 8 --seq 1 --revoke ML-DSA-65:1 --revoke P-256:1 -o twin.stmt >/dev/null
if "$ANCHOR_CLIENT" c.pin - "$proof1" "$(public ML-DSA-65 1)" twin.stmt >/dev/null; then
    fail "C: a second statement with an accepted sequence number was taken"
fi
"$ANCHOR_CLIENT" c.pin - "$proof12" "$(public ML-DSA-65 12)" bundle.stmt >/dev/null || fail "C: the chain was refused"
grep -qx "seq=4" c.pin || fail "C: the pin did not follow the chain"
# A pin cut short by a partial write is refused, not read without its revocations.
head -c 150 c.pin > cut.pin
status=0
"$ANCHOR_CLIENT" cut.pin - "$proof0_next" "$(public ML-DSA-65 0)" >/dev/null 2>&1 || status=$?
[ "$status" -ne 0 ] || fail "C: a truncated pin dropped a revocation"
# A pin that exists but cannot be read is not a first pin.
mkdir unreadable.pin
status=0
"$ANCHOR_CLIENT" unreadable.pin "$anchor" "$proof1" "$(public ML-DSA-65 1)" >/dev/null 2>&1 || status=$?
[ "$status" -eq 2 ] || fail "C: an unreadable pin was taken as no pin (status $status)"

echo "test_anchor: ok"
