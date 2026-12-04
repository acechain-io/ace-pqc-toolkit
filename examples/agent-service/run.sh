#!/bin/bash
# An agent calls an internal service. Both ends are identified by keys that
# live in aced and are published as TLSA records in a signed zone. No CA.
#
#   account   uid   holds
#   aced-a    901   the agent's root        (its own artifact and credential)
#   aced-s    902   the service's root      (its own artifact and credential)
#   agent     1001  nothing; may ask aced-a to sign as agent/0, later agent/1
#   service   1002  nothing; may ask aced-s to sign as tls-server/0
#   intruder  1003  nothing; is in no policy
#
# TLSA names a server by port. The agent's record reuses that form
# (_443._tcp.agent.internal.test) as a convention of this example: the
# sync_trust step below is what gives it meaning.
set -euo pipefail
umask 022

ZONE=internal.test
W=/demo
mkdir -p $W/{a,s,trust,dns} /run/ace-a /run/ace-s
cd $W

step() { printf '\n== %s\n' "$*"; }
pass() { echo "   ok: $*"; }
fail() { echo "   FAILED: $*" >&2; tail -n 20 $W/*.log >&2 || true; exit 1; }
as() { local uid=$1; shift; setpriv --reuid="$uid" --regid="$uid" --clear-groups "$@"; }
# For use with '&': exec makes $! the program itself, not a wrapping shell.
spawn_as() { local uid=$1; shift; exec setpriv --reuid="$uid" --regid="$uid" --clear-groups "$@"; }
wait_for() {
    for _ in $(seq 100); do
        grep -q "$1" "$2" 2>/dev/null && return
        sleep 0.1
    done
    fail "timed out waiting for '$1' in $2"
}

useradd -u 901 aced-a; useradd -u 902 aced-s
useradd -u 1001 agent; useradd -u 1002 service; useradd -u 1003 intruder

# --- aced -----------------------------------------------------------------

declare -A ACED_PID
start_aced() { # a|s uid
    : > $W/aced-$1.log
    spawn_as "$2" env ACE_CRED_SOURCE=file:$W/$1/credential aced --sa $W/$1/identity.sa \
        --socket /run/ace-$1/aced.sock --policy $W/$1/policy 2> $W/aced-$1.log &
    ACED_PID[$1]=$!
    wait_for serving $W/aced-$1.log
}
restart_aced() {
    kill "${ACED_PID[$1]}"
    wait "${ACED_PID[$1]}" 2>/dev/null || true
    start_aced "$1" "$2"
}
# Root owns the directory and files. aced can read them but not replace them,
# so root can safely write here later.
secure() { # a|s uid
    chown -R 0:"$2" $W/$1
    chmod 750 $W/$1
    chmod 640 $W/$1/credential $W/$1/identity.sa
}
create_root() { # a|s uid
    openssl rand -hex 32 > $W/$1/credential
    ACE_CRED_SOURCE=file:$W/$1/credential ace init -o $W/$1/identity.sa > /dev/null
    chown "$2" /run/ace-$1
    secure $1 "$2"
}
# Issuing uses the artifact directly, as an offline administrator would.
issue() { # a|s domain index name cert
    ACE_CRED_SOURCE=file:$W/$1/credential openssl req -new -x509 -days 1 -subj "/CN=$4" \
        -addext "subjectAltName=DNS:$4" -addext "basicConstraints=critical,CA:FALSE" \
        -key "ace://sa=$W/$1/identity.sa?alg=ML-DSA-65&domain=$2&index=$3" -out "$5" 2> /dev/null
}
tlsa() { # a|s domain index name port
    ACE_CRED_SOURCE=file:$W/$1/credential ace dns $W/$1/identity.sa -n "$4" -d "$2" -i "$3" --port "$5"
}

# --- DNSSEC ---------------------------------------------------------------

(cd dns && dnssec-keygen -q -a ECDSAP256SHA256 -f KSK $ZONE > /dev/null \
    && dnssec-keygen -q -a ECDSAP256SHA256 $ZONE > /dev/null)
KSK=$(grep -l 'key-signing key' dns/K*.key)
awk '$3 == "DNSKEY" {
    printf "trust-anchors { %s static-key %s %s %s \"", $1, $4, $5, $6
    for (i = 7; i <= NF; i++) printf "%s", $i
    print "\"; };" }' "$KSK" > dns/anchor
cat > dns/named.conf <<CONF
options { directory "$W/dns"; listen-on port 5300 { 127.0.0.1; }; listen-on-v6 { none; };
  recursion no; dnssec-validation no; pid-file none; session-keyfile none; };
controls { };
zone "$ZONE" { type primary; file "zone.signed"; };
CONF

SERIAL=1
publish() { # TLSA records
    SERIAL=$((SERIAL + 1))
    {
        echo "\$TTL 1"
        echo "@ IN SOA ns hostmaster $SERIAL 60 60 600 1"
        echo "@ IN NS ns"
        echo "ns IN A 127.0.0.1"
        echo "api IN A 127.0.0.1"
        printf '%s\n' "$@"
    } > dns/zone
    (cd dns && dnssec-signzone -q -S -o $ZONE -f zone.signed zone > /dev/null 2>&1) || fail "signing the zone"
    serve_zone
}
NAMED_PID=
serve_zone() {
    if [ -n "$NAMED_PID" ]; then
        kill "$NAMED_PID"
        wait "$NAMED_PID" 2>/dev/null || true
    fi
    named -g -c $W/dns/named.conf > $W/named.log 2>&1 &
    NAMED_PID=$!
    wait_for 'running$' $W/named.log
}
# Prints "3 1 1 HEX" lines, and only from an answer that delv itself
# validated up to the configured trust anchor.
lookup() { # owner name
    local answer
    answer=$(delv @127.0.0.1 -p 5300 -a $W/dns/anchor +root=$ZONE "$1" TLSA 2>&1) || return 1
    grep -q '^; fully validated' <<< "$answer" || return 1
    awk '$4 == "TLSA" { printf "%s %s %s ", $5, $6, $7
        for (i = 8; i <= NF; i++) printf "%s", tolower($i)
        print "" }' <<< "$answer"
}

# --- the two ends ---------------------------------------------------------

# The service admits a certificate only if its key is in the agent's
# validated record. The certificate's own contents grant nothing.
sync_trust() { # candidate certificates
    local records cert spki
    : > trust/agents.pem
    records=$(lookup _443._tcp.agent.$ZONE) || records=
    for cert in "$@"; do
        spki=$(openssl x509 -in "$cert" -noout -pubkey | openssl pkey -pubin -outform DER \
            | openssl dgst -sha256 | awk '{print $NF}')
        if grep -qx "3 1 1 $spki" <<< "$records"; then
            cat "$cert" >> trust/agents.pem
        fi
    done
    chmod 644 trust/agents.pem
    start_service
}
SERVICE_PID=
start_service() {
    if [ -n "$SERVICE_PID" ]; then
        kill "$SERVICE_PID"
        wait "$SERVICE_PID" 2>/dev/null || true
        SERVICE_PID=
    fi
    # With no admitted agent there is nothing to serve.
    [ -s trust/agents.pem ] || return 0
    : > service.log
    spawn_as 1002 openssl s_server -accept 127.0.0.1:8443 -tls1_3 -groups X25519MLKEM768 -www \
        -cert $W/service.crt \
        -key "ace://agent=/run/ace-s/aced.sock?id=default&alg=ML-DSA-65&domain=tls-server&index=0" \
        -CAfile $W/trust/agents.pem -partial_chain -Verify 1 -verify_return_error > service.log 2>&1 &
    SERVICE_PID=$!
    wait_for ACCEPT $W/service.log
}
agent_key() { echo "ace://agent=/run/ace-a/aced.sock?id=default&alg=ML-DSA-65&domain=tls-client&index=$1"; }
# Succeeds only if DNSSEC, DANE, and mutual TLS all pass and the service answers.
call_as() { # uid index cert [port]
    local uid=$1 index=$2 cert=$3 port=${4:-8443} record args=()
    : > call.log
    local records
    records=$(lookup _8443._tcp.api.$ZONE) || { echo "no validated record" > call.log; return 1; }
    while read -r record; do
        args+=(-dane_tlsa_rrdata "$record")
    done <<< "$records"
    (printf 'GET / HTTP/1.0\r\n\r\n'; sleep 1) | as "$uid" timeout 10 openssl s_client \
        -connect 127.0.0.1:"$port" -tls1_3 -groups X25519MLKEM768 -servername api.$ZONE \
        -dane_tlsa_domain api.$ZONE "${args[@]}" -verify_return_error \
        -cert "$cert" -key "$(agent_key "$index")" > call.log 2>&1 || true
    # s_client can print the reply on the same line as its session dump.
    grep -aq 'HTTP/1.0 200' call.log
}
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

# --- walkthrough ----------------------------------------------------------

step "1. Issue: two roots, two certificates, one signed zone"
create_root a 901
create_root s 902
echo "uid=1001 ops=public,sign alg=ML-DSA-65 domain=tls-client index=0" > a/policy
echo "uid=1002 ops=public,sign alg=ML-DSA-65 domain=tls-server index=0" > s/policy
issue a tls-client 0 agent.$ZONE agent0.crt
issue s tls-server 0 api.$ZONE service.crt
A0=$(tlsa a tls-client 0 agent.$ZONE 443)
S0=$(tlsa s tls-server 0 api.$ZONE 8443)
publish "$A0" "$S0"
start_aced a 901
start_aced s 902
sync_trust agent0.crt
pass "published $S0"

step "2. Authorized call"
call_as 1001 0 agent0.crt || fail "the agent could not call the service"
grep -aq 'Verification: OK' call.log && grep -aq 'DANE TLSA 3 1 1' call.log || fail "DANE did not verify the service"
pass "DNSSEC validated, DANE matched, mutual TLS done, HTTP 200"

step "3. Refusals"
! call_as 1003 0 agent0.crt || fail "the intruder used the agent's key"
grep -q 'refused uid=1003' aced-a.log || fail "the intruder was not logged"
pass "another account cannot use the agent's key"
! as 1001 openssl pkey -pubout -in "ace://agent=/run/ace-a/aced.sock?id=default&alg=ML-DSA-65&domain=tls-server&index=0" \
    > /dev/null 2>&1 || fail "the agent used another domain"
pass "the agent cannot use another domain"
for path in a/identity.sa a/credential; do
    ! as 1001 cat $W/$path > /dev/null 2>&1 || fail "the agent can read $path"
done
pass "the agent cannot read its artifact or credential"

openssl req -new -x509 -newkey ML-DSA-65 -nodes -keyout rogue.key -out rogue.crt -days 1 \
    -subj "/CN=api.$ZONE" -addext "subjectAltName=DNS:api.$ZONE" 2> /dev/null
openssl s_server -accept 127.0.0.1:9443 -tls1_3 -www -cert rogue.crt -key rogue.key > rogue.log 2>&1 &
ROGUE_PID=$!
wait_for ACCEPT $W/rogue.log
! call_as 1001 0 agent0.crt 9443 || fail "the agent accepted a rogue service"
grep -qi 'verify error\|certificate verify failed' call.log || fail "the rogue service failed for another reason"
kill $ROGUE_PID
pass "a service with the right name and the wrong key is rejected"

cp dns/zone.signed dns/zone.good
GOOD=${S0##* }
FIRST=${GOOD:0:8}
sed -i "s/${FIRST^^}/00000000/" dns/zone.signed
cmp -s dns/zone.signed dns/zone.good && fail "the zone was not altered"
serve_zone
! call_as 1001 0 agent0.crt || fail "the agent accepted an altered record"
grep -q 'no validated record' call.log || fail "the altered record failed for another reason"
cp dns/zone.good dns/zone.signed
serve_zone
call_as 1001 0 agent0.crt || fail "the restored zone does not work"
pass "a record altered after signing is rejected"

step "4. Rotate the agent's key: publish both, switch, withdraw the old one"
echo "uid=1001 ops=public,sign alg=ML-DSA-65 domain=tls-client index=1" >> a/policy
restart_aced a 901
issue a tls-client 1 agent.$ZONE agent1.crt
A1=$(tlsa a tls-client 1 agent.$ZONE 443)
publish "$A0" "$A1" "$S0"
sync_trust agent0.crt agent1.crt
call_as 1001 0 agent0.crt || fail "the old key failed during the overlap"
call_as 1001 1 agent1.crt || fail "the new key failed during the overlap"
pass "both keys work during the overlap"
publish "$A1" "$S0"
sync_trust agent0.crt agent1.crt
! call_as 1001 0 agent0.crt || fail "the withdrawn key still works"
call_as 1001 1 agent1.crt || fail "the new key failed after the switch"
sed -i '/index=0/d' a/policy
restart_aced a 901
pass "only the new key works; no private key was copied"

step "5. Rotate the credential: same keys, same certificates, same records"
(umask 077 && cp a/credential old-credential)
openssl rand -hex 32 > a/credential.new
ACE_CRED_SOURCE=file:$W/a/credential ACE_CRED_SOURCE_NEW=file:$W/a/credential.new \
    ace rotate a/identity.sa a/identity.sa > /dev/null
mv a/credential.new a/credential
secure a 901
! ACE_CRED_SOURCE=file:$W/old-credential ace inspect a/identity.sa > /dev/null 2>&1 || fail "the old credential still opens it"
[ "$(tlsa a tls-client 1 agent.$ZONE 443)" = "$A1" ] || fail "the key changed"
restart_aced a 901
call_as 1001 1 agent1.crt || fail "the call failed after rotation"
pass "the old credential is rejected and the call still works"

step "6. Revoke, in two independent places"
publish "$S0"
sync_trust agent0.crt agent1.crt
! call_as 1001 1 agent1.crt || fail "the service still admits the agent"
[ ! -s trust/agents.pem ] || fail "the trust list is not empty"
pass "without its record the agent is no longer admitted, though aced would still sign"
publish "$A1" "$S0"
sync_trust agent0.crt agent1.crt
call_as 1001 1 agent1.crt || fail "restoring the record did not restore access"
echo "uid=901 ops=public alg=ML-DSA-65 domain=tls-client index=1" > a/policy
restart_aced a 901
! call_as 1001 1 agent1.crt || fail "aced still signs for the agent"
grep -q 'refused uid=1001' aced-a.log || fail "the refusal was not logged"
pass "without its policy line the agent cannot sign, though its record is published"

printf '\nagent-service ok\n'
