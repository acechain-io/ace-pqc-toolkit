#!/bin/bash
# The trust chain end to end, as docs/MANUAL.md part 2 describes it:
#   - nginx serves an ACE key twice: from the artifact (ace://sa=) and
#     through aced (ace://agent=), behind OpenSSL 3.5 and the ACE provider;
#   - a DNSSEC-signed zone publishes TLSA, the anchor and the key's proof;
#   - a client takes records only from answers delv fully validated, checks
#     DANE, and pins the anchor, through DNSSEC and through the certificate;
#   - an attacker who can sign the zone (as a quantum attacker could forge
#     DNSSEC) passes DANE but not the pinned anchor;
#   - a rotation with a revocation statement fetched from the site.
set -euo pipefail

W=/w
ZONE=example.test
HOST=www.$ZONE
mkdir -p $W/owner $W/attacker $W/dns $W/certs /run/ace
cd $W
fail() {
    echo "test_trust_chain: $1" >&2
    for log in nginx.log aced.log named.log; do [ ! -s $W/$log ] || { echo "--- $log"; tail -20 $W/$log; } >&2; done
    exit 1
}
wait_for() { # pattern file
    for _ in $(seq 100); do grep -q "$1" "$2" 2>/dev/null && return 0; sleep 0.1; done
    fail "timed out waiting for $1 in $2"
}
export ACE_PROVIDER=/opt/ace/lib/ace_provider.so OPENSSL=/opt/ace/bin/openssl

# --- identities and certificates ------------------------------------------

identity() { # who
    openssl rand -hex 32 > $W/$1/credential
    ACE_CRED_SOURCE=file:$W/$1/credential ace init -o $W/$1/identity.sa --profile mobile > /dev/null
}
as() { local who=$1; shift; ACE_CRED_SOURCE=file:$W/$who/credential "$@"; }
identity owner
identity attacker
label=$(as owner ace anchor label $W/owner/identity.sa -n $HOST --count 8)
cert() { # who index out [label]
    as "$1" ace issue $W/$1/identity.sa -n $HOST -i "$2" --days 1 -o "$3" ${4:+--san "$4"} > /dev/null
}
cert owner 0 $W/certs/owner0.pem "$label"
cert owner 1 $W/certs/owner1.pem "$label"
cert attacker 0 $W/certs/attacker0.pem
record() { as "$1" ace anchor "$2" $W/$1/identity.sa -n $HOST --count 8 "${@:3}"; }

# --- aced and nginx -------------------------------------------------------

useradd --system --no-create-home aced
chown aced $W/owner/credential $W/owner/identity.sa /run/ace
WWW=$(id -u www-data)
cat > $W/policy.conf <<POLICY
uid=0 ops=public alg=ML-DSA-65 domain=tls-server index=0
uid=$WWW ops=sign alg=ML-DSA-65 domain=tls-server index=0
POLICY
su -s /bin/sh aced -c "ACE_CRED_SOURCE=file:$W/owner/credential aced --sa $W/owner/identity.sa \
    --socket /run/ace/aced.sock --policy $W/policy.conf" > $W/aced.log 2>&1 &
wait_for serving $W/aced.log

mkdir -p $W/www/.well-known/ace-anchor
nginx_conf() { # cert-for-8443 key-for-8443
    cat > $W/nginx.conf <<NGINX
user www-data;
worker_processes 1;
daemon off;
error_log $W/nginx.log info;
pid $W/nginx.pid;
events { worker_connections 64; }
http {
    access_log off;
    server {
        listen 8443 ssl;
        ssl_certificate $1;
        ssl_certificate_key "$2";
        ssl_protocols TLSv1.3;
        ssl_conf_command Groups X25519MLKEM768;
        location /.well-known/ace-anchor/ { root $W/www; }
        location / { default_type text/plain; return 200 "from the artifact\\n"; }
    }
    server {
        listen 8444 ssl;
        ssl_certificate $W/certs/owner0.pem;
        ssl_certificate_key "ace://agent=/run/ace/aced.sock?id=default&alg=ML-DSA-65&domain=tls-server&index=0";
        ssl_protocols TLSv1.3;
        ssl_conf_command Groups X25519MLKEM768;
        location / { default_type text/plain; return 200 "through aced\\n"; }
    }
}
NGINX
}
NGINX_PID=
serve() { # cert key-uri credential-file
    if [ -n "$NGINX_PID" ]; then kill "$NGINX_PID"; wait "$NGINX_PID" 2>/dev/null || true; fi
    : > $W/nginx.log
    nginx_conf "$1" "$2"
    ACE_CRED_SOURCE=file:$3 nginx -c $W/nginx.conf &
    NGINX_PID=$!
    for _ in $(seq 100); do
        openssl s_client -connect 127.0.0.1:8443 -tls1_3 </dev/null >/dev/null 2>&1 && return 0
        sleep 0.1
    done
    fail "nginx did not start"
}
sa_uri() { echo "ace://sa=$W/$1/identity.sa?alg=ML-DSA-65&domain=tls-server&index=$2"; }
serve $W/certs/owner0.pem "$(sa_uri owner 0)" $W/owner/credential

# --- DNSSEC ---------------------------------------------------------------

(cd dns && dnssec-keygen -q -a ECDSAP256SHA256 -f KSK $ZONE > /dev/null \
    && dnssec-keygen -q -a ECDSAP256SHA256 $ZONE > /dev/null)
awk '$3 == "DNSKEY" { printf "trust-anchors { %s static-key %s %s %s \"", $1, $4, $5, $6
    for (i = 7; i <= NF; i++) printf "%s", $i; print "\"; };" }' "$(grep -l 'key-signing key' dns/K*.key)" > dns/anchor
cat > dns/named.conf <<CONF
options { directory "$W/dns"; listen-on port 5300 { 127.0.0.1; }; listen-on-v6 { none; };
  recursion no; dnssec-validation no; pid-file none; session-keyfile none; };
controls { };
zone "$ZONE" { type primary; file "zone.signed"; };
CONF
SERIAL=1
NAMED_PID=
publish() { # records; signed with the zone's keys
    SERIAL=$((SERIAL + 1))
    { echo "\$TTL 1"; echo "@ IN SOA ns hostmaster $SERIAL 60 60 600 1"; echo "@ IN NS ns"
      echo "ns IN A 127.0.0.1"; echo "www IN A 127.0.0.1"; printf '%s\n' "$@"; } > dns/zone
    (cd dns && dnssec-signzone -q -S -o $ZONE -f zone.signed zone > /dev/null 2>&1) || fail "signing the zone"
    if [ -n "$NAMED_PID" ]; then kill "$NAMED_PID"; wait "$NAMED_PID" 2>/dev/null || true; fi
    : > $W/named.log
    named -g -c $W/dns/named.conf > $W/named.log 2>&1 &
    NAMED_PID=$!
    wait_for 'running$' $W/named.log
}
# The RDATA of a record set, only from an answer delv fully validated.
validated() { # name type
    local answer
    answer=$(delv @127.0.0.1 -p 5300 -a $W/dns/anchor +root=$ZONE "$1" "$2" 2>&1) || return 1
    grep -q '^; fully validated' <<< "$answer" || return 1
    awk -v t="$2" '$4 == t { $1 = $2 = $3 = $4 = ""; sub(/^ +/, ""); print }' <<< "$answer"
}
tlsa_lines() { as "$1" ace dns $W/$1/identity.sa -n $HOST -i "$2" --port "$3"; }
owner_zone() { # index
    publish "$(tlsa_lines owner "$1" 8443)" "$(tlsa_lines owner 0 8444)" \
        "$(record owner record)" "$(record owner proof -a ML-DSA-65 -i "$1")"
}
owner_zone 0

# --- the client -----------------------------------------------------------

dane() { # port
    local rr
    rr=$(validated "_$1._tcp.$HOST" TLSA | tr -d ' ' | sed 's/^311/3 1 1 /') || return 1
    [ -n "$rr" ] || return 1
    openssl s_client -connect 127.0.0.1:"$1" -servername $HOST -tls1_3 -dane_tlsa_domain $HOST \
        -dane_tlsa_rrdata "$rr" -verify_return_error </dev/null > $W/dane.log 2>&1
}
server_spki() { # port
    openssl s_client -connect 127.0.0.1:"$1" -tls1_3 </dev/null 2>/dev/null |
        openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER -out $W/server.spki
    openssl s_client -connect 127.0.0.1:"$1" -tls1_3 </dev/null 2>/dev/null |
        openssl x509 -noout -ext subjectAltName | tr ',' '\n' | sed -n 's/^ *DNS://p' > $W/server.names
}
anchor_check() { # port state [args]
    local port=$1 state=$2; shift 2
    server_spki "$port"
    ace anchor verify --state "$state" --proof "$(validated _ace-proof.$HOST TXT)" --spki $W/server.spki "$@"
}

for port in 8443 8444; do
    dane $port || { cat $W/dane.log >&2; fail "DANE refused the owner on $port"; }
    grep -q "Verification: OK" $W/dane.log || fail "DANE did not verify on $port"
    grep -qi "mldsa65\|ML-DSA-65" $W/dane.log || fail "no ML-DSA-65 signature on $port"
done
[ "$(curl -s --resolve $HOST:8444:127.0.0.1 -k https://$HOST:8444/)" = "through aced" ] || fail "aced did not serve"
grep -q "denied" $W/aced.log && fail "aced denied nginx"

# First pin through DNSSEC, and through the certificate's label.
anchor_check 8443 $W/pin --anchor "$(validated _ace-anchor.$HOST TXT)" > /dev/null || fail "the DNSSEC first pin failed"
server_spki 8443
sans=(); while read -r n; do sans+=(--san "$n"); done < $W/server.names
anchor_check 8443 $W/cert.pin --anchor "$(validated _ace-anchor.$HOST TXT)" --server-name $HOST "${sans[@]}" \
    > /dev/null || fail "the certificate-bound first pin failed"
anchor_check 8444 $W/pin > /dev/null || fail "the aced site is not vouched for"

# --- the attacker forges DNSSEC -------------------------------------------

serve $W/certs/attacker0.pem "$(sa_uri attacker 0)" $W/attacker/credential
publish "$(tlsa_lines attacker 0 8443)" "$(as attacker ace anchor record $W/attacker/identity.sa -n $HOST --count 8)" \
    "$(as attacker ace anchor proof $W/attacker/identity.sa -n $HOST -a ML-DSA-65 -i 0 --count 8)"
dane 8443 || fail "plain DANE should accept the forged records; the test setup is wrong"
if anchor_check 8443 $W/pin 2> /dev/null; then fail "the pinned anchor accepted the attacker's key"; fi
if anchor_check 8443 $W/pin --anchor "$(validated _ace-anchor.$HOST TXT)" 2> /dev/null; then
    fail "the forged anchor record replaced the pin"
fi

# --- rotation with a revocation -------------------------------------------

as owner ace anchor sign $W/owner/identity.sa --count 8 --seq 1 --revoke ML-DSA-65:1 \
    -o $W/www/.well-known/ace-anchor/statement > /dev/null
chmod 644 $W/www/.well-known/ace-anchor/statement
serve $W/certs/owner1.pem "$(sa_uri owner 1)" $W/owner/credential
owner_zone 1
curl -sf --resolve $HOST:8443:127.0.0.1 -k https://$HOST:8443/.well-known/ace-anchor/statement -o $W/statement \
    || fail "the statement is not served"
dane 8443 || fail "DANE refused the rotated key"
anchor_check 8443 $W/pin --statement $W/statement > /dev/null || fail "the rotated key was refused"
grep -qx "revoke=ML-DSA-65:1" $W/pin || fail "the pin did not take the revocation"
# The aced site still uses index 0, which is now revoked.
server_spki 8444
if ace anchor verify --state $W/pin --proof "$(record owner proof -a ML-DSA-65 -i 0 | sed 's/^[^"]*//')" \
    --spki $W/server.spki 2> /dev/null; then
    fail "a revoked key was accepted"
fi

echo "test_trust_chain: ok"
