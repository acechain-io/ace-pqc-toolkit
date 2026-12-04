#!/bin/bash
# ace-migrate end to end: a fleet of one nginx with classic key files is
# inventoried, planned and re-keyed with ACE-derived P-256 keys.
#   - www: P-256 key (group-readable) under a P-256 corporate CA; replaced
#     through ACME (pebble, http-01 served by the same nginx);
#   - api: RSA, self-signed, no X25519MLKEM768; replaced self-signed;
#   - old: P-256, self-signed, expiring; its entry is broken on purpose (a
#     key URI nginx cannot open), so nginx -t fails and it is rolled back
#     while the others go through, then fixed and resumed;
#   - TLSA 3 1 1 records go to BIND by TSIG-signed nsupdate and are checked
#     with delv against the zone's DNSSEC key.
set -euo pipefail

W=/w
ZONE=example.test
mkdir -p $W/nginx/conf.d $W/certs $W/keys $W/ca $W/dns $W/webroot $W/ace
cd $W
fail() {
    echo "test_migrate: $1" >&2
    for log in nginx.log named.log pebble.log apply.log; do [ ! -s $W/$log ] || { echo "--- $log"; tail -30 $W/$log; } >&2; done
    exit 1
}
wait_for() { # pattern file
    for _ in $(seq 100); do grep -q "$1" "$2" 2>/dev/null && return 0; sleep 0.1; done
    fail "timed out waiting for $1 in $2"
}
export ACE_PROVIDER=/opt/ace/lib/ace_provider.so OPENSSL=/opt/ace/bin/openssl ACE_PASSPHRASE=migrate-e2e

# --- DNS: a zone BIND signs itself and that takes TSIG-signed updates ------

tsig-keygen -a hmac-sha256 migrate > dns/tsig.key
cat > dns/zone <<ZONEFILE
\$TTL 60
@ IN SOA ns hostmaster 1 60 60 600 60
@ IN NS ns
ns IN A 127.0.0.1
www IN A 127.0.0.1
api IN A 127.0.0.1
old IN A 127.0.0.1
ZONEFILE
cat > dns/named.conf <<CONF
include "$W/dns/tsig.key";
options { directory "$W/dns"; listen-on port 5300 { 127.0.0.1; }; listen-on-v6 { none; };
  recursion no; dnssec-validation no; pid-file none; session-keyfile none; };
controls { };
zone "$ZONE" { type primary; file "zone"; allow-update { key migrate; };
  dnssec-policy default; key-directory "$W/dns"; };
CONF
named -g -c $W/dns/named.conf > $W/named.log 2>&1 &
wait_for 'running$' $W/named.log
for _ in $(seq 100); do
    dig @127.0.0.1 -p 5300 +dnssec $ZONE SOA | grep -q RRSIG && break
    sleep 0.2
done
dig @127.0.0.1 -p 5300 +noall +answer $ZONE DNSKEY |
    awk '$5 == 257 { printf "trust-anchors { %s static-key %s %s %s \"", $1, $5, $6, $7
        for (i = 8; i <= NF; i++) printf "%s", $i; print "\"; };" }' > dns/anchor
grep -q static-key dns/anchor || fail "the zone was not signed"
validated() { # name type: RDATA only from an answer delv fully validated
    local answer
    answer=$(delv @127.0.0.1 -p 5300 -a $W/dns/anchor +root=$ZONE "$1" "$2" 2>&1) || return 1
    grep -q '^; fully validated' <<< "$answer" || return 1
    awk -v t="$2" '$4 == t { $1 = $2 = $3 = $4 = ""; sub(/^ +/, ""); print }' <<< "$answer"
}

# --- pebble, resolving through BIND and validating http-01 on port 80 -----

cat > pebble.json <<JSON
{ "pebble": { "listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000",
  "certificate": "/opt/pebble/certs/localhost/cert.pem", "privateKey": "/opt/pebble/certs/localhost/key.pem",
  "httpPort": 80, "tlsPort": 5001, "ocspResponderURL": "", "externalAccountBindingRequired": false,
  "domainBlocklist": [], "retryAfter": { "authz": 1, "order": 1 }, "keyAlgorithm": "ecdsa",
  "profiles": { "default": { "description": "test", "validityPeriod": 7776000 } } } }
JSON
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 /opt/pebble/pebble -config pebble.json -dnsserver 127.0.0.1:5300 \
    > $W/pebble.log 2>&1 &
wait_for 'ACME directory available' $W/pebble.log

# --- the fleet before: key files on disk ----------------------------------

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca/ca.key 2>/dev/null
openssl req -new -x509 -key ca/ca.key -subj "/CN=Example Corporate P-256 CA" -days 365 -out ca/ca.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out keys/www.key 2>/dev/null
openssl req -new -key keys/www.key -subj "/CN=www.example.test" -out ca/www.csr
printf 'subjectAltName=DNS:www.example.test\n' > ca/ext
openssl x509 -req -in ca/www.csr -CA ca/ca.pem -CAkey ca/ca.key -days 200 -extfile ca/ext -out ca/www.pem 2>/dev/null
cat ca/www.pem ca/ca.pem > certs/www.pem
chmod 640 keys/www.key
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/api.key 2>/dev/null
openssl req -new -x509 -key keys/api.key -subj "/CN=api.example.test" -addext "subjectAltName=DNS:api.example.test" \
    -days 200 -out certs/api.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out keys/old.key 2>/dev/null
openssl req -new -x509 -key keys/old.key -subj "/CN=old.example.test" -addext "subjectAltName=DNS:old.example.test" \
    -days 10 -out certs/old.pem
chmod 600 keys/api.key keys/old.key

cat > nginx/nginx.conf <<NGINX
worker_processes 1;
daemon off;
error_log $W/nginx.log info;
pid $W/nginx.pid;
events { worker_connections 64; }
http {
    access_log off;
    include conf.d/*.conf;
    server {
        listen 80;
        location /.well-known/acme-challenge/ { root $W/webroot; }
        location / { return 404; }
    }
}
NGINX
site() { # name port certificate key [extra]
    cat > nginx/conf.d/$1.conf <<SITE
server {
    listen $2 ssl;
    server_name $1.$ZONE;
    ssl_certificate $3;
    ssl_certificate_key $4;
    ssl_protocols TLSv1.2 TLSv1.3;
    ${5:-}
    location / { default_type text/plain; return 200 "$1\\n"; }
}
SITE
}
# A path relative to the configuration prefix, and a quoted one.
site www 8443 ../certs/www.pem $W/keys/www.key
site api 8444 $W/certs/api.pem "\"$W/keys/api.key\"" "ssl_conf_command Groups X25519:prime256v1;"
site old 8445 $W/certs/old.pem $W/keys/old.key
nginx -c $W/nginx/nginx.conf &
for _ in $(seq 100); do
    openssl s_client -connect 127.0.0.1:8445 </dev/null >/dev/null 2>&1 && break
    sleep 0.1
done

# The raw public key a port serves, as hex.
served() { # port name
    openssl s_client -connect 127.0.0.1:"$1" -servername "$2" </dev/null 2>/dev/null |
        openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER | od -An -tx1 | tr -d ' \n'
}
file_key() { openssl pkey -in "$1" -pubout -outform DER | od -An -tx1 | tr -d ' \n'; }
[ "$(served 8443 www.$ZONE)" = "$(file_key keys/www.key)" ] || fail "nginx does not serve the www key file"

# --- inventory ------------------------------------------------------------

ace-migrate inventory --nginx-conf $W/nginx/nginx.conf --path $W/keys \
    --endpoint 127.0.0.1:8443 --endpoint 127.0.0.1:8444 --endpoint 127.0.0.1:8445 -o inventory.json
ace-migrate inventory --nginx-conf $W/nginx/nginx.conf --path $W/keys \
    --endpoint 127.0.0.1:8443 --endpoint 127.0.0.1:8444 --format md -o inventory.md
q() { jq -e "$@" inventory.json > /dev/null || fail "inventory: $*"; }
q '.servers | length == 4'
q '.keys | length == 3'
q --arg k $W/keys/www.key '.keys[] | select(.path == $k) | .key.algorithm == "P-256" and .mode == "0640"
    and .certificate == "/w/certs/www.pem"
    and (.findings | index("quantum-vulnerable") and index("p256-server-key") and index("key-file-exposed")
    and index("key-file-on-disk"))'
q --arg k $W/keys/api.key '.keys[] | select(.path == $k) | .key == {"algorithm": "RSA", "bits": 2048}
    and (.findings | index("quantum-vulnerable") and (index("key-file-exposed") | not))'
q '.certificates[] | select(.source == "/w/certs/www.pem") | (.certificates | length == 2)
    and .certificates[1].key.algorithm == "P-256" and (.findings | index("chrome-p256-ca"))'
q '.certificates[] | select(.source == "/w/certs/old.pem") | .findings | index("expires-soon")'
q '.certificates[] | select(.source == "/w/certs/api.pem") | .findings | (index("expires-soon") | not)'
q '.endpoints[] | select(.endpoint == "127.0.0.1:8443") | .x25519mlkem768 == true
    and (.chain.findings | index("chrome-p256-ca"))'
q '.endpoints[] | select(.endpoint == "127.0.0.1:8444") | .x25519mlkem768 == false
    and .chain.certificates[0].key.algorithm == "RSA"'
q '.servers[] | select(.server_names == ["www.example.test"]) | .certificates[0].value == "/w/nginx/../certs/www.pem"'
grep -q '^| key-file-on-disk | 3 |$' inventory.md || fail "Markdown counts"
grep -q '^| www.example.test | 8443 ssl ' inventory.md || fail "Markdown host table"
grep -q '^| 127.0.0.1:8444 | endpoint | RSA-2048 | .* | no |' inventory.md || fail "Markdown endpoint row"

# --- plan -----------------------------------------------------------------

ace init -o $W/ace/identity.sa --profile mobile > /dev/null
ace-migrate plan --inventory inventory.json --artifact $W/ace/identity.sa \
    --acme-directory https://localhost:14000/dir --webroot $W/webroot -o plan.json > /dev/null
p() { jq -e "$@" plan.json > /dev/null || fail "plan: $*"; }
p '[.entries[].id] == ["0-api.example.test", "1-old.example.test", "2-www.example.test"]'
p '.entries[0].source == {"kind": "self-signed"} and .entries[1].source.kind == "self-signed"'
p '.entries[2].source == {"kind": "acme", "directory": "https://localhost:14000/dir", "webroot": "/w/webroot"}'
p '.entries[2].key_uri == "ace://sa=/w/ace/identity.sa?alg=P-256&domain=tls-server&index=2"'
p '.entries[2].key.raw == "/w/keys/www.key" and .entries[2].connect == "127.0.0.1:8443"'

# Break one entry: a key URI for an aced that is not running.
jq '.entries[1].key_uri = "ace://agent=/run/ace/missing.sock?id=default&alg=P-256&domain=tls-server&index=1"' \
    plan.json > plan.broken && mv plan.broken plan.json

# --- dry run changes nothing ----------------------------------------------

before=$(cat nginx/conf.d/*.conf | sha256sum)
ace-migrate apply plan.json --dry-run > dry.log
grep -q '^2-www.example.test: P-256 index 2 (ACME from https://localhost:14000/dir' dry.log || fail "dry run output"
[ "$(cat nginx/conf.d/*.conf | sha256sum)" = "$before" ] || fail "the dry run changed the configuration"
[ ! -e plan.result.json ] || fail "the dry run wrote a log"
[ ! -e certs/www.example.test.ace-2.pem ] || fail "the dry run issued a certificate"

# --- apply ----------------------------------------------------------------

cp nginx/conf.d/old.conf old.conf.orig
apply() {
    ace-migrate apply plan.json --acme-ca /opt/pebble/certs/pebble.minica.pem --acme-email ops@example.test \
        --nsupdate 127.0.0.1:5300 --tsig-key $W/dns/tsig.key --zone $ZONE > $W/apply.log 2>&1
}
if apply; then fail "apply succeeded with a broken entry"; fi
r() { jq -e "$@" plan.result.json > /dev/null || fail "result: $*"; }
r '.entries[] | select(.id == "0-api.example.test") | .status == "verified" and .dns == "published"'
r '.entries[] | select(.id == "2-www.example.test") | .status == "verified" and .dns == "published"'
r '.entries[] | select(.id == "1-old.example.test") | .status == "failed"
    and (.message | contains("nginx -t failed") and contains("configuration restored"))'
r '.entries[] | select(.id == "2-www.example.test") | .backups == ["/w/plan.result.backups/2-www.example.test.0.www.conf"]'
grep -q "$W/keys/www.key" plan.result.backups/2-www.example.test.0.www.conf || fail "the backup is not the original"


public() { ace inspect $W/ace/identity.sa -a P-256 -i "$1" | sed -n 's/^public: //p'; }
check_ace() { # port name index
    case "$(served "$1" "$2")" in *"$(public "$3")") ;; *) fail "$2 does not serve ACE key $3" ;; esac
}
check_ace 8443 www.$ZONE 2
check_ace 8444 api.$ZONE 0
[ "$(served 8445 old.$ZONE)" = "$(file_key keys/old.key)" ] || fail "the rolled-back server lost its key"
cmp -s nginx/conf.d/old.conf old.conf.orig || fail "old.conf was not restored"
! grep -q "$W/keys/www.key" nginx/conf.d/www.conf || fail "www.conf still names the old key file"
grep -q 'ssl_certificate_key "ace://sa=/w/ace/identity.sa?alg=P-256&domain=tls-server&index=2";' nginx/conf.d/www.conf ||
    fail "www.conf does not name the ACE key"
[ "$(curl -s --resolve www.$ZONE:8443:127.0.0.1 -k https://www.$ZONE:8443/)" = "www" ] || fail "www does not answer"

# The www certificate comes from pebble and chains to its root; api's is self-signed.
curl -sk https://localhost:15000/roots/0 > pebble-root.pem
www_cert=$W/certs/www.example.test.ace-2.pem
openssl verify -CAfile pebble-root.pem -untrusted $www_cert $www_cert > /dev/null || fail "the ACME chain does not verify"
openssl x509 -in $www_cert -noout -ext subjectAltName | grep -q 'DNS:www.example.test' || fail "ACME certificate names"
api_cert=$W/certs/api.example.test.ace-0.pem
[ "$(openssl x509 -in $api_cert -noout -subject)" = "subject=CN=api.example.test" ] || fail "api certificate"
openssl verify -CAfile $api_cert $api_cert > /dev/null || fail "the api certificate is not self-signed"
[ -z "$(ls $W/webroot/.well-known/acme-challenge)" ] || fail "challenge files were left behind"

# TLSA records, DNSSEC-validated, match what ace dns derives.
# dig prints the hex in upper case and in groups; ace in one lower-case run.
tlsa() { ace dns $W/ace/identity.sa -n "$1.$ZONE" -a P-256 -i "$2" --port "$3" | sed 's/.* TLSA //' | tr -d ' ' | tr a-f A-F; }
rdata() { validated "_$1._tcp.$2.$ZONE" TLSA | tr -d ' '; }
[ "$(rdata 8443 www)" = "$(tlsa www 2 8443)" ] || fail "www TLSA not published or not validated"
[ "$(rdata 8444 api)" = "$(tlsa api 0 8444)" ] || fail "api TLSA not published or not validated"
[ -z "$(rdata 8445 old)" ] || fail "a TLSA record was published for the failed entry"

# Old key files stay until the operator destroys them.
r '.old_keys_ready_to_destroy == ["/w/keys/api.key", "/w/keys/www.key"]'
[ -f keys/www.key ] && [ -f keys/api.key ] || fail "an old key file was deleted"
grep -q "ready to destroy after confirmation: /w/keys/www.key" apply.log || fail "old keys not reported"

# --- resume: done entries are skipped; the fixed entry goes through --------

www_before=$(stat -c %Y $www_cert)
if apply; then fail "the broken entry passed on the second run"; fi
grep -q '^2-www.example.test: already verified, skipped$' apply.log || fail "www was not skipped"
grep -q '^0-api.example.test: already verified, skipped$' apply.log || fail "api was not skipped"
[ "$(stat -c %Y $www_cert)" = "$www_before" ] || fail "the second run touched the www certificate"

jq '.entries[1].key_uri = "ace://sa=/w/ace/identity.sa?alg=P-256&domain=tls-server&index=1"' plan.json > plan.fixed &&
    mv plan.fixed plan.json
apply || fail "apply failed after the entry was fixed"
check_ace 8445 old.$ZONE 1
check_ace 8443 www.$ZONE 2
r '[.entries[].status] | all(. == "verified")'
r '.old_keys_ready_to_destroy | length == 3'
[ "$(rdata 8445 old)" = "$(tlsa old 1 8445)" ] || fail "old TLSA not published"
ace-migrate inventory --nginx-conf $W/nginx/nginx.conf -o after.json
jq -e '.keys == [] and ([.servers[].keys[].raw | select(startswith("ace://"))] | length == 3)' after.json > /dev/null ||
    fail "a key file is still served after the migration"

echo "test_migrate: ok"
