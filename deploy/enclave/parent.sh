#!/bin/sh
# Runs on the parent instance, after nitro-cli run-enclave. Sends the instance
# role's temporary AWS credentials to the enclave with CID $1. KMS traffic
# goes through vsock-proxy on port 8000 (nitro-enclaves-vsock-proxy.service).
# Needs curl, jq and socat.
set -eu
cid=${1:?usage: parent.sh ENCLAVE_CID}
imds=http://169.254.169.254/latest
token=$(curl -fsS -X PUT "$imds/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
get() { curl -fsS -H "X-aws-ec2-metadata-token: $token" "$imds/$1"; }
role=$(get meta-data/iam/security-credentials/)
creds=$(get "meta-data/iam/security-credentials/$role")
message=$(
    printf 'AWS_REGION=%s\n' "$(get meta-data/placement/region)"
    printf '%s' "$creds" | jq -r '"AWS_ACCESS_KEY_ID=\(.AccessKeyId)\nAWS_SECRET_ACCESS_KEY=\(.SecretAccessKey)\nAWS_SESSION_TOKEN=\(.Token)"'
)
# The enclave listens once it has booted.
for _ in $(seq 60); do
    if printf '%s\n' "$message" | socat -u - "VSOCK-CONNECT:$cid:5001" 2>/dev/null; then
        exit 0
    fi
    sleep 1
done
echo "parent.sh: enclave $cid did not accept the credentials" >&2
exit 1
