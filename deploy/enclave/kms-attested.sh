#!/bin/sh
# Credential program inside the enclave. kmstool_enclave_cli asks KMS to
# decrypt /etc/ace/credential.kms; the key policy lets only this enclave image
# do that. It prints the credential and removes the AWS credentials.
set -eu
env=/run/ace/aws.env
trap 'rm -f "$env"' EXIT
# Values come from the parent, so only the characters they can contain pass.
value() {
    sed -n "s|^$1=\([A-Za-z0-9/+=._-]*\)\$|\1|p" "$env" | head -n 1
}
region=$(value AWS_REGION)
id=$(value AWS_ACCESS_KEY_ID)
secret=$(value AWS_SECRET_ACCESS_KEY)
token=$(value AWS_SESSION_TOKEN)
for v in "$region" "$id" "$secret" "$token"; do
    [ -n "$v" ] || { echo "kms-attested.sh: incomplete AWS credentials" >&2; exit 1; }
done
out=$(/opt/ace/bin/kmstool_enclave_cli decrypt --region "$region" --proxy-port 8000 \
    --aws-access-key-id "$id" --aws-secret-access-key "$secret" --aws-session-token "$token" \
    --ciphertext "$(base64 -w0 /etc/ace/credential.kms)")
case "$out" in
"PLAINTEXT: "*) printf '%s' "${out#PLAINTEXT: }" | base64 -d ;;
*) echo "kms-attested.sh: KMS did not return the credential" >&2; exit 1 ;;
esac
