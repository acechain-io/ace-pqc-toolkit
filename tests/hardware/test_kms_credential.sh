#!/bin/sh
# deploy/credential/aws-kms.sh with a stand-in for the AWS CLI, which only
# answers when the request names the expected key.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
program="$here/../../deploy/credential/aws-kms.sh"
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT

fail() {
    echo "test_kms_credential: $1" >&2
    exit 1
}

mkdir "$workdir/bin"
cat > "$workdir/bin/aws" <<'AWS'
#!/bin/sh
expected="kms decrypt --key-id arn:aws:kms:eu-west-1:111122223333:key/right --ciphertext-blob fileb://$ACE_KMS_BLOB --query Plaintext --output text"
[ "$*" = "$expected" ] || { echo "unexpected request: $*" >&2; exit 254; }
printf 'kms-credential' | base64
AWS
chmod 755 "$workdir/bin/aws"
printf 'blob' > "$workdir/credential.kms"
export PATH="$workdir/bin:$PATH" ACE_KMS_BLOB="$workdir/credential.kms"

[ "$(ACE_KMS_KEY_ID=arn:aws:kms:eu-west-1:111122223333:key/right sh "$program")" = kms-credential ] ||
    fail "the credential was not returned"
if ACE_KMS_KEY_ID=arn:aws:kms:eu-west-1:111122223333:key/other sh "$program" >/dev/null 2>&1; then
    fail "another key was accepted"
fi
if env -u ACE_KMS_KEY_ID sh "$program" >/dev/null 2>&1; then
    fail "the program ran without naming the key"
fi

echo "test_kms_credential: ok"
