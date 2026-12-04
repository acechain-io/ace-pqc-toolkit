#!/bin/sh
# Credential program for ACE_CRED_SOURCE=exec:/opt/ace/libexec/aws-kms.sh
#
# Prints the credential stored in /etc/ace/credential.kms, which was made with:
#   aws kms encrypt --key-id KEY --plaintext fileb://credential \
#       --query CiphertextBlob --output text | base64 -d > /etc/ace/credential.kms
#
# The host needs kms:Decrypt on that key only. Programs for other services
# follow the same shape: print the credential, exit non-zero on failure.
# ACE_KMS_KEY_ID is the ARN of KEY: KMS then refuses a blob made with any
# other key the host can decrypt with.
set -eu

plaintext=$(aws kms decrypt \
    --key-id "${ACE_KMS_KEY_ID:?set ACE_KMS_KEY_ID to the ARN of the key that encrypted the credential}" \
    --ciphertext-blob "fileb://${ACE_KMS_BLOB:-/etc/ace/credential.kms}" \
    --query Plaintext --output text)
printf '%s' "$plaintext" | base64 -d
