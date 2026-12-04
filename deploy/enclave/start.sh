#!/bin/sh
# Entry point inside the enclave. Waits for the parent to send temporary AWS
# credentials on vsock port 5001, then serves the identity on vsock port 5000.
# The parent is not trusted: what it sends is parsed, never run, and only
# decides which AWS role asks KMS. KMS releases the credential only to an
# enclave whose image matches the key policy.
set -eu
umask 077
mkdir -p /run/ace
socat -u VSOCK-LISTEN:5001 CREATE:/run/ace/aws.env
export ACE_CRED_SOURCE=exec:/opt/ace/libexec/kms-attested.sh
exec /opt/ace/bin/aced --sa /etc/ace/identity.sa --vsock 5000 --policy /etc/ace/policy.conf
