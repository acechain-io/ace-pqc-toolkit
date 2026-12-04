# Linux environment for the TPM, PKCS#11 and vsock tests. See run.sh.
FROM rust:1-trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        cmake libssl-dev openssl swtpm swtpm-tools tpm2-tools softhsm2 opensc pkcs11-provider socat \
    && rm -rf /var/lib/apt/lists/*
