# Enclave image for AWS Nitro Enclaves. Build from the repository root after
# filling deploy/enclave/build/ (see docs/MANUAL.md, "Running aced in AWS Nitro Enclaves"):
#   docker build -f deploy/enclave/Dockerfile -t ace-enclave .
#   nitro-cli build-enclave --docker-uri ace-enclave:latest --output-file ace.eif
# The artifact, policy and encrypted credential are part of the image, so
# they are measured into PCR0 and the parent cannot replace them.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY crates /src/crates
ENV CARGO_TARGET_DIR=/src/target
RUN cargo build --release --locked --manifest-path crates/aced/Cargo.toml

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends socat ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/aced /opt/ace/bin/aced
# Built with bin/kmstool-enclave-cli/build.sh of aws-nitro-enclaves-sdk-c.
COPY deploy/enclave/build/kmstool_enclave_cli /opt/ace/bin/kmstool_enclave_cli
COPY deploy/enclave/build/libnsm.so /opt/ace/lib/libnsm.so
COPY deploy/enclave/start.sh deploy/enclave/kms-attested.sh /opt/ace/libexec/
COPY deploy/enclave/build/identity.sa deploy/enclave/build/policy.conf \
     deploy/enclave/build/credential.kms /etc/ace/
ENV LD_LIBRARY_PATH=/opt/ace/lib
ENTRYPOINT ["/opt/ace/libexec/start.sh"]
