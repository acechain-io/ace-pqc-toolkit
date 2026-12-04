# Build from the repository root:
#   docker build -f examples/agent-service/Dockerfile -t ace-agent-service .
#   docker run --rm ace-agent-service
FROM rust:1-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Makefile ./
COPY crates crates
COPY providers providers
RUN make provider aced OPENSSL_PREFIX=/usr \
    && CARGO_TARGET_DIR=/src/target cargo build --release --locked --manifest-path crates/ace-cli/Cargo.toml

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        bind9 bind9-dnsutils bind9-utils openssl procps \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/ace/lib
COPY --from=build /src/target/release/ace /src/target/release/aced /usr/local/bin/
COPY --from=build /src/target/release/libace_ffi.so /src/providers/openssl/build/ace_provider.so /opt/ace/lib/
COPY deploy/openssl/openssl_ace.cnf /opt/ace/openssl_ace.cnf
COPY examples/agent-service/run.sh /run.sh
ENV OPENSSL_CONF=/opt/ace/openssl_ace.cnf LD_LIBRARY_PATH=/opt/ace/lib
ENTRYPOINT ["bash", "/run.sh"]
