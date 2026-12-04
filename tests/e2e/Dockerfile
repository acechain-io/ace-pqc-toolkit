# Trust chain end to end, see run.sh: the deployment image (patched nginx,
# OpenSSL 3.5, ace and the provider) plus aced, bind9 and delv.
FROM rust:1-bookworm AS aced
WORKDIR /src
COPY crates crates
RUN CARGO_TARGET_DIR=/src/target cargo build --release --locked --manifest-path crates/aced/Cargo.toml

FROM ace-pqc-toolkit-nginx
RUN apt-get update && apt-get install -y --no-install-recommends bind9 bind9-dnsutils bind9-utils curl procps \
    && rm -rf /var/lib/apt/lists/*
COPY --from=aced /src/target/release/aced /opt/ace/bin/aced
COPY tests/e2e/test_trust_chain.sh /test_trust_chain.sh
ENTRYPOINT ["bash", "/test_trust_chain.sh"]
