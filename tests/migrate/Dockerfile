# ace-migrate end to end, see run.sh: the deployment image (patched nginx,
# OpenSSL 3.5, ace and the provider) plus ace-migrate, Let's Encrypt's test
# ACME server pebble, and BIND for TSIG-signed RFC 2136 updates.
FROM golang:1.27-trixie AS pebble
ARG PEBBLE_COMMIT=39065bb084771bb1c31046e0fd0c3c200a9e8b45
RUN git init -q /pebble && cd /pebble \
    && git fetch -q --depth 1 https://github.com/letsencrypt/pebble.git "$PEBBLE_COMMIT" \
    && git checkout -q FETCH_HEAD && CGO_ENABLED=0 go build -o /usr/local/bin/pebble ./cmd/pebble

FROM rust:1-bookworm AS migrate
WORKDIR /src
COPY crates/ace-migrate crates/ace-migrate
RUN CARGO_TARGET_DIR=/src/target cargo build --release --locked --manifest-path crates/ace-migrate/Cargo.toml

FROM ace-pqc-toolkit-nginx
RUN apt-get update && apt-get install -y --no-install-recommends bind9 bind9-dnsutils bind9-utils curl jq procps \
    && rm -rf /var/lib/apt/lists/*
COPY --from=pebble /usr/local/bin/pebble /opt/pebble/pebble
COPY --from=pebble /pebble/test/certs /opt/pebble/certs
COPY --from=migrate /src/target/release/ace-migrate /opt/ace/bin/ace-migrate
COPY tests/migrate/test_migrate.sh /test_migrate.sh
ENTRYPOINT ["bash", "/test_migrate.sh"]
