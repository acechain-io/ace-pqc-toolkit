# Merkle Tree Certificates end to end, see run.sh. Both upstreams are pinned:
# OpenSSL's MTC feature branch (draft-ietf-plants-merkle-tree-certs-06, Trust
# Anchor IDs -06) and the PLANTS working group's demo CA at the -06 tag.
FROM golang:1.27-trixie AS demo
ARG PLANTS_COMMIT=e105857f778e8fe8389dbd3ff2bf8b4fa42cb3be
RUN git init -q /plants && cd /plants \
    && git fetch -q --depth 1 https://github.com/ietf-plants-wg/merkle-tree-certs.git "$PLANTS_COMMIT" \
    && git checkout -q FETCH_HEAD && cd demo && go build -o /usr/local/bin/mtc-demo .

FROM rust:1-trixie
ARG OPENSSL_COMMIT=a6c30526dc4e019ec65cb4e33c2828ae725c99d6
RUN apt-get update && apt-get install -y --no-install-recommends cmake perl jq \
    && rm -rf /var/lib/apt/lists/*
RUN git init -q /openssl && cd /openssl \
    && git fetch -q --depth 1 https://github.com/openssl/openssl.git "$OPENSSL_COMMIT" \
    && git checkout -q FETCH_HEAD \
    && ./Configure --prefix=/opt/mtc-ossl --libdir=lib shared no-tests \
    && make -j"$(nproc)" >/dev/null && make install_sw >/dev/null && cd / && rm -rf /openssl
COPY --from=demo /usr/local/bin/mtc-demo /usr/local/bin/mtc-demo
COPY --from=demo /plants/demo/mtc.json /opt/mtc-demo.json
WORKDIR /src
COPY Makefile ./
COPY crates crates
COPY providers providers
RUN make OPENSSL_PREFIX=/opt/mtc-ossl provider cli >/dev/null
COPY tests/mtc/mtc_server.c tests/mtc/test_mtc.sh /src/tests/mtc/
RUN cc -Wall -Wextra -I/opt/mtc-ossl/include tests/mtc/mtc_server.c -L/opt/mtc-ossl/lib \
        -lssl -lcrypto -Wl,-rpath,/opt/mtc-ossl/lib -o /usr/local/bin/mtc_server
ENV PATH="/opt/mtc-ossl/bin:${PATH}" LD_LIBRARY_PATH=/opt/mtc-ossl/lib:/src/target/release
ENTRYPOINT ["sh", "/src/tests/mtc/test_mtc.sh"]
