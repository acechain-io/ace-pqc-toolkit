FROM rust:1-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake curl ca-certificates perl pkg-config \
        libpcre2-dev zlib1g-dev patch \
    && rm -rf /var/lib/apt/lists/*

# Change a version and its checksum together.
ARG OPENSSL_VERSION=3.5.9
ARG OPENSSL_SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
RUN curl -fsSL -o /tmp/openssl.tar.gz "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
    && echo "${OPENSSL_SHA256}  /tmp/openssl.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/openssl.tar.gz -C /tmp \
    && cd "/tmp/openssl-${OPENSSL_VERSION}" \
    && ./config --prefix=/usr/local --libdir=lib --openssldir=/usr/local/ssl \
        shared -Wl,-rpath,/opt/ace/lib \
    && make -j"$(nproc)" \
    && make install_sw

ARG NGINX_VERSION=1.28.3
ARG NGINX_SHA256=2c96a946bfb0882a21744ed429770a2123ae1828c7c48665092993ddee91a918
COPY deploy/nginx/ngx_event_openssl_cache.c.patch /tmp/ngx_event_openssl_cache.c.patch
RUN curl -fsSL -o /tmp/nginx.tar.gz "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
    && echo "${NGINX_SHA256}  /tmp/nginx.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/nginx.tar.gz -C /tmp \
    && cd "/tmp/nginx-${NGINX_VERSION}" \
    && patch -p1 < /tmp/ngx_event_openssl_cache.c.patch \
    && ./configure --prefix=/opt/ace/nginx \
        --with-http_ssl_module \
        --with-cc-opt="-I/usr/local/include" \
        --with-ld-opt="-L/usr/local/lib -Wl,-rpath,/opt/ace/lib" \
    && make -j"$(nproc)" \
    && make install

WORKDIR /src
COPY crates /src/crates
COPY providers /src/providers
COPY Makefile /src/Makefile
ENV OPENSSL_PREFIX=/usr/local
RUN make provider cli

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcre2-8-0 zlib1g ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/ace/bin /opt/ace/lib /opt/ace/sa /opt/ace/certs

COPY --from=build /usr/local/lib/libssl.so* /opt/ace/lib/
COPY --from=build /usr/local/lib/libcrypto.so* /opt/ace/lib/
COPY --from=build /usr/local/bin/openssl /opt/ace/bin/openssl
COPY --from=build /opt/ace/nginx /opt/ace/nginx
COPY --from=build /src/target/release/libace_ffi.so /opt/ace/lib/libace_ffi.so
COPY --from=build /src/target/release/ace /opt/ace/bin/ace
COPY --from=build /src/providers/openssl/build/ace_provider.so /opt/ace/lib/ace_provider.so
COPY deploy/openssl/openssl_ace.cnf /opt/ace/openssl_ace.cnf
COPY deploy/nginx/pqc_tls13.conf /opt/ace/nginx.conf
COPY deploy/docker/entrypoint.sh /opt/ace/bin/entrypoint.sh

RUN chmod 755 /opt/ace/bin/entrypoint.sh /opt/ace/bin/ace /opt/ace/bin/openssl /opt/ace/lib/ace_provider.so \
    && ln -sf /opt/ace/nginx/sbin/nginx /opt/ace/bin/nginx

ENV PATH="/opt/ace/bin:/opt/ace/nginx/sbin:${PATH}"
ENV LD_LIBRARY_PATH="/opt/ace/lib"
ENV OPENSSL_CONF="/opt/ace/openssl_ace.cnf"

EXPOSE 8443 8444
ENTRYPOINT ["/opt/ace/bin/entrypoint.sh"]
