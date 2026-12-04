// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

/*
 * A TLS 1.3 server that serves a Merkle Tree Certificate with a key that
 * stays in ACE: the key is opened through OSSL_STORE (an ace:// URI) and
 * matched to the certificate by public key, so no private key file exists.
 * s_server cannot do this, since -tai_keys reads only PEM private keys.
 *
 *   mtc_server PORT KEY_URI CREDENTIAL_PEM FALLBACK_CERT COUNT
 *
 * FALLBACK_CERT is an ordinary certificate for the same key, sent to clients
 * that do not request the MTC's trust anchor; OpenSSL offers TLS 1.3 only
 * with one. Serves COUNT connections and writes a line to each.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/store.h>

static EVP_PKEY *load_key(const char *uri)
{
    OSSL_STORE_CTX *store = OSSL_STORE_open(uri, NULL, NULL, NULL, NULL);
    EVP_PKEY *key = NULL;

    while (store != NULL && key == NULL && !OSSL_STORE_eof(store)) {
        OSSL_STORE_INFO *info = OSSL_STORE_load(store);
        if (info != NULL && OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PKEY)
            key = OSSL_STORE_INFO_get1_PKEY(info);
        OSSL_STORE_INFO_free(info);
    }
    OSSL_STORE_close(store);
    return key;
}

int main(int argc, char **argv)
{
    STACK_OF(EVP_PKEY) *keys = sk_EVP_PKEY_new_null();
    STACK_OF(SSL_CREDENTIAL) *creds = sk_SSL_CREDENTIAL_new_null();
    struct sockaddr_in addr;
    SSL_CTX *ctx;
    X509 *fallback = NULL;
    EVP_PKEY *key;
    BIO *in;
    int fd, one = 1, i, count;

    if (argc != 6) {
        fprintf(stderr, "usage: mtc_server PORT KEY_URI CREDENTIAL_PEM FALLBACK_CERT COUNT\n");
        return 2;
    }
    count = atoi(argv[5]);
    if ((key = load_key(argv[2])) == NULL || !sk_EVP_PKEY_push(keys, key)) {
        fprintf(stderr, "mtc_server: cannot open %s\n", argv[2]);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if ((in = BIO_new_file(argv[3], "r")) == NULL
        || !SSL_parse_certificates_with_properties(in, keys, creds)
        || sk_SSL_CREDENTIAL_num(creds) != 1) {
        fprintf(stderr, "mtc_server: %s does not hold one credential for this key\n", argv[3]);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    BIO_free(in);
    ctx = SSL_CTX_new(TLS_server_method());
    if ((in = BIO_new_file(argv[4], "r")) == NULL
        || (fallback = PEM_read_bio_X509(in, NULL, NULL, NULL)) == NULL) {
        fprintf(stderr, "mtc_server: cannot read %s\n", argv[4]);
        return 1;
    }
    BIO_free(in);
    if (ctx == NULL || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)
        || !SSL_CTX_use_certificate(ctx, fallback) || !SSL_CTX_use_PrivateKey(ctx, key)
        || !SSL_CTX_add1_credential(ctx, sk_SSL_CREDENTIAL_value(creds, 0))) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)atoi(argv[1]));
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
        perror("mtc_server");
        return 1;
    }
    printf("ready\n");
    fflush(stdout);
    for (i = 0; i < count; i++) {
        int conn = accept(fd, NULL, NULL);
        SSL *ssl = SSL_new(ctx);

        SSL_set_fd(ssl, conn);
        if (SSL_accept(ssl) == 1) {
            static const char line[] = "served by an ACE key under a Merkle Tree Certificate\n";
            SSL_write(ssl, line, sizeof(line) - 1);
            SSL_shutdown(ssl);
        } else {
            ERR_print_errors_fp(stderr);
        }
        SSL_free(ssl);
        close(conn);
    }
    sk_SSL_CREDENTIAL_pop_free(creds, SSL_CREDENTIAL_free);
    sk_EVP_PKEY_pop_free(keys, EVP_PKEY_free);
    SSL_CTX_free(ctx);
    X509_free(fallback);
    close(fd);
    return 0;
}
