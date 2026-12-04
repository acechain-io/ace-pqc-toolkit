// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

#define _POSIX_C_SOURCE 200809L

#include "ace_ossl.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* NULL on a malformed escape or an encoded NUL. */
static char *percent_decode(const char *in, size_t len)
{
    char *out = malloc(len + 1);
    size_t i = 0, o = 0;

    if (out == NULL)
        return NULL;
    while (i < len) {
        int hi, lo;

        if (in[i] != '%') {
            out[o++] = in[i++];
            continue;
        }
        hi = i + 2 < len ? hex_nibble((unsigned char)in[i + 1]) : -1;
        lo = i + 2 < len ? hex_nibble((unsigned char)in[i + 2]) : -1;
        /* A decoded NUL would end the string early and select another key. */
        if (hi < 0 || lo < 0 || (hi == 0 && lo == 0)) {
            free(out);
            return NULL;
        }
        out[o++] = (char)((hi << 4) | lo);
        i += 3;
    }
    out[o] = '\0';
    return out;
}

/*
 * Fills values[i] for keys[i]. Every field must be known and appear once, so
 * text inserted into one value cannot override another field.
 */
static int parse_query(const char *query, const char *const keys[], char *values[], size_t count)
{
    const char *p = query;

    for (;;) {
        size_t n = strcspn(p, "&");
        const char *eq = memchr(p, '=', n);
        size_t i, klen = eq == NULL ? 0 : (size_t)(eq - p);

        for (i = 0; i < count; i++) {
            if (klen == strlen(keys[i]) && strncmp(p, keys[i], klen) == 0)
                break;
        }
        if (eq == NULL || i == count || values[i] != NULL) {
            fprintf(stderr, "ace-provider: unknown, repeated or empty URI field\n");
            return 0;
        }
        values[i] = percent_decode(eq + 1, n - klen - 1);
        if (values[i] == NULL) {
            fprintf(stderr, "ace-provider: bad escape in URI field %s\n", keys[i]);
            return 0;
        }
        if (p[n] == '\0')
            return 1;
        p += n + 1;
    }
}

int ace_key_from_uri(const char *uri, ACE_KEY **key_out)
{
    const char *qmark;
    const char *body;
    size_t prefix;
    int is_agent;
    char *path = NULL;
    static const char *const keys[] = { "alg", "domain", "index", "id", "key" };
    char *values[5] = { NULL, NULL, NULL, NULL, NULL };
    const char *alg_s, *domain, *index_s, *agent_id, *agent_key;
    size_t i;
    ACE_ALG alg;
    unsigned long long index;
    char *end = NULL;
    int ok = 0;

    if (uri == NULL || strncmp(uri, "ace:", 4) != 0)
        return 0;
    /*
     * Without "//", OSSL_STORE_open() first tries the whole URI as a file name
     * relative to the current directory, where someone else may have put a key.
     * Such a URI only gets here when that file does not exist.
     */
    if (strncmp(uri, "ace://", 6) != 0) {
        fprintf(stderr, "ace-provider: use ace:// instead of ace: in key URIs\n");
        return 0;
    }
    body = uri + 6;
    qmark = strchr(body, '?');
    if (qmark == NULL) {
        fprintf(stderr, "ace-provider: URI is missing a query\n");
        return 0;
    }
    is_agent = strncmp(body, "agent=", 6) == 0;
    if (!is_agent && strncmp(body, "sa=", 3) != 0) {
        fprintf(stderr, "ace-provider: URI source must be sa= or agent=\n");
        return 0;
    }
    prefix = is_agent ? 6 : 3;
    path = percent_decode(body + prefix, (size_t)(qmark - (body + prefix)));
    if (path == NULL) {
        fprintf(stderr, "ace-provider: bad escape in URI path\n");
        goto done;
    }
    if (!parse_query(qmark + 1, keys, values, sizeof(keys) / sizeof(keys[0])))
        goto done;
    alg_s = values[0];
    domain = values[1];
    index_s = values[2];
    agent_id = values[3];
    agent_key = values[4];
    if (!ace_alg_from_spec(alg_s, &alg)) {
        fprintf(stderr, "ace-provider: missing or unknown alg\n");
        goto done;
    }
    if (domain == NULL || domain[0] == '\0') {
        fprintf(stderr, "ace-provider: missing domain\n");
        goto done;
    }
    if (index_s == NULL) {
        fprintf(stderr, "ace-provider: missing index\n");
        goto done;
    }
    errno = 0;
    index = strtoull(index_s, &end, 10);
    /* strtoull() also takes spaces and signs, and wraps negative numbers. */
    if (!isdigit((unsigned char)index_s[0]) || *end != '\0' || errno != 0) {
        fprintf(stderr, "ace-provider: index is not an integer\n");
        goto done;
    }
    if ((agent_id != NULL) != is_agent) {
        fprintf(stderr, is_agent ? "ace-provider: missing id\n"
                                 : "ace-provider: id= belongs to ace://agent= URIs\n");
        goto done;
    }
    if (agent_key != NULL && !is_agent) {
        fprintf(stderr, "ace-provider: key= belongs to ace://agent= URIs\n");
        goto done;
    }
    ok = ace_key_from_parts(path, agent_id, agent_key, alg, domain, (uint64_t)index, key_out);

done:
    free(path);
    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++)
        free(values[i]);
    return ok;
}

typedef struct {
    ACE_KEY *key;
    int eof;
    char desc[96];
} ACE_STORE;

static void *ace_store_open_uri(const char *uri)
{
    ACE_STORE *ctx;
    ACE_KEY *key = NULL;

    if (uri == NULL || strncmp(uri, "ace:", 4) != 0)
        return NULL;
    if (!ace_key_from_uri(uri, &key))
        return NULL;
    ctx = calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        ace_key_down(key);
        return NULL;
    }
    ctx->key = key;
    snprintf(ctx->desc, sizeof(ctx->desc), "ace %s", ace_openssl_name(key->alg));
    return ctx;
}

static void *ace_store_open(void *provctx, const char *uri)
{
    (void)provctx;
    return ace_store_open_uri(uri);
}

static void *ace_store_open_ex(void *provctx, const char *uri, const OSSL_PARAM params[],
                               OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    (void)provctx;
    (void)params;
    (void)pw_cb;
    (void)pw_cbarg;
    return ace_store_open_uri(uri);
}

static int ace_store_load(void *loaderctx, OSSL_CALLBACK *object_cb, void *object_cbarg,
                          OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    ACE_STORE *ctx = loaderctx;
    int obj_type = OSSL_OBJECT_PKEY;
    OSSL_PARAM params[5];
    char *data_type;

    (void)pw_cb;
    (void)pw_cbarg;
    if (ctx == NULL || ctx->eof || ctx->key == NULL || object_cb == NULL)
        return 0;
    data_type = (char *)ace_openssl_name(ctx->key->alg);
    params[0] = OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &obj_type);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE, data_type, 0);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_REFERENCE,
                                                  &ctx->key, sizeof(ctx->key));
    params[3] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DESC, ctx->desc, 0);
    params[4] = OSSL_PARAM_construct_end();
    if (!object_cb(params, object_cbarg))
        return 0;
    ctx->eof = 1;
    return 1;
}

static int ace_store_eof(void *loaderctx)
{
    ACE_STORE *ctx = loaderctx;
    return ctx == NULL || ctx->eof || ctx->key == NULL;
}

static int ace_store_close(void *loaderctx)
{
    ACE_STORE *ctx = loaderctx;
    if (ctx == NULL)
        return 1;
    ace_key_down(ctx->key);
    free(ctx);
    return 1;
}

static int ace_store_export_object(void *loaderctx, const void *objref, size_t objref_sz,
                                   OSSL_CALLBACK *export_cb, void *export_cbarg)
{
    (void)loaderctx;
    (void)objref;
    (void)objref_sz;
    (void)export_cb;
    (void)export_cbarg;
    return 0;
}

const OSSL_DISPATCH ace_store_functions[] = {
    { OSSL_FUNC_STORE_OPEN, (void (*)(void))ace_store_open },
    { OSSL_FUNC_STORE_OPEN_EX, (void (*)(void))ace_store_open_ex },
    { OSSL_FUNC_STORE_LOAD, (void (*)(void))ace_store_load },
    { OSSL_FUNC_STORE_EOF, (void (*)(void))ace_store_eof },
    { OSSL_FUNC_STORE_CLOSE, (void (*)(void))ace_store_close },
    { OSSL_FUNC_STORE_EXPORT_OBJECT, (void (*)(void))ace_store_export_object },
    { 0, NULL }
};
