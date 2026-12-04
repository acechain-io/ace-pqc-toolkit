// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

#include "ace_ossl.h"

#include <stdlib.h>

typedef struct {
    ACE_KEY *key;
} ACE_KEM;

static void *ace_kem_newctx(void *provctx)
{
    (void)provctx;
    return calloc(1, sizeof(ACE_KEM));
}

static void ace_kem_freectx(void *vctx)
{
    ACE_KEM *ctx = vctx;
    if (ctx == NULL)
        return;
    ace_key_down(ctx->key);
    free(ctx);
}

static void *ace_kem_dupctx(void *vctx)
{
    ACE_KEM *src = vctx;
    ACE_KEM *dst = calloc(1, sizeof(*dst));
    if (dst == NULL)
        return NULL;
    if (src->key != NULL) {
        ace_key_upref(src->key);
        dst->key = src->key;
    }
    return dst;
}

static int bind_key(ACE_KEM *ctx, void *provkey, int need_private)
{
    ACE_KEY *key = provkey;
    if (ctx == NULL || key == NULL || key->ct_len == 0)
        return 0;
    if (need_private && !key->has_private)
        return 0;
    ace_key_down(ctx->key);
    ace_key_upref(key);
    ctx->key = key;
    return 1;
}

static int ace_kem_encapsulate_init(void *vctx, void *provkey, const OSSL_PARAM params[])
{
    (void)params;
    return bind_key(vctx, provkey, 0);
}

static int ace_kem_decapsulate_init(void *vctx, void *provkey, const OSSL_PARAM params[])
{
    (void)params;
    return bind_key(vctx, provkey, 1);
}

static int ace_kem_do_encapsulate(void *vctx, unsigned char *ctext, size_t *clen,
                                  unsigned char *secret, size_t *secretlen)
{
    ACE_KEM *ctx = vctx;
    size_t ct_cap, ss_cap;
    int st;

    if (ctx == NULL || ctx->key == NULL || clen == NULL || secretlen == NULL)
        return 0;
    if (ctext == NULL || secret == NULL) {
        *clen = ctx->key->ct_len;
        *secretlen = ctx->key->ss_len;
        return 1;
    }
    ct_cap = *clen;
    ss_cap = *secretlen;
    if (ct_cap < ctx->key->ct_len || ss_cap < ctx->key->ss_len)
        return 0;
    *clen = ct_cap;
    *secretlen = ss_cap;
    st = ace_kem_encapsulate(ace_spec_id(ctx->key->alg), ctx->key->pk, ctx->key->pk_len,
                             ctext, clen, secret, secretlen);
    return st == ACE_OK;
}

static int ace_kem_do_decapsulate(void *vctx, unsigned char *secret, size_t *secretlen,
                                  const unsigned char *ctext, size_t clen)
{
    ACE_KEM *ctx = vctx;
    size_t cap;
    int st;

    if (ctx == NULL || ctx->key == NULL || !ctx->key->has_private || secretlen == NULL)
        return 0;
    if (secret == NULL) {
        *secretlen = ctx->key->ss_len;
        return 1;
    }
    cap = *secretlen;
    if (cap < ctx->key->ss_len)
        return 0;
    *secretlen = cap;
    st = ace_kem_decapsulate_buf(ctx->key->session, ace_spec_id(ctx->key->alg),
                                 ctx->key->domain, ctx->key->index,
                                 ctext, clen, secret, secretlen);
    return st == ACE_OK;
}

const OSSL_DISPATCH ace_kem_functions[] = {
    { OSSL_FUNC_KEM_NEWCTX, (void (*)(void))ace_kem_newctx },
    { OSSL_FUNC_KEM_FREECTX, (void (*)(void))ace_kem_freectx },
    { OSSL_FUNC_KEM_DUPCTX, (void (*)(void))ace_kem_dupctx },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (void (*)(void))ace_kem_encapsulate_init },
    { OSSL_FUNC_KEM_ENCAPSULATE, (void (*)(void))ace_kem_do_encapsulate },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT, (void (*)(void))ace_kem_decapsulate_init },
    { OSSL_FUNC_KEM_DECAPSULATE, (void (*)(void))ace_kem_do_decapsulate },
    { 0, NULL }
};
