// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

#include "ace_ossl.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    ACE_KEY *key;
    unsigned char peer[32];
    int peer_set;
} ACE_KEX;

static void *ace_kex_newctx(void *provctx)
{
    (void)provctx;
    return calloc(1, sizeof(ACE_KEX));
}

static void ace_kex_freectx(void *vctx)
{
    ACE_KEX *ctx = vctx;
    if (ctx == NULL)
        return;
    ace_key_down(ctx->key);
    OPENSSL_cleanse(ctx->peer, sizeof(ctx->peer));
    free(ctx);
}

static void *ace_kex_dupctx(void *vctx)
{
    ACE_KEX *src = vctx;
    ACE_KEX *dst = calloc(1, sizeof(*dst));
    if (dst == NULL)
        return NULL;
    if (src->key != NULL) {
        ace_key_upref(src->key);
        dst->key = src->key;
    }
    memcpy(dst->peer, src->peer, sizeof(dst->peer));
    dst->peer_set = src->peer_set;
    return dst;
}

static int ace_kex_init(void *vctx, void *provkey, const OSSL_PARAM params[])
{
    ACE_KEX *ctx = vctx;
    ACE_KEY *key = provkey;

    if (ctx == NULL || key == NULL || key->alg != ACE_ALG_X25519 || !key->has_private)
        return 0;
    if (params != NULL && params[0].key != NULL)
        return 0;
    ace_key_down(ctx->key);
    ace_key_upref(key);
    ctx->key = key;
    return 1;
}

static int ace_kex_set_peer(void *vctx, void *peerkey)
{
    ACE_KEX *ctx = vctx;
    ACE_KEY *peer = peerkey;

    if (ctx == NULL || peer == NULL || peer->alg != ACE_ALG_X25519 || peer->pk == NULL
        || peer->pk_len != 32)
        return 0;
    memcpy(ctx->peer, peer->pk, 32);
    ctx->peer_set = 1;
    return 1;
}

static int ace_kex_derive(void *vctx, unsigned char *secret, size_t *secretlen, size_t outlen)
{
    ACE_KEX *ctx = vctx;

    if (ctx == NULL || ctx->key == NULL || secretlen == NULL)
        return 0;
    if (secret == NULL) {
        *secretlen = 32;
        return 1;
    }
    if (outlen < 32 || !ctx->peer_set)
        return 0;
    if (ace_x25519_agree(ctx->key->session, ctx->key->domain, ctx->key->index,
                         ctx->peer, secret) != ACE_OK)
        return 0;
    *secretlen = 32;
    return 1;
}

const OSSL_DISPATCH ace_keyexch_functions[] = {
    { OSSL_FUNC_KEYEXCH_NEWCTX, (void (*)(void))ace_kex_newctx },
    { OSSL_FUNC_KEYEXCH_FREECTX, (void (*)(void))ace_kex_freectx },
    { OSSL_FUNC_KEYEXCH_DUPCTX, (void (*)(void))ace_kex_dupctx },
    { OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))ace_kex_init },
    { OSSL_FUNC_KEYEXCH_SET_PEER, (void (*)(void))ace_kex_set_peer },
    { OSSL_FUNC_KEYEXCH_DERIVE, (void (*)(void))ace_kex_derive },
    { 0, NULL }
};
