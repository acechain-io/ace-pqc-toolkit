// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

#include "ace_ossl.h"

#include <openssl/x509.h>

#include <stdlib.h>
#include <string.h>

typedef struct {
    ACE_ALG alg; /* the algorithm this context was fetched for */
    ACE_KEY *key;
    unsigned char *msg;
    size_t msg_len;
    size_t msg_cap;
    unsigned char ctx[255];
    size_t ctx_len;
    unsigned char *verify_sig;
    size_t verify_sig_len;
} ACE_SIG;

static void *ace_sig_newctx(ACE_ALG alg)
{
    ACE_SIG *ctx = calloc(1, sizeof(*ctx));
    if (ctx != NULL)
        ctx->alg = alg;
    return ctx;
}

static void ace_sig_freectx(void *vctx)
{
    ACE_SIG *ctx = vctx;
    if (ctx == NULL)
        return;
    if (ctx->msg != NULL) {
        OPENSSL_cleanse(ctx->msg, ctx->msg_cap);
        free(ctx->msg);
    }
    free(ctx->verify_sig);
    ace_key_down(ctx->key);
    free(ctx);
}

static void *ace_sig_dupctx(void *vctx)
{
    ACE_SIG *src = vctx;
    ACE_SIG *dst;

    if (src == NULL)
        return NULL;
    dst = calloc(1, sizeof(*dst));
    if (dst == NULL)
        return NULL;
    dst->alg = src->alg;
    dst->ctx_len = src->ctx_len;
    memcpy(dst->ctx, src->ctx, src->ctx_len);
    if (src->msg_len > 0) {
        dst->msg = malloc(src->msg_len);
        if (dst->msg == NULL) {
            free(dst);
            return NULL;
        }
        memcpy(dst->msg, src->msg, src->msg_len);
        dst->msg_len = src->msg_len;
        dst->msg_cap = src->msg_len;
    }
    if (src->verify_sig_len > 0) {
        dst->verify_sig = malloc(src->verify_sig_len);
        if (dst->verify_sig == NULL) {
            free(dst->msg);
            free(dst);
            return NULL;
        }
        memcpy(dst->verify_sig, src->verify_sig, src->verify_sig_len);
        dst->verify_sig_len = src->verify_sig_len;
    }
    if (src->key != NULL) {
        ace_key_upref(src->key);
        dst->key = src->key;
    }
    return dst;
}

/*
 * These select a different signature scheme. Ignoring one would sign or verify
 * something other than what the caller asked for.
 */
static int variant_supported(const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;
    const char *instance = NULL;
    int value = 0;

    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_INSTANCE);
    if (p != NULL && (!OSSL_PARAM_get_utf8_string_ptr(p, &instance) || instance == NULL
                      || OPENSSL_strcasecmp(instance, "Ed25519") != 0))
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MU);
    if (p != NULL && (!OSSL_PARAM_get_int(p, &value) || value != 0))
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING);
    if (p != NULL && (!OSSL_PARAM_get_int(p, &value) || value != 1))
        return 0;
    return 1;
}

static int ace_sig_set_params(ACE_SIG *ctx, const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;

    if (params == NULL || params[0].key == NULL)
        return 1;
    if (!variant_supported(params))
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
    if (p != NULL) {
        unsigned char tmp[255];
        void *vp = tmp;
        size_t used = 0;
        if (OSSL_PARAM_get_octet_string(p, &vp, sizeof(tmp), &used)) {
            memcpy(ctx->ctx, tmp, used);
            ctx->ctx_len = used;
        } else {
            const char *text = NULL;
            if (!OSSL_PARAM_get_utf8_string_ptr(p, &text) || text == NULL)
                return 0;
            used = strlen(text);
            if (used > sizeof(ctx->ctx))
                return 0;
            memcpy(ctx->ctx, text, used);
            ctx->ctx_len = used;
        }
    }
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DETERMINISTIC);
    if (p != NULL) {
        int det = 1;
        if (!OSSL_PARAM_get_int(p, &det) || det == 0)
            return 0;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_ADD_RANDOM);
    if (p != NULL) {
        const void *data = NULL;
        size_t len = 0, i;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &data, &len))
            return 0;
        for (i = 0; i < len; i++) {
            if (((const unsigned char *)data)[i] != 0)
                return 0;
        }
    }
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_SIGNATURE);
    if (p != NULL) {
        const void *data = NULL;
        size_t len = 0;
        unsigned char *copy;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &data, &len) || data == NULL)
            return 0;
        copy = malloc(len);
        if (copy == NULL)
            return 0;
        memcpy(copy, data, len);
        free(ctx->verify_sig);
        ctx->verify_sig = copy;
        ctx->verify_sig_len = len;
    }
    return 1;
}

static int ace_sig_bind(ACE_SIG *ctx, void *provkey, const OSSL_PARAM params[])
{
    if (provkey != NULL && ((ACE_KEY *)provkey)->alg != ctx->alg)
        return 0;
    /* A context can be initialized again without a new key. */
    if (ctx->msg != NULL)
        OPENSSL_cleanse(ctx->msg, ctx->msg_cap);
    ctx->msg_len = 0;
    free(ctx->verify_sig);
    ctx->verify_sig = NULL;
    ctx->verify_sig_len = 0;
    if (provkey != NULL) {
        ace_key_down(ctx->key);
        ace_key_upref(provkey);
        ctx->key = provkey;
    }
    return ace_sig_set_params(ctx, params);
}

static int ace_sig_init(void *vctx, void *provkey, const OSSL_PARAM params[])
{
    if (vctx == NULL)
        return 0;
    return ace_sig_bind(vctx, provkey, params);
}

static int reject_explicit_digest(ACE_SIG *ctx, const char *mdname)
{
    if (mdname != NULL && mdname[0] != '\0' && ctx->key != NULL
        && ace_alg_is_pure_sig(ctx->key->alg))
        return 1;
    return 0;
}

static int ace_digest_sign_init(void *vctx, const char *mdname, void *provkey,
                                const OSSL_PARAM params[])
{
    ACE_SIG *ctx = vctx;
    if (ctx == NULL || !ace_sig_bind(ctx, provkey, params))
        return 0;
    if (reject_explicit_digest(ctx, mdname))
        return 0;
    return 1;
}

static int ace_digest_verify_init(void *vctx, const char *mdname, void *provkey,
                                  const OSSL_PARAM params[])
{
    return ace_digest_sign_init(vctx, mdname, provkey, params);
}

static int append_msg(ACE_SIG *ctx, const unsigned char *data, size_t len)
{
    size_t need;
    unsigned char *grown;

    if (len == 0)
        return 1;
    if (data == NULL)
        return 0;
    if (len > (1u << 24) || ctx->msg_len > (1u << 24) - len)
        return 0;
    need = ctx->msg_len + len;
    if (need > ctx->msg_cap) {
        size_t cap = ctx->msg_cap == 0 ? 256 : ctx->msg_cap;
        while (cap < need) {
            if (cap > (1u << 24) / 2)
                return 0;
            cap *= 2;
        }
        grown = realloc(ctx->msg, cap);
        if (grown == NULL)
            return 0;
        ctx->msg = grown;
        ctx->msg_cap = cap;
    }
    memcpy(ctx->msg + ctx->msg_len, data, len);
    ctx->msg_len += len;
    return 1;
}

static int ace_digest_update(void *vctx, const unsigned char *data, size_t len)
{
    if (vctx == NULL)
        return 0;
    return append_msg(vctx, data, len);
}

static size_t sig_size(const ACE_SIG *ctx)
{
    if (ctx == NULL || ctx->key == NULL)
        return 0;
    return ctx->key->sig_len;
}

static int do_sign(ACE_SIG *ctx, const unsigned char *msg, size_t msg_len,
                   unsigned char *sig, size_t *siglen, size_t sigsize)
{
    size_t len;
    int st;

    if (ctx->key == NULL || !ctx->key->has_private || ctx->key->session == NULL)
        return 0;
    if (sig == NULL) {
        *siglen = sig_size(ctx);
        return *siglen == 0 ? 0 : 1;
    }
    if (sigsize < sig_size(ctx))
        return 0;
    len = sigsize;
    st = ace_sign_ctx(ctx->key->session, ace_spec_id(ctx->key->alg), ctx->key->domain,
                      ctx->key->index, msg, msg_len, ctx->ctx, ctx->ctx_len, sig, &len);
    if (st != ACE_OK)
        return 0;
    *siglen = len;
    return 1;
}

static int do_verify(ACE_SIG *ctx, const unsigned char *msg, size_t msg_len,
                     const unsigned char *sig, size_t siglen)
{
    int st;

    if (ctx->key == NULL || ctx->key->pk == NULL || sig == NULL)
        return 0;
    st = ace_verify(ace_spec_id(ctx->key->alg), ctx->key->pk, ctx->key->pk_len,
                    msg, msg_len, sig, siglen, ctx->ctx, ctx->ctx_len);
    return st == ACE_OK;
}

static int ace_digest_sign_final(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize)
{
    ACE_SIG *ctx = vctx;
    if (ctx == NULL || siglen == NULL)
        return 0;
    return do_sign(ctx, ctx->msg, ctx->msg_len, sig, siglen, sig == NULL ? 0 : sigsize);
}

static int ace_digest_sign(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                           const unsigned char *tbs, size_t tbslen)
{
    ACE_SIG *ctx = vctx;
    if (ctx == NULL || siglen == NULL)
        return 0;
    return do_sign(ctx, tbs, tbslen, sig, siglen, sig == NULL ? 0 : sigsize);
}

static int ace_digest_verify_final(void *vctx, const unsigned char *sig, size_t siglen)
{
    ACE_SIG *ctx = vctx;
    if (ctx == NULL)
        return 0;
    return do_verify(ctx, ctx->msg, ctx->msg_len, sig, siglen);
}

static int ace_digest_verify(void *vctx, const unsigned char *sig, size_t siglen,
                             const unsigned char *tbs, size_t tbslen)
{
    ACE_SIG *ctx = vctx;
    if (ctx == NULL)
        return 0;
    return do_verify(ctx, tbs, tbslen, sig, siglen);
}

static int ace_verify_message_final(void *vctx)
{
    ACE_SIG *ctx = vctx;
    if (ctx == NULL || ctx->verify_sig == NULL)
        return 0;
    return do_verify(ctx, ctx->msg, ctx->msg_len, ctx->verify_sig, ctx->verify_sig_len);
}

static int ace_raw_sign(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                        const unsigned char *tbs, size_t tbslen)
{
    return ace_digest_sign(vctx, sig, siglen, sigsize, tbs, tbslen);
}

static int ace_raw_verify(void *vctx, const unsigned char *sig, size_t siglen,
                          const unsigned char *tbs, size_t tbslen)
{
    return ace_digest_verify(vctx, sig, siglen, tbs, tbslen);
}

static const OSSL_PARAM *ace_sig_settable(void *ctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
        OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, NULL),
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ADD_RANDOM, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_SIGNATURE, NULL, 0),
        OSSL_PARAM_END
    };
    (void)ctx;
    (void)provctx;
    return params;
}

static const char *ace_alg_oid(ACE_ALG alg)
{
    switch (alg) {
    case ACE_ALG_ML_DSA_44:
        return "2.16.840.1.101.3.4.3.17";
    case ACE_ALG_ML_DSA_65:
        return "2.16.840.1.101.3.4.3.18";
    case ACE_ALG_ML_DSA_87:
        return "2.16.840.1.101.3.4.3.19";
    case ACE_ALG_ED25519:
        return "1.3.101.112";
    default:
        return NULL;
    }
}

static int ace_sig_get_params(void *vctx, OSSL_PARAM params[])
{
    ACE_SIG *ctx = vctx;
    OSSL_PARAM *p;
    const char *oid;
    X509_ALGOR *alg = NULL;
    ASN1_OBJECT *obj;
    unsigned char *der = NULL;
    int len;

    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
    if (p == NULL)
        return 1;
    if (ctx == NULL || ctx->key == NULL)
        return 0;
    oid = ace_alg_oid(ctx->key->alg);
    if (oid == NULL)
        return 0;
    obj = OBJ_txt2obj(oid, 1);
    if (obj == NULL)
        return 0;
    alg = X509_ALGOR_new();
    if (alg == NULL || X509_ALGOR_set0(alg, obj, V_ASN1_UNDEF, NULL) != 1) {
        ASN1_OBJECT_free(obj);
        X509_ALGOR_free(alg);
        return 0;
    }
    len = i2d_X509_ALGOR(alg, &der);
    X509_ALGOR_free(alg);
    if (len <= 0)
        return 0;
    if (!OSSL_PARAM_set_octet_string(p, der, (size_t)len)) {
        OPENSSL_free(der);
        return 0;
    }
    OPENSSL_free(der);
    return 1;
}

static const OSSL_PARAM *ace_sig_gettable(void *ctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };
    (void)ctx;
    (void)provctx;
    return params;
}

#define ACE_SIGNATURE(stem, alg, name)                                          \
    static void *stem##_newctx(void *provctx, const char *propq)                \
    {                                                                           \
        (void)provctx;                                                          \
        (void)propq;                                                            \
        return ace_sig_newctx(alg);                                             \
    }                                                                           \
    static const char **stem##_key_types(void)                                  \
    {                                                                           \
        static const char *types[] = { name, NULL };                            \
        return types;                                                           \
    }                                                                           \
    const OSSL_DISPATCH stem##_signature[] = {                                  \
        { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))stem##_newctx },          \
        { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))ace_sig_freectx },       \
        { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))ace_sig_dupctx },         \
        { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))ace_sig_init },        \
        { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))ace_raw_sign },             \
        { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))ace_sig_init },      \
        { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))ace_raw_verify },         \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))ace_digest_sign_init },\
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void (*)(void))ace_digest_update },\
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void (*)(void))ace_digest_sign_final },\
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))ace_digest_sign },   \
        { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))ace_digest_verify_init },\
        { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void (*)(void))ace_digest_update },\
        { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (void (*)(void))ace_digest_verify_final },\
        { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))ace_digest_verify },\
        { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, (void (*)(void))ace_sig_init },\
        { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE, (void (*)(void))ace_digest_update },\
        { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL, (void (*)(void))ace_digest_sign_final },\
        { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, (void (*)(void))ace_sig_init },\
        { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE, (void (*)(void))ace_digest_update },\
        { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL, (void (*)(void))ace_verify_message_final },\
        { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))ace_sig_set_params },\
        { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))ace_sig_settable },\
        { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))ace_sig_get_params },\
        { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))ace_sig_gettable },\
        { OSSL_FUNC_SIGNATURE_QUERY_KEY_TYPES, (void (*)(void))stem##_key_types },\
        { 0, NULL }                                                             \
    }

ACE_SIGNATURE(ace_mldsa44, ACE_ALG_ML_DSA_44, "ML-DSA-44");
ACE_SIGNATURE(ace_mldsa65, ACE_ALG_ML_DSA_65, "ML-DSA-65");
ACE_SIGNATURE(ace_mldsa87, ACE_ALG_ML_DSA_87, "ML-DSA-87");
ACE_SIGNATURE(ace_ed25519, ACE_ALG_ED25519, "ED25519");
