// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

/*
 * ECDSA and RSA signatures with keys whose private part stays behind
 * ace_sign_digest: the message is hashed here and only the digest is
 * signed, by ace-core for derived P-256 keys or by the agent that holds a
 * P-384 or RSA key. The scheme sent with the digest names the hash, and for
 * RSA the padding; RSA-PSS always uses MGF1 with the same hash and a salt as
 * long as the digest, as TLS 1.3 requires, and refuses other parameters.
 */

#include "ace_ossl.h"

#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    ACE_ALG family; /* ACE_ALG_P256 for any EC key, or ACE_ALG_RSA */
    ACE_KEY *key;
    EVP_MD *md;
    EVP_MD_CTX *mdctx;
    EVP_MD *mgf1;
    int pad;     /* RSA_PKCS1_PADDING or RSA_PKCS1_PSS_PADDING */
    /* The PSS salt length asked for: SALT_DIGEST (unset or "digest"), a
     * number checked against the final digest, or SALT_BAD. */
    int salt;
} ACE_DSIG;

#define SALT_DIGEST (-1)
#define SALT_BAD (-100)

static void *dsig_newctx(ACE_ALG family)
{
    ACE_DSIG *ctx = calloc(1, sizeof(*ctx));

    if (ctx != NULL) {
        ctx->family = family;
        ctx->pad = RSA_PKCS1_PADDING;
        ctx->salt = SALT_DIGEST;
    }
    return ctx;
}

static void dsig_freectx(void *vctx)
{
    ACE_DSIG *ctx = vctx;

    if (ctx == NULL)
        return;
    EVP_MD_CTX_free(ctx->mdctx);
    EVP_MD_free(ctx->md);
    EVP_MD_free(ctx->mgf1);
    ace_key_down(ctx->key);
    free(ctx);
}

static void *dsig_dupctx(void *vctx)
{
    ACE_DSIG *src = vctx, *dst;

    if (src == NULL || (dst = calloc(1, sizeof(*dst))) == NULL)
        return NULL;
    *dst = *src;
    dst->mdctx = NULL;
    dst->md = NULL;
    dst->mgf1 = NULL;
    if (src->md != NULL) {
        if (!EVP_MD_up_ref(src->md)) {
            free(dst);
            return NULL;
        }
        dst->md = src->md;
    }
    if (src->mgf1 != NULL) {
        if (!EVP_MD_up_ref(src->mgf1)) {
            EVP_MD_free(dst->md);
            free(dst);
            return NULL;
        }
        dst->mgf1 = src->mgf1;
    }
    if (src->mdctx != NULL
        && ((dst->mdctx = EVP_MD_CTX_new()) == NULL || !EVP_MD_CTX_copy_ex(dst->mdctx, src->mdctx))) {
        dst->key = NULL;
        dsig_freectx(dst);
        return NULL;
    }
    ace_key_upref(dst->key);
    return dst;
}

static int set_md(EVP_MD **slot, const char *name)
{
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);

    if (md == NULL)
        return 0;
    if (!EVP_MD_is_a(md, "SHA2-256") && !EVP_MD_is_a(md, "SHA2-384")
        && !EVP_MD_is_a(md, "SHA2-512")) {
        EVP_MD_free(md);
        return 0;
    }
    EVP_MD_free(*slot);
    *slot = md;
    return 1;
}

static const char *md_suffix(const EVP_MD *md)
{
    if (EVP_MD_is_a(md, "SHA2-256"))
        return "sha256";
    if (EVP_MD_is_a(md, "SHA2-384"))
        return "sha384";
    if (EVP_MD_is_a(md, "SHA2-512"))
        return "sha512";
    return NULL;
}

static int dsig_set_params(void *vctx, const OSSL_PARAM params[])
{
    ACE_DSIG *ctx = vctx;
    const OSSL_PARAM *p;
    const char *name = NULL;

    if (ctx == NULL)
        return 0;
    if (params == NULL)
        return 1;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST)) != NULL) {
        /* The digest is fixed once hashing has started. */
        if (ctx->mdctx != NULL || !OSSL_PARAM_get_utf8_string_ptr(p, &name) || !set_md(&ctx->md, name))
            return 0;
    }
    if (ctx->family != ACE_ALG_RSA) {
        if (OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PAD_MODE) != NULL
            || OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN) != NULL
            || OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MGF1_DIGEST) != NULL)
            return 0;
        return 1;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PAD_MODE)) != NULL) {
        int mode = 0;

        if (p->data_type == OSSL_PARAM_UTF8_STRING) {
            if (!OSSL_PARAM_get_utf8_string_ptr(p, &name))
                return 0;
            mode = strcmp(name, OSSL_PKEY_RSA_PAD_MODE_PSS) == 0 ? RSA_PKCS1_PSS_PADDING
                 : strcmp(name, OSSL_PKEY_RSA_PAD_MODE_PKCSV15) == 0 ? RSA_PKCS1_PADDING : 0;
        } else if (!OSSL_PARAM_get_int(p, &mode)) {
            return 0;
        }
        if (mode != RSA_PKCS1_PADDING && mode != RSA_PKCS1_PSS_PADDING)
            return 0;
        ctx->pad = mode;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN)) != NULL) {
        int len = 0;

        /* Kept as asked and checked against the digest when signing, since
         * the digest may still change. "max", "auto" and the like are not
         * the TLS 1.3 salt and are refused there. */
        if (p->data_type == OSSL_PARAM_UTF8_STRING) {
            char *end = NULL;
            long number;

            if (!OSSL_PARAM_get_utf8_string_ptr(p, &name))
                return 0;
            number = strtol(name, &end, 10);
            if (strcmp(name, OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST) == 0)
                ctx->salt = SALT_DIGEST;
            else if (name[0] >= '0' && name[0] <= '9' && *end == '\0' && number <= 1024)
                ctx->salt = (int)number;
            else
                ctx->salt = SALT_BAD;
        } else {
            if (!OSSL_PARAM_get_int(p, &len))
                return 0;
            ctx->salt = len == RSA_PSS_SALTLEN_DIGEST ? SALT_DIGEST : len >= 0 ? len : SALT_BAD;
        }
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MGF1_DIGEST)) != NULL) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name) || !set_md(&ctx->mgf1, name))
            return 0;
    }
    return 1;
}

static int dsig_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    ACE_DSIG *ctx = vctx;
    ACE_KEY *key = vkey;

    if (ctx == NULL || key == NULL || !key->has_private)
        return 0;
    if (ctx->family == ACE_ALG_RSA ? key->alg != ACE_ALG_RSA : !ace_alg_is_ec(key->alg))
        return 0;
    ace_key_upref(key);
    ace_key_down(ctx->key);
    ctx->key = key;
    return dsig_set_params(ctx, params);
}

static int dsig_digest_init(void *vctx, const char *mdname, void *vkey, const OSSL_PARAM params[])
{
    ACE_DSIG *ctx = vctx;

    if (!dsig_init(vctx, vkey, NULL))
        return 0;
    if (!set_md(&ctx->md, mdname != NULL && mdname[0] != '\0' ? mdname
                          : ctx->key->alg == ACE_ALG_P384 ? "SHA384" : "SHA256"))
        return 0;
    EVP_MD_CTX_free(ctx->mdctx);
    if ((ctx->mdctx = EVP_MD_CTX_new()) == NULL || !EVP_DigestInit_ex(ctx->mdctx, ctx->md, NULL))
        return 0;
    return dsig_set_params(ctx, params);
}

static int dsig_update(void *vctx, const unsigned char *data, size_t len)
{
    ACE_DSIG *ctx = vctx;

    return ctx != NULL && ctx->mdctx != NULL && EVP_DigestUpdate(ctx->mdctx, data, len);
}

/* Signs a finished digest under the scheme the context describes. */
static int sign_digest(ACE_DSIG *ctx, const unsigned char *digest, size_t digest_len,
                       unsigned char *sig, size_t *siglen, size_t sigsize)
{
    char scheme[32];
    const char *suffix;
    size_t len = sigsize;
    int st;

    if (ctx->md == NULL) {
        /* Without a digest set, RSA signs its input as it is in OpenSSL;
         * this provider only signs digests it knows, so it refuses. An
         * ECDSA input is a digest whose length names the hash. */
        if (ctx->family == ACE_ALG_RSA
            || !set_md(&ctx->md, digest_len == 48 ? "SHA384" : digest_len == 64 ? "SHA512" : "SHA256"))
            return 0;
    }
    if ((suffix = md_suffix(ctx->md)) == NULL || (size_t)EVP_MD_get_size(ctx->md) != digest_len)
        return 0;
    if (ctx->family == ACE_ALG_RSA && ctx->pad == RSA_PKCS1_PSS_PADDING) {
        if (ctx->salt == SALT_BAD || (ctx->salt != SALT_DIGEST && (size_t)ctx->salt != digest_len)
            || (ctx->mgf1 != NULL && !EVP_MD_is_a(ctx->mgf1, EVP_MD_get0_name(ctx->md))))
            return 0;
        snprintf(scheme, sizeof(scheme), "rsa-pss-%s", suffix);
    } else if (ctx->family == ACE_ALG_RSA) {
        snprintf(scheme, sizeof(scheme), "rsa-pkcs1-%s", suffix);
    } else {
        snprintf(scheme, sizeof(scheme), "ecdsa-%s", suffix);
    }
    st = ace_sign_digest(ctx->key->session, ace_spec_id(ctx->key->alg), ctx->key->domain,
                         ctx->key->index, scheme, digest, digest_len, sig, &len);
    if (st != ACE_OK) {
        fprintf(stderr, "ace-provider: %s signature failed (status %d)\n", scheme, st);
        return 0;
    }
    *siglen = len;
    return 1;
}

static int dsig_digest_final(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize)
{
    ACE_DSIG *ctx = vctx;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    int ok;

    if (ctx == NULL || ctx->key == NULL || ctx->mdctx == NULL || siglen == NULL)
        return 0;
    if (sig == NULL) {
        *siglen = ctx->key->sig_len;
        return 1;
    }
    if (!EVP_DigestFinal_ex(ctx->mdctx, digest, &digest_len))
        return 0;
    ok = sign_digest(ctx, digest, digest_len, sig, siglen, sigsize);
    OPENSSL_cleanse(digest, sizeof(digest));
    return ok;
}

static int dsig_digest_sign(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                            const unsigned char *tbs, size_t tbslen)
{
    ACE_DSIG *ctx = vctx;

    if (ctx == NULL || ctx->key == NULL || siglen == NULL)
        return 0;
    if (sig == NULL) {
        *siglen = ctx->key->sig_len;
        return 1;
    }
    return dsig_update(vctx, tbs, tbslen) && dsig_digest_final(vctx, sig, siglen, sigsize);
}

/* EVP_PKEY_sign: tbs is already a digest. */
static int dsig_sign(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                     const unsigned char *tbs, size_t tbslen)
{
    ACE_DSIG *ctx = vctx;

    if (ctx == NULL || ctx->key == NULL || siglen == NULL)
        return 0;
    if (sig == NULL) {
        *siglen = ctx->key->sig_len;
        return 1;
    }
    return sign_digest(ctx, tbs, tbslen, sig, siglen, sigsize);
}

/* DER AlgorithmIdentifier of the signature, for certificates and requests. */
static int algorithm_id(const ACE_DSIG *ctx, const unsigned char **der, size_t *len)
{
    static const unsigned char ecdsa[3][12] = {
        { 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 },
        { 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03 },
        { 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04 },
    };
    static const unsigned char rsa[3][15] = {
        { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00 },
        { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00 },
        { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00 },
    };
    const char *suffix = ctx->md != NULL ? md_suffix(ctx->md) : NULL;
    int i;

    if (suffix == NULL)
        return 0;
    i = strcmp(suffix, "sha256") == 0 ? 0 : strcmp(suffix, "sha384") == 0 ? 1 : 2;
    if (ctx->family != ACE_ALG_RSA) {
        *der = ecdsa[i];
        *len = sizeof(ecdsa[i]);
        return 1;
    }
    /* RSA-PSS identifiers carry parameters; certificates here use PKCS#1 v1.5. */
    if (ctx->pad != RSA_PKCS1_PADDING)
        return 0;
    *der = rsa[i];
    *len = sizeof(rsa[i]);
    return 1;
}

static int dsig_get_params(void *vctx, OSSL_PARAM params[])
{
    ACE_DSIG *ctx = vctx;
    OSSL_PARAM *p;
    const unsigned char *der;
    size_t len;

    if (ctx == NULL)
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID)) != NULL
        && (!algorithm_id(ctx, &der, &len) || !OSSL_PARAM_set_octet_string(p, der, len)))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_DIGEST)) != NULL
        && (ctx->md == NULL || !OSSL_PARAM_set_utf8_string(p, EVP_MD_get0_name(ctx->md))))
        return 0;
    return 1;
}

static const OSSL_PARAM *dsig_gettable(void *vctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_END
    };
    (void)vctx;
    (void)provctx;
    return params;
}

static const OSSL_PARAM *ec_settable(void *vctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_END
    };
    (void)vctx;
    (void)provctx;
    return params;
}

static const OSSL_PARAM *rsa_settable(void *vctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_DIGEST, NULL, 0),
        OSSL_PARAM_END
    };
    (void)vctx;
    (void)provctx;
    return params;
}

#define ACE_DIGEST_SIGNATURE(stem, family, settable)                            \
    static void *stem##_newctx(void *provctx, const char *propq)                \
    {                                                                           \
        (void)provctx;                                                          \
        (void)propq;                                                            \
        return dsig_newctx(family);                                             \
    }                                                                           \
    const OSSL_DISPATCH stem##_signature[] = {                                  \
        { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))stem##_newctx },          \
        { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))dsig_freectx },          \
        { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))dsig_dupctx },            \
        { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))dsig_init },           \
        { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))dsig_sign },                \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))dsig_digest_init }, \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void (*)(void))dsig_update }, \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void (*)(void))dsig_digest_final }, \
        { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))dsig_digest_sign },  \
        { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))dsig_get_params }, \
        { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))dsig_gettable }, \
        { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))dsig_set_params }, \
        { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))settable },  \
        { 0, NULL }                                                             \
    }

ACE_DIGEST_SIGNATURE(ace_ecdsa, ACE_ALG_P256, ec_settable);
ACE_DIGEST_SIGNATURE(ace_rsa, ACE_ALG_RSA, rsa_settable);
