// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

#include "ace_ossl.h"

static void ace_km_free(void *keydata)
{
    ace_key_down(keydata);
}

static void *ace_km_dup(const void *keydata, int selection)
{
    ACE_KEY *key = (ACE_KEY *)keydata;

    /* Copies what is there: a public key has no private part to select. */
    (void)selection;
    ace_key_upref(key);
    return key;
}

static int ace_km_has(const void *keydata, int selection)
{
    return ace_key_has(keydata, selection);
}

static int ace_km_match(const void *a, const void *b, int selection)
{
    return ace_key_match(a, b, selection);
}

static int ace_km_validate(const void *keydata, int selection, int checktype)
{
    (void)checktype;
    return ace_key_has(keydata, selection);
}

static int ace_km_import(void *keydata, int selection, const OSSL_PARAM params[])
{
    return ace_key_import(keydata, selection, params);
}

static int ace_km_export(void *keydata, int selection, OSSL_CALLBACK *cb, void *arg)
{
    return ace_key_export(keydata, selection, cb, arg);
}

static int ace_km_get_params(void *keydata, OSSL_PARAM params[])
{
    return ace_key_get_params(keydata, params);
}

static const OSSL_PARAM ace_km_param_types[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM ace_km_public_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *ace_km_gettable(void *provctx)
{
    (void)provctx;
    return ace_km_param_types;
}

static const OSSL_PARAM *ace_km_export_types(int selection)
{
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        return NULL;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
        return NULL;
    return ace_km_public_types;
}

static const OSSL_PARAM *ace_km_export_types_ex(void *provctx, int selection)
{
    (void)provctx;
    return ace_km_export_types(selection);
}

static const OSSL_PARAM *ace_km_import_types(int selection)
{
    return ace_km_export_types(selection);
}

static const OSSL_PARAM *ace_km_import_types_ex(void *provctx, int selection)
{
    (void)provctx;
    return ace_km_import_types(selection);
}

#define ACE_KEYMGMT_WITH(stem, alg, operation, name, types)                                 \
    static void *stem##_new(void *provctx)                                      \
    {                                                                           \
        (void)provctx;                                                          \
        return ace_key_new(alg);                                                \
    }                                                                           \
    static const char *stem##_query(int operation_id)                           \
    {                                                                           \
        if (operation_id == (operation))                                        \
            return (name);                                                     \
        return NULL;                                                            \
    }                                                                           \
    const OSSL_DISPATCH stem##_keymgmt[] = {                                    \
        { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))stem##_new },                  \
        { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))ace_km_free },                 \
        { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))ace_km_dup },                   \
        { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))ace_keymgmt_load },            \
        { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))ace_km_has },                   \
        { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))ace_km_match },               \
        { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))ace_km_validate },         \
        { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))ace_km_import },             \
        { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))types##_import_types }, \
        { OSSL_FUNC_KEYMGMT_IMPORT_TYPES_EX, (void (*)(void))types##_import_types_ex }, \
        { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))ace_km_export },             \
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))types##_export_types }, \
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES_EX, (void (*)(void))types##_export_types_ex }, \
        { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))ace_km_get_params },     \
        { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))types##_gettable },  \
        { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (void (*)(void))stem##_query }, \
        { 0, NULL }                                                             \
    }


#define ACE_KEYMGMT(stem, alg, operation, name) ACE_KEYMGMT_WITH(stem, alg, operation, name, ace_km)

/* EC keys: the curve and the encoded point, as libcrypto's EC keys have them. */
static const OSSL_PARAM ace_ec_param_types[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM ace_ec_public_types[] = {
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_END
};

/* RSA keys: the modulus and the public exponent. */
static const OSSL_PARAM ace_rsa_param_types[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM ace_rsa_public_types[] = {
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
    OSSL_PARAM_END
};

#define ACE_KEY_TYPES(prefix, all, public)                                      \
    static const OSSL_PARAM *prefix##_gettable(void *provctx)                   \
    {                                                                           \
        (void)provctx;                                                          \
        return all;                                                             \
    }                                                                           \
    static const OSSL_PARAM *prefix##_export_types(int selection)               \
    {                                                                           \
        if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0                  \
            || (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)               \
            return NULL;                                                        \
        return public;                                                          \
    }                                                                           \
    static const OSSL_PARAM *prefix##_export_types_ex(void *provctx, int selection) \
    {                                                                           \
        (void)provctx;                                                          \
        return prefix##_export_types(selection);                                \
    }                                                                           \
    static const OSSL_PARAM *prefix##_import_types(int selection)               \
    {                                                                           \
        return prefix##_export_types(selection);                                \
    }                                                                           \
    static const OSSL_PARAM *prefix##_import_types_ex(void *provctx, int selection) \
    {                                                                           \
        (void)provctx;                                                          \
        return prefix##_import_types(selection);                                \
    }

ACE_KEY_TYPES(ace_ec_km, ace_ec_param_types, ace_ec_public_types)
ACE_KEY_TYPES(ace_rsa_km, ace_rsa_param_types, ace_rsa_public_types)

ACE_KEYMGMT(ace_mldsa44, ACE_ALG_ML_DSA_44, OSSL_OP_SIGNATURE, "ML-DSA-44");
ACE_KEYMGMT(ace_mldsa65, ACE_ALG_ML_DSA_65, OSSL_OP_SIGNATURE, "ML-DSA-65");
ACE_KEYMGMT(ace_mldsa87, ACE_ALG_ML_DSA_87, OSSL_OP_SIGNATURE, "ML-DSA-87");
ACE_KEYMGMT(ace_ed25519, ACE_ALG_ED25519, OSSL_OP_SIGNATURE, "ED25519");
ACE_KEYMGMT(ace_mlkem512, ACE_ALG_ML_KEM_512, OSSL_OP_KEM, "ML-KEM-512");
ACE_KEYMGMT(ace_mlkem768, ACE_ALG_ML_KEM_768, OSSL_OP_KEM, "ML-KEM-768");
ACE_KEYMGMT(ace_mlkem1024, ACE_ALG_ML_KEM_1024, OSSL_OP_KEM, "ML-KEM-1024");
ACE_KEYMGMT(ace_hybrid, ACE_ALG_X25519MLKEM768, OSSL_OP_KEM, "X25519MLKEM768");
ACE_KEYMGMT(ace_x25519, ACE_ALG_X25519, OSSL_OP_KEYEXCH, "X25519");
/* The curve is chosen by the URI's alg (P-256 or P-384) when the key is loaded. */
ACE_KEYMGMT_WITH(ace_ec, ACE_ALG_P256, OSSL_OP_SIGNATURE, "ECDSA", ace_ec_km);
ACE_KEYMGMT_WITH(ace_rsa, ACE_ALG_RSA, OSSL_OP_SIGNATURE, "RSA", ace_rsa_km);
