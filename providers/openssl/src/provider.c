// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

#include "ace_ossl.h"

#include <stdlib.h>

static void ace_teardown(void *provctx)
{
    free(provctx);
}

static const OSSL_PARAM *ace_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_NAME, NULL, 0),
        OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, NULL, 0),
        OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
        OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return params;
}

static int ace_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    (void)provctx;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME)) != NULL
        && !OSSL_PARAM_set_utf8_ptr(p, "ACE PQC Toolkit Provider"))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION)) != NULL
        && !OSSL_PARAM_set_utf8_ptr(p, "0.1.0"))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO)) != NULL
        && !OSSL_PARAM_set_utf8_ptr(p, "ace-provider-ossl"))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS)) != NULL
        && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

static const OSSL_ALGORITHM ace_keymgmt_algs[] = {
    { "ML-DSA-44", "provider=ace", ace_mldsa44_keymgmt, "ACE ML-DSA-44" },
    { "ML-DSA-65", "provider=ace", ace_mldsa65_keymgmt, "ACE ML-DSA-65" },
    { "ML-DSA-87", "provider=ace", ace_mldsa87_keymgmt, "ACE ML-DSA-87" },
    { "ED25519", "provider=ace", ace_ed25519_keymgmt, "ACE Ed25519" },
    { "ML-KEM-512", "provider=ace", ace_mlkem512_keymgmt, "ACE ML-KEM-512" },
    { "ML-KEM-768", "provider=ace", ace_mlkem768_keymgmt, "ACE ML-KEM-768" },
    { "ML-KEM-1024", "provider=ace", ace_mlkem1024_keymgmt, "ACE ML-KEM-1024" },
    { "X25519MLKEM768", "provider=ace", ace_hybrid_keymgmt, "ACE X25519MLKEM768" },
    { "X25519", "provider=ace", ace_x25519_keymgmt, "ACE X25519" },
    { "EC:id-ecPublicKey:1.2.840.10045.2.1", "provider=ace", ace_ec_keymgmt, "ACE EC (P-256, P-384)" },
    { "RSA:rsaEncryption:1.2.840.113549.1.1.1", "provider=ace", ace_rsa_keymgmt, "ACE RSA" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM ace_signature_algs[] = {
    { "ML-DSA-44", "provider=ace", ace_mldsa44_signature, "ACE ML-DSA-44" },
    { "ML-DSA-65", "provider=ace", ace_mldsa65_signature, "ACE ML-DSA-65" },
    { "ML-DSA-87", "provider=ace", ace_mldsa87_signature, "ACE ML-DSA-87" },
    { "ED25519", "provider=ace", ace_ed25519_signature, "ACE Ed25519" },
    { "ECDSA", "provider=ace", ace_ecdsa_signature, "ACE ECDSA over a digest" },
    { "RSA:rsaEncryption:1.2.840.113549.1.1.1", "provider=ace", ace_rsa_signature, "ACE RSA over a digest" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM ace_kem_algs[] = {
    { "ML-KEM-512", "provider=ace", ace_kem_functions, "ACE ML-KEM-512" },
    { "ML-KEM-768", "provider=ace", ace_kem_functions, "ACE ML-KEM-768" },
    { "ML-KEM-1024", "provider=ace", ace_kem_functions, "ACE ML-KEM-1024" },
    { "X25519MLKEM768", "provider=ace", ace_kem_functions, "ACE X25519MLKEM768" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM ace_kex_algs[] = {
    { "X25519", "provider=ace", ace_keyexch_functions, "ACE X25519" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM ace_store_algs[] = {
    { "ace", "provider=ace", ace_store_functions, "ACE sealed-artifact URI store" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *ace_query(void *provctx, int operation_id, int *no_cache)
{
    (void)provctx;
    if (no_cache != NULL)
        *no_cache = 0;
    switch (operation_id) {
    case OSSL_OP_STORE:
        return ace_store_algs;
    case OSSL_OP_KEYMGMT:
        return ace_keymgmt_algs;
    case OSSL_OP_SIGNATURE:
        return ace_signature_algs;
    case OSSL_OP_KEM:
        return ace_kem_algs;
    case OSSL_OP_KEYEXCH:
        return ace_kex_algs;
    default:
        return NULL;
    }
}

static const OSSL_DISPATCH ace_dispatch[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))ace_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))ace_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))ace_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))ace_query },
    { 0, NULL }
};

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out, void **provctx)
{
    (void)handle;
    (void)in;
    if (out == NULL || provctx == NULL)
        return 0;
    ace_harden_process();
    *provctx = calloc(1, 1);
    if (*provctx == NULL)
        return 0;
    *out = ace_dispatch;
    return 1;
}
