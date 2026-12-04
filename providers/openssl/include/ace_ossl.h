// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

#ifndef ACE_OSSL_H
#define ACE_OSSL_H

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

#include "ace.h"

typedef enum {
    ACE_ALG_ML_DSA_44 = 1,
    ACE_ALG_ML_DSA_65,
    ACE_ALG_ML_DSA_87,
    ACE_ALG_ML_KEM_512,
    ACE_ALG_ML_KEM_768,
    ACE_ALG_ML_KEM_1024,
    ACE_ALG_ED25519,
    ACE_ALG_X25519,
    ACE_ALG_X25519MLKEM768,
    /* Signed through ace_sign_digest: P-256 is derived; P-384 and RSA keys
     * are held by an agent. */
    ACE_ALG_P256,
    ACE_ALG_P384,
    ACE_ALG_RSA
} ACE_ALG;

typedef struct ace_key_st {
    int refs;
    ACE_ALG alg;
    char *domain;
    uint64_t index;
    ace_session_t *session;
    unsigned char *pk;
    size_t pk_len;
    size_t sig_len;
    size_t ct_len;
    size_t ss_len;
    int bits;
    int security_bits;
    int has_private;
} ACE_KEY;

const char *ace_spec_id(ACE_ALG alg);
const char *ace_openssl_name(ACE_ALG alg);
int ace_alg_from_spec(const char *spec, ACE_ALG *alg);
int ace_alg_is_pure_sig(ACE_ALG alg);
int ace_alg_is_ec(ACE_ALG alg);

ACE_KEY *ace_key_new(ACE_ALG alg);
void ace_key_upref(ACE_KEY *key);
void ace_key_down(ACE_KEY *key);
void *ace_keymgmt_load(const void *reference, size_t reference_sz);
int ace_key_from_uri(const char *uri, ACE_KEY **key_out);
/* agent_id is NULL when path is a sealed artifact, and the aced identity
 * name when path is an aced socket or "vsock:CID:PORT". agent_key is the
 * caller key file that vsock needs, and NULL otherwise. */
int ace_key_from_parts(const char *path, const char *agent_id, const char *agent_key,
                       ACE_ALG alg, const char *domain, uint64_t index, ACE_KEY **key_out);

int ace_key_has(const ACE_KEY *key, int selection);
int ace_key_match(const ACE_KEY *a, const ACE_KEY *b, int selection);
int ace_key_import(ACE_KEY *key, int selection, const OSSL_PARAM params[]);
int ace_key_export(const ACE_KEY *key, int selection, OSSL_CALLBACK *cb, void *arg);
int ace_key_get_params(const ACE_KEY *key, OSSL_PARAM params[]);

extern const OSSL_DISPATCH ace_mldsa44_keymgmt[];
extern const OSSL_DISPATCH ace_mldsa65_keymgmt[];
extern const OSSL_DISPATCH ace_mldsa87_keymgmt[];
extern const OSSL_DISPATCH ace_mlkem512_keymgmt[];
extern const OSSL_DISPATCH ace_mlkem768_keymgmt[];
extern const OSSL_DISPATCH ace_mlkem1024_keymgmt[];
extern const OSSL_DISPATCH ace_ed25519_keymgmt[];
extern const OSSL_DISPATCH ace_x25519_keymgmt[];
extern const OSSL_DISPATCH ace_hybrid_keymgmt[];
extern const OSSL_DISPATCH ace_ec_keymgmt[];
extern const OSSL_DISPATCH ace_rsa_keymgmt[];
extern const OSSL_DISPATCH ace_ecdsa_signature[];
extern const OSSL_DISPATCH ace_rsa_signature[];
extern const OSSL_DISPATCH ace_mldsa44_signature[];
extern const OSSL_DISPATCH ace_mldsa65_signature[];
extern const OSSL_DISPATCH ace_mldsa87_signature[];
extern const OSSL_DISPATCH ace_ed25519_signature[];
extern const OSSL_DISPATCH ace_kem_functions[];
extern const OSSL_DISPATCH ace_keyexch_functions[];
extern const OSSL_DISPATCH ace_store_functions[];

#endif
