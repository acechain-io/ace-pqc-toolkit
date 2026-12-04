// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

#define _POSIX_C_SOURCE 200809L

#include "ace_ossl.h"

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *ace_spec_id(ACE_ALG alg)
{
    switch (alg) {
    case ACE_ALG_ML_DSA_44: return "ML-DSA-44";
    case ACE_ALG_ML_DSA_65: return "ML-DSA-65";
    case ACE_ALG_ML_DSA_87: return "ML-DSA-87";
    case ACE_ALG_ML_KEM_512: return "ML-KEM-512";
    case ACE_ALG_ML_KEM_768: return "ML-KEM-768";
    case ACE_ALG_ML_KEM_1024: return "ML-KEM-1024";
    case ACE_ALG_ED25519: return "Ed25519";
    case ACE_ALG_X25519: return "X25519";
    case ACE_ALG_X25519MLKEM768: return "X25519MLKEM768";
    case ACE_ALG_P256: return "P-256";
    case ACE_ALG_P384: return "P-384";
    case ACE_ALG_RSA: return "RSA";
    }
    return NULL;
}

int ace_alg_is_ec(ACE_ALG alg)
{
    return alg == ACE_ALG_P256 || alg == ACE_ALG_P384;
}

/* The curve's name as OpenSSL knows it. */
static const char *ec_group(ACE_ALG alg)
{
    return alg == ACE_ALG_P256 ? "prime256v1" : alg == ACE_ALG_P384 ? "secp384r1" : NULL;
}

const char *ace_openssl_name(ACE_ALG alg)
{
    if (alg == ACE_ALG_ED25519)
        return "ED25519";
    if (ace_alg_is_ec(alg))
        return "EC";
    return ace_spec_id(alg);
}

int ace_alg_from_spec(const char *spec, ACE_ALG *alg)
{
    ACE_ALG all[] = {
        ACE_ALG_ML_DSA_44, ACE_ALG_ML_DSA_65, ACE_ALG_ML_DSA_87,
        ACE_ALG_ML_KEM_512, ACE_ALG_ML_KEM_768, ACE_ALG_ML_KEM_1024,
        ACE_ALG_ED25519, ACE_ALG_X25519, ACE_ALG_X25519MLKEM768,
        ACE_ALG_P256, ACE_ALG_P384, ACE_ALG_RSA
    };
    size_t i;

    if (spec == NULL)
        return 0;
    for (i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        if (strcmp(spec, ace_spec_id(all[i])) == 0) {
            *alg = all[i];
            return 1;
        }
    }
    return 0;
}

int ace_alg_is_pure_sig(ACE_ALG alg)
{
    return alg == ACE_ALG_ML_DSA_44 || alg == ACE_ALG_ML_DSA_65
        || alg == ACE_ALG_ML_DSA_87 || alg == ACE_ALG_ED25519;
}

static const char *status_text(int st)
{
    switch (st) {
    case ACE_ERR_INVALID_ARG:
        return "invalid argument or missing ACE_CRED_SOURCE";
    case ACE_ERR_INVALID_MAGIC:
        return "sealed artifact magic is not ACE\\x02";
    case ACE_ERR_AUTH_FAILED:
        return "credential rejected";
    case ACE_ERR_UNSUPPORTED_ALG:
        return "unsupported algorithm";
    case ACE_ERR_MEMLOCK_FAILED:
        return "mlock failed";
    case ACE_ERR_DENIED:
        return "denied by aced policy";
    case ACE_ERR_AGENT:
        return "aced unavailable or connection refused";
    default:
        return "internal error";
    }
}

typedef struct {
    char *path;
    char *agent_id;
    char *agent_key;
    ace_session_t *session;
    int refs;
} ACE_SLOT;

#define ACE_SLOTS 32

static ACE_SLOT g_slots[ACE_SLOTS];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

/* Both NULL, or equal strings. */
static int same(const char *a, const char *b)
{
    if (a == NULL || b == NULL)
        return a == b;
    return strcmp(a, b) == 0;
}

static int slot_matches(const ACE_SLOT *slot, const char *path, const char *agent_id,
                        const char *agent_key)
{
    if (slot->path == NULL || strcmp(slot->path, path) != 0)
        return 0;
    return same(slot->agent_id, agent_id) && same(slot->agent_key, agent_key);
}

static void slot_clear(ACE_SLOT *slot)
{
    free(slot->path);
    free(slot->agent_id);
    free(slot->agent_key);
    slot->path = NULL;
    slot->agent_id = NULL;
    slot->agent_key = NULL;
    slot->session = NULL;
}

static ace_session_t *session_acquire(const char *path, const char *agent_id,
                                      const char *agent_key, int *status)
{
    ace_session_t *session = NULL;
    int i, free_slot = -1;

    pthread_mutex_lock(&g_lock);
    for (i = 0; i < ACE_SLOTS; i++) {
        if (slot_matches(&g_slots[i], path, agent_id, agent_key)) {
            g_slots[i].refs++;
            session = g_slots[i].session;
            pthread_mutex_unlock(&g_lock);
            *status = ACE_OK;
            return session;
        }
        if (free_slot < 0 && g_slots[i].path == NULL)
            free_slot = i;
    }
    if (free_slot < 0) {
        pthread_mutex_unlock(&g_lock);
        *status = ACE_ERR_INTERNAL;
        return NULL;
    }
    *status = agent_id != NULL ? ace_agent_open(path, agent_id, agent_key, &session)
                               : ace_unseal_file(path, &session);
    if (*status != ACE_OK) {
        pthread_mutex_unlock(&g_lock);
        fprintf(stderr, "ace-provider: %s %s failed: %s\n",
                agent_id != NULL ? "open agent" : "unseal", path, status_text(*status));
        return NULL;
    }
    g_slots[free_slot].path = strdup(path);
    g_slots[free_slot].agent_id = agent_id != NULL ? strdup(agent_id) : NULL;
    g_slots[free_slot].agent_key = agent_key != NULL ? strdup(agent_key) : NULL;
    g_slots[free_slot].session = session;
    g_slots[free_slot].refs = 1;
    if (g_slots[free_slot].path == NULL
        || (agent_id != NULL && g_slots[free_slot].agent_id == NULL)
        || (agent_key != NULL && g_slots[free_slot].agent_key == NULL)) {
        ace_session_free(session);
        slot_clear(&g_slots[free_slot]);
        pthread_mutex_unlock(&g_lock);
        *status = ACE_ERR_INTERNAL;
        return NULL;
    }
    pthread_mutex_unlock(&g_lock);
    return session;
}

static void session_release(ace_session_t *session)
{
    int i;

    if (session == NULL)
        return;
    pthread_mutex_lock(&g_lock);
    for (i = 0; i < ACE_SLOTS; i++) {
        if (g_slots[i].session == session) {
            if (--g_slots[i].refs == 0) {
                ace_session_free(g_slots[i].session);
                slot_clear(&g_slots[i]);
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);
}

ACE_KEY *ace_key_new(ACE_ALG alg)
{
    ACE_KEY *key = calloc(1, sizeof(*key));
    size_t pk_len = 0, sig_len = 0, ct_len = 0, ss_len = 0;
    int32_t security = 0;

    if (key == NULL)
        return NULL;
    key->refs = 1;
    key->alg = alg;
    if (ace_alg_info(ace_spec_id(alg), &pk_len, &sig_len, &ct_len, &ss_len, &security) != ACE_OK) {
        free(key);
        return NULL;
    }
    key->pk_len = pk_len;
    key->sig_len = sig_len;
    key->ct_len = ct_len;
    key->ss_len = ss_len;
    key->security_bits = security;
    if (alg == ACE_ALG_ED25519)
        key->bits = 256;
    else if (alg == ACE_ALG_X25519)
        key->bits = 253;
    else if (alg == ACE_ALG_P256)
        key->bits = 256;
    else if (alg == ACE_ALG_P384)
        key->bits = 384;
    else
        key->bits = (int)(pk_len * 8);
    /* DER ECDSA signatures are at most this long; RSA's follow the key. */
    if (alg == ACE_ALG_P256)
        key->sig_len = 72;
    else if (alg == ACE_ALG_P384)
        key->sig_len = 104;
    return key;
}

void ace_key_upref(ACE_KEY *key)
{
    if (key != NULL)
        __sync_add_and_fetch(&key->refs, 1);
}

void ace_key_down(ACE_KEY *key)
{
    if (key == NULL)
        return;
    if (__sync_sub_and_fetch(&key->refs, 1) > 0)
        return;
    session_release(key->session);
    free(key->domain);
    free(key->pk);
    free(key);
}

void *ace_keymgmt_load(const void *reference, size_t reference_sz)
{
    ACE_KEY **slot;
    ACE_KEY *key;

    if (reference == NULL || reference_sz != sizeof(key))
        return NULL;
    slot = (ACE_KEY **)reference;
    key = *slot;
    if (key == NULL)
        return NULL;
    *slot = NULL;
    return key;
}

/* An RSA key's size, from its DER SubjectPublicKeyInfo. */
static int rsa_set_size(ACE_KEY *key)
{
    const unsigned char *p = key->pk;
    EVP_PKEY *pkey = d2i_PUBKEY(NULL, &p, (long)key->pk_len);
    int bits = pkey != NULL && EVP_PKEY_is_a(pkey, "RSA") ? EVP_PKEY_get_bits(pkey) : 0;

    EVP_PKEY_free(pkey);
    if (bits < 2048 || p != key->pk + key->pk_len)
        return 0;
    key->bits = bits;
    key->sig_len = (size_t)(bits + 7) / 8;
    key->security_bits = bits >= 15360 ? 256 : bits >= 7680 ? 192 : bits >= 3072 ? 128 : 112;
    return 1;
}

static int fill_public(ACE_KEY *key)
{
    size_t len = key->pk_len;
    int st;

    /* RSA public keys have no fixed size: ask for it first. */
    if (len == 0) {
        st = ace_export_public_key(key->session, ace_spec_id(key->alg), key->domain,
                                   key->index, NULL, &len);
        if (st != ACE_OK || len == 0) {
            fprintf(stderr, "ace-provider: public key export failed: %s\n", status_text(st));
            return 0;
        }
        key->pk_len = len;
    }
    key->pk = malloc(key->pk_len);
    if (key->pk == NULL)
        return 0;
    st = ace_export_public_key(key->session, ace_spec_id(key->alg), key->domain,
                               key->index, key->pk, &len);
    if (st != ACE_OK || len != key->pk_len) {
        fprintf(stderr, "ace-provider: public key export failed: %s\n", status_text(st));
        return 0;
    }
    if (key->alg == ACE_ALG_RSA && !rsa_set_size(key)) {
        fprintf(stderr, "ace-provider: the agent's RSA key is malformed or below 2048 bits\n");
        return 0;
    }
    key->has_private = 1;
    return 1;
}

int ace_key_from_parts(const char *path, const char *agent_id, const char *agent_key,
                       ACE_ALG alg, const char *domain, uint64_t index, ACE_KEY **key_out)
{
    ACE_KEY *key;
    int status = ACE_OK;

    if (path == NULL || domain == NULL || domain[0] == '\0' || key_out == NULL)
        return 0;
    key = ace_key_new(alg);
    if (key == NULL)
        return 0;
    key->domain = strdup(domain);
    key->index = index;
    if (key->domain == NULL) {
        ace_key_down(key);
        return 0;
    }
    key->session = session_acquire(path, agent_id, agent_key, &status);
    if (key->session == NULL || !fill_public(key)) {
        ace_key_down(key);
        return 0;
    }
    *key_out = key;
    return 1;
}

int ace_key_has(const ACE_KEY *key, int selection)
{
    if (key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && !key->has_private)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->pk == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0
        && (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 0;
    return 1;
}

int ace_key_match(const ACE_KEY *a, const ACE_KEY *b, int selection)
{
    if (a == NULL || b == NULL || a->alg != b->alg)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if (a->pk == NULL || b->pk == NULL || a->pk_len != b->pk_len
            || memcmp(a->pk, b->pk, a->pk_len) != 0)
            return 0;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        if (!a->has_private || !b->has_private || a->session != b->session
            || a->index != b->index)
            return 0;
        if ((a->domain == NULL) != (b->domain == NULL))
            return 0;
        if (a->domain != NULL && strcmp(a->domain, b->domain) != 0)
            return 0;
    }
    return 1;
}

/* The RSA public key held in key->pk (DER SubjectPublicKeyInfo). */
static EVP_PKEY *rsa_pkey(const ACE_KEY *key)
{
    const unsigned char *p = key->pk;

    return key->pk != NULL ? d2i_PUBKEY(NULL, &p, (long)key->pk_len) : NULL;
}

/* An RSA public key handed over as n and e, kept as DER SubjectPublicKeyInfo. */
static int rsa_import(ACE_KEY *key, const OSSL_PARAM params[])
{
    EVP_PKEY_CTX *pctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM pub[3];
    const OSSL_PARAM *n = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_N);
    const OSSL_PARAM *e = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_E);
    unsigned char *der = NULL;
    int len, ok = 0;

    if (n == NULL || e == NULL)
        return 0;
    pub[0] = *n;
    pub[1] = *e;
    pub[2] = OSSL_PARAM_construct_end();
    pctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", "provider=default");
    if (pctx != NULL && EVP_PKEY_fromdata_init(pctx) == 1
        && EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, pub) == 1
        && (len = i2d_PUBKEY(pkey, &der)) > 0) {
        free(key->pk);
        key->pk = malloc((size_t)len);
        if (key->pk != NULL) {
            memcpy(key->pk, der, (size_t)len);
            key->pk_len = (size_t)len;
            ok = rsa_set_size(key);
        }
    }
    OPENSSL_free(der);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

int ace_key_import(ACE_KEY *key, int selection, const OSSL_PARAM params[])
{
    const OSSL_PARAM *pub;
    const void *data = NULL;
    size_t len = 0;

    if (key == NULL)
        return 0;
    /*
     * Refuse private material itself, not the selection: libcrypto asks for
     * every part when it hands over a public peer key.
     */
    if (OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY) != NULL
        || OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_DSA_SEED) != NULL
        || OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_KEM_SEED) != NULL
        || OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_D) != NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
        return 1;
    if (key->alg == ACE_ALG_RSA) {
        if (!rsa_import(key, params))
            return 0;
        key->has_private = 0;
        key->session = NULL;
        return 1;
    }
    if (ace_alg_is_ec(key->alg)) {
        /* One EC keymgmt serves both curves: the imported key names its own. */
        const OSSL_PARAM *group = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
        const char *name = NULL;

        if (group == NULL || !OSSL_PARAM_get_utf8_string_ptr(group, &name) || name == NULL)
            return 0;
        if (strcmp(name, ec_group(ACE_ALG_P256)) == 0) {
            key->alg = ACE_ALG_P256;
            key->pk_len = 65;
            key->bits = 256;
            key->sig_len = 72;
            key->security_bits = 128;
        } else if (strcmp(name, ec_group(ACE_ALG_P384)) == 0) {
            key->alg = ACE_ALG_P384;
            key->pk_len = 97;
            key->bits = 384;
            key->sig_len = 104;
            key->security_bits = 192;
        } else {
            return 0;
        }
    }
    pub = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (pub == NULL)
        pub = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (pub == NULL || !OSSL_PARAM_get_octet_string_ptr(pub, &data, &len))
        return 0;
    if (len != key->pk_len || data == NULL)
        return 0;
    free(key->pk);
    key->pk = malloc(len);
    if (key->pk == NULL)
        return 0;
    memcpy(key->pk, data, len);
    key->has_private = 0;
    key->session = NULL;
    return 1;
}

int ace_key_export(const ACE_KEY *key, int selection, OSSL_CALLBACK *cb, void *arg)
{
    OSSL_PARAM params[3];

    if (key == NULL || key->pk == NULL || cb == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
        return 0;
    if (key->alg == ACE_ALG_RSA) {
        EVP_PKEY *pkey = rsa_pkey(key);
        OSSL_PARAM *out = NULL;
        int ok = pkey != NULL && EVP_PKEY_todata(pkey, EVP_PKEY_PUBLIC_KEY, &out) == 1
                 && cb(out, arg);

        OSSL_PARAM_free(out);
        EVP_PKEY_free(pkey);
        return ok;
    }
    if (ace_alg_is_ec(key->alg)) {
        OSSL_PARAM ec[3];

        ec[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                 (char *)ec_group(key->alg), 0);
        ec[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, key->pk, key->pk_len);
        ec[2] = OSSL_PARAM_construct_end();
        return cb(ec, arg);
    }
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  key->pk, key->pk_len);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                                  key->pk, key->pk_len);
    params[2] = OSSL_PARAM_construct_end();
    return cb(params, arg);
}

int ace_key_get_params(const ACE_KEY *key, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    if (key == NULL)
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, key->bits))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, key->security_bits))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL) {
        int max = (int)(key->sig_len ? key->sig_len : (key->ct_len ? key->ct_len : key->ss_len));
        if (!OSSL_PARAM_set_int(p, max))
            return 0;
    }
    if (key->alg == ACE_ALG_RSA) {
        /* n and e, as libcrypto reads them from any RSA key. */
        EVP_PKEY *pkey = rsa_pkey(key);
        BIGNUM *bn = NULL;
        int ok = pkey != NULL;

        if (ok && (p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_RSA_N)) != NULL)
            ok = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &bn) == 1 && OSSL_PARAM_set_BN(p, bn);
        BN_free(bn);
        bn = NULL;
        if (ok && (p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_RSA_E)) != NULL)
            ok = EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &bn) == 1 && OSSL_PARAM_set_BN(p, bn);
        BN_free(bn);
        EVP_PKEY_free(pkey);
        if (!ok)
            return 0;
    } else {
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL) {
            if (key->pk == NULL || !OSSL_PARAM_set_octet_string(p, key->pk, key->pk_len))
                return 0;
        }
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) != NULL) {
            if (key->pk == NULL || !OSSL_PARAM_set_octet_string(p, key->pk, key->pk_len))
                return 0;
        }
    }
    if (ace_alg_is_ec(key->alg)
        && (p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_GROUP_NAME)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, ec_group(key->alg)))
        return 0;
    if ((ace_alg_is_ec(key->alg) || key->alg == ACE_ALG_RSA)
        && (p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_DEFAULT_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, key->alg == ACE_ALG_P384 ? "SHA384" : "SHA256"))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST)) != NULL
        && ace_alg_is_pure_sig(key->alg)
        && !OSSL_PARAM_set_utf8_string(p, ""))
        return 0;
    return 1;
}
