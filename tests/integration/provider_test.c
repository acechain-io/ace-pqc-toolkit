// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

/* EVP behaviour that the openssl command cannot exercise. Arguments: the URIs
 * of an Ed25519 key and an ML-DSA-65 key. */

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/store.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                             \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "provider_test:%d: %s\n", __LINE__, #cond);         \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define BYTES(s) ((const unsigned char *)(s))

static EVP_PKEY *load(const char *uri)
{
    OSSL_STORE_CTX *store = OSSL_STORE_open(uri, NULL, NULL, NULL, NULL);
    OSSL_STORE_INFO *info = store == NULL ? NULL : OSSL_STORE_load(store);
    EVP_PKEY *key = info == NULL ? NULL : OSSL_STORE_INFO_get1_PKEY(info);

    OSSL_STORE_INFO_free(info);
    OSSL_STORE_close(store);
    return key;
}

static int verifies(EVP_PKEY *key, const unsigned char *sig, size_t len, const char *msg)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) == 1
        && EVP_DigestVerify(ctx, sig, len, BYTES(msg), strlen(msg)) == 1;

    EVP_MD_CTX_free(ctx);
    return ok;
}

/* Initializing a context again must drop what was fed to it before. */
static int test_reinit(EVP_PKEY *key)
{
    unsigned char sig[5000], joined[5000];
    size_t len = sizeof(sig), joined_len = sizeof(joined);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_MD_CTX *one = EVP_MD_CTX_new();

    CHECK(EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) == 1);
    CHECK(EVP_DigestSignUpdate(ctx, "AAAA", 4) == 1);
    CHECK(EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, NULL, NULL) == 1);
    CHECK(EVP_DigestSignUpdate(ctx, "BBBB", 4) == 1);
    CHECK(EVP_DigestSignFinal(ctx, sig, &len) == 1);
    CHECK(verifies(key, sig, len, "BBBB"));
    CHECK(!verifies(key, sig, len, "AAAABBBB"));
    EVP_MD_CTX_free(ctx);

    CHECK(EVP_DigestSignInit_ex(one, NULL, NULL, NULL, NULL, key, NULL) == 1);
    CHECK(EVP_DigestSign(one, joined, &joined_len, BYTES("AAAABBBB"), 8) == 1);
    EVP_MD_CTX_free(one);
    ctx = EVP_MD_CTX_new();
    CHECK(EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) == 1);
    CHECK(EVP_DigestVerifyUpdate(ctx, "AAAA", 4) == 1);
    CHECK(EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, NULL, NULL) == 1);
    CHECK(EVP_DigestVerifyUpdate(ctx, "BBBB", 4) == 1);
    CHECK(EVP_DigestVerifyFinal(ctx, joined, joined_len) != 1);
    EVP_MD_CTX_free(ctx);
    return 0;
}

/* A signature fetched for one algorithm must not work with another's key. */
static int test_algorithm_is_enforced(EVP_PKEY *key, const char *own, const char *other)
{
    EVP_SIGNATURE *right = EVP_SIGNATURE_fetch(NULL, own, "provider=ace");
    EVP_SIGNATURE *wrong = EVP_SIGNATURE_fetch(NULL, other, "provider=ace");
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, "provider=ace");

    CHECK(right != NULL && wrong != NULL && ctx != NULL);
    CHECK(EVP_PKEY_sign_message_init(ctx, wrong, NULL) != 1);
    CHECK(EVP_PKEY_verify_message_init(ctx, wrong, NULL) != 1);
    CHECK(EVP_PKEY_sign_message_init(ctx, right, NULL) == 1);
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(right);
    EVP_SIGNATURE_free(wrong);
    return 0;
}

static int init_with(EVP_PKEY *key, OSSL_PARAM param)
{
    OSSL_PARAM params[2];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok;

    params[0] = param;
    params[1] = OSSL_PARAM_construct_end();
    ok = EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) == 1;
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* Asking for another scheme must fail instead of using the plain one. */
static int test_variants_are_refused(EVP_PKEY *ed, EVP_PKEY *ml)
{
    int zero = 0, one = 1;

    CHECK(init_with(ed, OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, "Ed25519", 0)));
    CHECK(!init_with(ed, OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, "Ed25519ph", 0)));
    CHECK(init_with(ml, OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &zero)));
    CHECK(!init_with(ml, OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &one)));
    CHECK(init_with(ml, OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &one)));
    CHECK(!init_with(ml, OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &zero)));
    return 0;
}

static int test_public_key_can_be_duplicated(void)
{
    unsigned char pub[32] = { 9 };
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, "X25519", "provider=ace", pub, sizeof(pub));
    EVP_PKEY *copy;

    CHECK(key != NULL);
    copy = EVP_PKEY_dup(key);
    CHECK(copy != NULL && EVP_PKEY_eq(key, copy) == 1);
    EVP_PKEY_free(copy);
    EVP_PKEY_free(key);
    return 0;
}

int main(int argc, char **argv)
{
    EVP_PKEY *ed, *ml;

    CHECK(argc == 3);
    ed = load(argv[1]);
    ml = load(argv[2]);
    CHECK(ed != NULL && ml != NULL);
    if (test_reinit(ed) || test_reinit(ml)
        || test_algorithm_is_enforced(ed, "ED25519", "ML-DSA-87")
        || test_algorithm_is_enforced(ml, "ML-DSA-65", "ED25519")
        || test_variants_are_refused(ed, ml)
        || test_public_key_can_be_duplicated())
        return 1;
    EVP_PKEY_free(ed);
    EVP_PKEY_free(ml);
    return 0;
}
