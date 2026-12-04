// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

#ifndef ACE_PQC_TOOLKIT_H
#define ACE_PQC_TOOLKIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ACE_OK                   = 0,
    ACE_ERR_INVALID_ARG      = -1,
    ACE_ERR_INVALID_MAGIC    = -2,
    ACE_ERR_AUTH_FAILED      = -3,
    ACE_ERR_UNSUPPORTED_ALG  = -4,
    ACE_ERR_BUFFER_TOO_SMALL = -5,
    ACE_ERR_MEMLOCK_FAILED   = -6,
    ACE_ERR_DENIED           = -7,
    ACE_ERR_AGENT            = -8,
    ACE_ERR_INTERNAL         = -99
} ace_status_t;

typedef struct ace_session_s ace_session_t;

/*
 * Sealed artifacts are the 74-byte ACE-GF format (draft-acelabs-acegf-protocol).
 * Profiles are the ACE-GF Sealing Profiles: 1 Mobile (64 MiB), 2 Standard
 * (256 MiB), 3 Paranoid (1 GiB). Credentials are UTF-8 and are
 * NFKC-normalized. Domains are ACE-GF Usage Domain names: signing,
 * encryption, authentication, key-wrapping, tls-server, tls-client,
 * key-anchor; indices are below 2^32.
 */
#define ACE_SA_LEN 74

ace_status_t ace_seal(
    uint8_t profile_id,
    const uint8_t *cred, size_t cred_len,
    uint8_t sa_out[ACE_SA_LEN]);

ace_status_t ace_unseal(
    const uint8_t sa_in[ACE_SA_LEN],
    const uint8_t *cred, size_t cred_len,
    ace_session_t **session_out);

ace_status_t ace_rotate(
    const uint8_t sa_in[ACE_SA_LEN],
    const uint8_t *cred_old, size_t cred_old_len,
    const uint8_t *cred_new, size_t cred_new_len,
    uint8_t new_profile_id,
    uint8_t sa_out[ACE_SA_LEN]);

void ace_session_free(ace_session_t *session);

ace_status_t ace_export_public_key(
    const ace_session_t *session,
    const char *alg_id,
    const char *domain,
    uint64_t index,
    uint8_t *pk_out,
    size_t *pk_len);

ace_status_t ace_sign(
    const ace_session_t *session,
    const char *alg_id,
    const char *domain,
    uint64_t index,
    const uint8_t *msg, size_t msg_len,
    uint8_t *sig_out, size_t *sig_len);

ace_status_t ace_kem_decapsulate(
    const ace_session_t *session,
    const char *alg_id,
    const char *domain,
    uint64_t index,
    const uint8_t *ct, size_t ct_len,
    uint8_t shared_secret_out[32]);

ace_status_t ace_kem_decapsulate_buf(
    const ace_session_t *session,
    const char *alg_id,
    const char *domain,
    uint64_t index,
    const uint8_t *ct, size_t ct_len,
    uint8_t *ss_out, size_t *ss_len);

/* Extensions used by ace-provider-ossl. None of them return REV or a seed. */

void ace_harden_process(void);

ace_status_t ace_unseal_file(const char *path, ace_session_t **session_out);

/*
 * Session whose operations are sent to aced. Opening it does not connect.
 * target is a Unix socket path or "vsock:CID:PORT". key is the caller key
 * file made with "ace agent-key"; vsock needs one and a socket takes NULL.
 * The key is read here, so a process can open it before dropping privileges.
 */
ace_status_t ace_agent_open(const char *target, const char *id, const char *key,
                            ace_session_t **session_out);

ace_status_t ace_sign_ctx(
    const ace_session_t *session,
    const char *alg_id,
    const char *domain,
    uint64_t index,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t *sig_len);

/*
 * Signs a digest that the caller computed. scheme is one of ecdsa-sha256,
 * ecdsa-sha384, ecdsa-sha512 (DER ECDSA signature), rsa-pss-sha256/384/512
 * (MGF1 with the same hash, salt as long as the digest) or
 * rsa-pkcs1-sha256/384/512. P-256 keys are derived; P-384 and RSA keys are
 * only available from an agent that holds them.
 */
ace_status_t ace_sign_digest(
    const ace_session_t *session,
    const char *alg_id,
    const char *domain,
    uint64_t index,
    const char *scheme,
    const uint8_t *digest, size_t digest_len,
    uint8_t *sig_out, size_t *sig_len);

ace_status_t ace_verify(
    const char *alg_id,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig, size_t sig_len,
    const uint8_t *ctx, size_t ctx_len);

ace_status_t ace_kem_encapsulate(
    const char *alg_id,
    const uint8_t *ek, size_t ek_len,
    uint8_t *ct_out, size_t *ct_len,
    uint8_t *ss_out, size_t *ss_len);

ace_status_t ace_x25519_agree(
    const ace_session_t *session,
    const char *domain,
    uint64_t index,
    const uint8_t peer_pub[32],
    uint8_t shared_out[32]);

/*
 * Client side of the hash-only DANE trust anchor (docs/DANE_PQ_ANCHOR.md).
 * These hold no secret and need no session.
 *
 * ace_anchor_verify checks a server's raw public key. pin_in is the pin the
 * client stored (text written by an earlier call), or NULL for a first pin,
 * which then takes anchor_record, the TXT content of the anchor record. With
 * a pin, anchor_record is ignored: the pin is what is trusted, and the anchor
 * changes only through a hand-over statement. proof_record is the TXT
 * content of the key's proof; with NULL, alg, domain and index name a key that
 * statement authorizes. statement is the site's statement bundle (one or
 * more statement files back to back, oldest first), or NULL; the statements
 * that continue from the pin are applied in order, following hand-overs.
 * The pin to store from now on is written to pin_out as a NUL terminated
 * string (*pin_out_len, which is required: capacity in, length with the NUL
 * out; a NULL pin_out asks for the length), and *pin_out_len is 0 when there
 * is none. With a
 * held pin it is written whenever the statements are accepted, even if the
 * key is refused: store it then too, or a revocation that came with the
 * revoked key is lost. A first pin is written only for an accepted key.
 * Revocations in a pin are never lifted. Returns ACE_ERR_DENIED for a
 * revoked key or a refused statement, ACE_ERR_AUTH_FAILED when the key is
 * neither in the tree nor authorized.
 */
ace_status_t ace_anchor_verify(
    const char *pin_in, const char *anchor_record,
    const char *proof_record, const char *alg, const char *domain, uint64_t index,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *statement, size_t statement_len,
    char *pin_out, size_t *pin_out_len);

/* ACE_OK when one of a certificate's DNS names is the anchor's label under
 * server_name (a first pin that rests on the CA), ACE_ERR_DENIED otherwise. */
ace_status_t ace_anchor_bound(const char *anchor_record, const char *server_name,
                              const char *const *names, size_t names_len);

ace_status_t ace_alg_info(
    const char *alg_id,
    size_t *pk_len,
    size_t *sig_len,
    size_t *ct_len,
    size_t *ss_len,
    int32_t *security_bits);

#ifdef __cplusplus
}
#endif

#endif /* ACE_PQC_TOOLKIT_H */
