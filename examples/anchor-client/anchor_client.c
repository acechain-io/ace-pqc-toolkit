// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

/*
 * How a native client checks a server key against an anchor pin with
 * libace_ffi. It does what `ace anchor verify --state` does:
 *
 *   anchor_client PIN_FILE ANCHOR_RECORD|- PROOF_RECORD PUBLIC_KEY_HEX [STATEMENT]
 *
 * PIN_FILE holds the pin; when it does not exist yet, ANCHOR_RECORD is the
 * first pin ("-" otherwise). On acceptance the new pin is written back.
 * Exits 0 when accepted, 1 when refused, 2 on bad usage.
 */
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ace.h"

static char *read_all(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    size_t cap = 0, n = 0, got;

    if (f == NULL)
        return NULL;
    do {
        if (n + 4096 + 1 > cap) {
            char *grown = realloc(buf, cap = n + 8192);
            if (grown == NULL) {
                free(buf);
                fclose(f);
                return NULL;
            }
            buf = grown;
        }
        got = fread(buf + n, 1, 4096, f);
        n += got;
    } while (got > 0);
    if (ferror(f)) {
        free(buf);
        fclose(f);
        errno = EIO;
        return NULL;
    }
    fclose(f);
    buf[n] = '\0';
    *len = n;
    return buf;
}

static int unhex(const char *hex, unsigned char **out, size_t *out_len)
{
    size_t i, n = strlen(hex);

    if (n % 2 != 0 || (*out = malloc(n / 2 + 1)) == NULL)
        return 0;
    for (i = 0; i < n; i++) {
        if (!isxdigit((unsigned char)hex[i])) {
            free(*out);
            return 0;
        }
    }
    for (i = 0; i < n / 2; i++) {
        char pair[3] = { hex[2 * i], hex[2 * i + 1], '\0' };
        (*out)[i] = (unsigned char)strtoul(pair, NULL, 16);
    }
    *out_len = n / 2;
    return 1;
}

/* Writes the pin to a temporary file and renames it over the old one, so
 * that a failed write leaves the old pin, never a partial one. */
static int write_pin(const char *path, const char *text)
{
    size_t n = strlen(path) + sizeof(".tmp");
    char *tmp = malloc(n);
    FILE *f;
    int ok;

    if (tmp == NULL)
        return 0;
    snprintf(tmp, n, "%s.tmp", path);
    ok = (f = fopen(tmp, "wb")) != NULL;
    ok = ok && fputs(text, f) >= 0 && fflush(f) == 0 && fsync(fileno(f)) == 0;
    ok = f != NULL && fclose(f) == 0 && ok;
    ok = ok && rename(tmp, path) == 0;
    if (!ok)
        remove(tmp);
    free(tmp);
    return ok;
}

int main(int argc, char **argv)
{
    size_t pin_len = 0, stmt_len = 0, pk_len = 0, out_len = 0;
    char *pin, *out;
    unsigned char *stmt = NULL, *pk = NULL;
    const char *anchor;
    ace_status_t status;

    if (argc != 5 && argc != 6) {
        fprintf(stderr, "usage: anchor_client PIN_FILE ANCHOR_RECORD|- PROOF_RECORD PUBLIC_KEY_HEX [STATEMENT_BUNDLE]\n");
        return 2;
    }
    /* No pin file means a first pin; any other failure must not. */
    if ((pin = read_all(argv[1], &pin_len)) == NULL && errno != ENOENT) {
        fprintf(stderr, "anchor_client: cannot read %s\n", argv[1]);
        return 2;
    }
    anchor = strcmp(argv[2], "-") == 0 ? NULL : argv[2];
    if (argc == 6 && (stmt = (unsigned char *)read_all(argv[5], &stmt_len)) == NULL) {
        fprintf(stderr, "anchor_client: cannot read %s\n", argv[5]);
        return 2;
    }
    if (!unhex(argv[4], &pk, &pk_len)) {
        fprintf(stderr, "anchor_client: public key is not hex\n");
        return 2;
    }
    /* Ask for the length of the new pin, then fill it. A held pin comes back
     * even when the key is refused, as it may carry a revocation; store it
     * whenever there is one. */
    status = ace_anchor_verify(pin, anchor, argv[3], NULL, NULL, 0, pk, pk_len,
                               stmt, stmt_len, NULL, &out_len);
    if (out_len > 0) {
        out = malloc(out_len);
        status = out == NULL ? ACE_ERR_INTERNAL
                             : ace_anchor_verify(pin, anchor, argv[3], NULL, NULL, 0, pk, pk_len,
                                                 stmt, stmt_len, out, &out_len);
        if (out != NULL && out_len > 0 && status != ACE_ERR_BUFFER_TOO_SMALL && !write_pin(argv[1], out))
            status = ACE_ERR_INTERNAL;
        free(out);
    }
    free(pin);
    free(stmt);
    free(pk);
    switch (status) {
    case ACE_OK:
        puts("accepted");
        return 0;
    case ACE_ERR_DENIED:
        puts("rejected: revoked, or a refused statement or anchor");
        return 1;
    case ACE_ERR_AUTH_FAILED:
        puts("rejected: neither in the anchor's tree nor authorized");
        return 1;
    default:
        printf("rejected: error %d\n", (int)status);
        return 1;
    }
}
