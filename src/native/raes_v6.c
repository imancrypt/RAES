#include "raes/raes_v6.h"
#include "raes/raes_gcmsiv.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

static const unsigned char MAGIC[RAES6_MAGIC_SIZE] = "RAES6";
static const unsigned char COMMIT_LABEL[] = "RAES-v6-commit";
static const unsigned char INFO_KEY[] = "RAES-v6-key";
static const unsigned char INFO_REKEY[] = "RAES-v6-rekey";

static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *out, size_t out_len)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    size_t len = out_len;
    int ok = 0;

    if (ctx == NULL)
        return -1;
    if (EVP_PKEY_derive_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, (int)ikm_len) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)info_len) <= 0 ||
        EVP_PKEY_derive(ctx, out, &len) <= 0 || len != out_len)
        goto done;
    ok = 1;
done:
    EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

int raes6_generate_key(uint64_t label, uint8_t out_key[RAES6_KEY_SIZE])
{
    uint8_t salt[32], ikm[40], info[32];
    size_t info_len = 0;
    int ok = 0;

    if (out_key == NULL)
        return -1;
    if (RAND_bytes(salt, sizeof(salt)) != 1 || RAND_bytes(ikm, 32) != 1)
        goto cleanup;

    memcpy(info, INFO_KEY, sizeof(INFO_KEY) - 1);
    info_len = sizeof(INFO_KEY) - 1;
    for (int i = 0; i < 8; ++i)
        info[info_len++] = (uint8_t)(label >> (8u * (7u - (unsigned)i)));
    memcpy(ikm + 32, info, 8); /* label IKM'ye de karisir; entropi RAND_bytes'tan */

    if (hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt), info, info_len,
                    out_key, RAES6_KEY_SIZE) == 0)
        ok = 1;

cleanup:
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(ikm, sizeof(ikm));
    OPENSSL_cleanse(info, sizeof(info));
    if (!ok) {
        OPENSSL_cleanse(out_key, RAES6_KEY_SIZE);
        return -1;
    }
    return 0;
}

int raes6_ctx_init(RAES6_CTX *ctx, const uint8_t key[RAES6_KEY_SIZE])
{
    if (ctx == NULL || key == NULL)
        return -1;
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->key, key, RAES6_KEY_SIZE);
    return 0;
}

static int maybe_rotate(RAES6_CTX *ctx, size_t extra)
{
    uint8_t salt[32], info[32], new_key[RAES6_KEY_SIZE];
    size_t info_len = 0;
    int ok = 0;

    if (ctx->messages < RAES6_MAX_MESSAGES &&
        ctx->bytes_total + extra <= RAES6_MAX_BYTES)
        return 0; /* rekey gerekmiyor */

    if (RAND_bytes(salt, sizeof(salt)) != 1)
        return -1;
    memcpy(info, INFO_REKEY, sizeof(INFO_REKEY) - 1);
    info_len = sizeof(INFO_REKEY) - 1;
    for (int i = 0; i < 8; ++i)
        info[info_len++] = (uint8_t)(ctx->rotations >> (8u * (7u - (unsigned)i)));

    if (hkdf_sha256(ctx->key, RAES6_KEY_SIZE, salt, sizeof(salt),
                    info, info_len, new_key, RAES6_KEY_SIZE) != 0)
        goto done;
    OPENSSL_cleanse(ctx->key, RAES6_KEY_SIZE);
    memcpy(ctx->key, new_key, RAES6_KEY_SIZE);
    ctx->messages = 0;
    ctx->bytes_total = 0;
    ctx->rotations += 1;
    ok = 1;

done:
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(info, sizeof(info));
    OPENSSL_cleanse(new_key, sizeof(new_key));
    return ok ? 1 : -1;
}

static void make_commitment(const uint8_t key[RAES6_KEY_SIZE], uint8_t out[RAES6_COMMIT_SIZE])
{
    unsigned int len = 0;
    if (HMAC(EVP_sha256(), key, RAES6_KEY_SIZE,
             COMMIT_LABEL, sizeof(COMMIT_LABEL) - 1, out, &len) == NULL ||
        len != RAES6_COMMIT_SIZE)
        memset(out, 0, RAES6_COMMIT_SIZE); /* RAND_bytes/HMAC hatasi encrypt'te yakalanir */
}

int raes6_ctx_encrypt(RAES6_CTX *ctx,
                      const uint8_t *pt, size_t pt_len,
                      const uint8_t *aad, size_t aad_len,
                      uint8_t *out, size_t *out_len)
{
    uint8_t nonce[RAES6_NONCE_SIZE], commit[RAES6_COMMIT_SIZE];
    uint8_t *full_aad = NULL;
    size_t full_aad_len;
    int r;

    if (ctx == NULL || out == NULL || out_len == NULL ||
        (pt_len != 0 && pt == NULL) || (aad_len != 0 && aad == NULL) ||
        pt_len > ((size_t)1 << 36) || aad_len > ((size_t)1 << 36))
        return -1;
    if (pt_len > (size_t)-1 - RAES6_OVERHEAD)
        return -1;

    if (maybe_rotate(ctx, pt_len) < 0)
        return -1;
    if (RAND_bytes(nonce, RAES6_NONCE_SIZE) != 1)
        return -1;
    make_commitment(ctx->key, commit);
    if (CRYPTO_memcmp(commit, (const uint8_t[RAES6_COMMIT_SIZE]){0},
                      RAES6_COMMIT_SIZE) == 0)
        return -1; /* HMAC basarisiz */

    full_aad_len = RAES6_MAGIC_SIZE + RAES6_COMMIT_SIZE + RAES6_NONCE_SIZE + aad_len;
    full_aad = malloc(full_aad_len);
    if (full_aad == NULL)
        return -1;
    memcpy(full_aad, MAGIC, RAES6_MAGIC_SIZE);
    memcpy(full_aad + RAES6_MAGIC_SIZE, commit, RAES6_COMMIT_SIZE);
    memcpy(full_aad + RAES6_MAGIC_SIZE + RAES6_COMMIT_SIZE, nonce, RAES6_NONCE_SIZE);
    if (aad_len != 0)
        memcpy(full_aad + RAES6_MAGIC_SIZE + RAES6_COMMIT_SIZE + RAES6_NONCE_SIZE,
               aad, aad_len);

    memcpy(out, MAGIC, RAES6_MAGIC_SIZE);
    memcpy(out + RAES6_MAGIC_SIZE, commit, RAES6_COMMIT_SIZE);
    memcpy(out + RAES6_MAGIC_SIZE + RAES6_COMMIT_SIZE, nonce, RAES6_NONCE_SIZE);
    r = raes_gcmsiv_encrypt(ctx->key, RAES6_KEY_SIZE, nonce,
                            pt, pt_len, full_aad, full_aad_len,
                            out + RAES6_OVERHEAD - RAES6_TAG_SIZE);
    if (r < 0 || (size_t)r != pt_len + RAES6_TAG_SIZE) {
        OPENSSL_cleanse(out, pt_len + RAES6_OVERHEAD);
        OPENSSL_cleanse(full_aad, full_aad_len);
        free(full_aad);
        return -1;
    }
    *out_len = pt_len + RAES6_OVERHEAD;
    ctx->messages += 1;
    ctx->bytes_total += pt_len;

    OPENSSL_cleanse(full_aad, full_aad_len);
    OPENSSL_cleanse(commit, sizeof(commit));
    free(full_aad);
    return (int)*out_len;
}

int raes6_ctx_decrypt(RAES6_CTX *ctx,
                      const uint8_t *blob, size_t blob_len,
                      const uint8_t *aad, size_t aad_len,
                      uint8_t *pt, size_t *pt_len)
{
    uint8_t commit[RAES6_COMMIT_SIZE];
    const uint8_t *nonce;
    uint8_t *full_aad = NULL;
    size_t pt_len_v, full_aad_len;
    int r;

    if (ctx == NULL || blob == NULL || pt == NULL || pt_len == NULL ||
        (aad_len != 0 && aad == NULL) ||
        blob_len < RAES6_OVERHEAD ||
        blob_len > (((size_t)1 << 36) + RAES6_OVERHEAD))
        return -1;
    pt_len_v = blob_len - RAES6_OVERHEAD;

    if (maybe_rotate(ctx, pt_len_v) < 0)
        return -1;

    if (CRYPTO_memcmp(blob, MAGIC, RAES6_MAGIC_SIZE) != 0)
        return -1;
    make_commitment(ctx->key, commit);
    if (CRYPTO_memcmp(blob + RAES6_MAGIC_SIZE, commit, RAES6_COMMIT_SIZE) != 0) {
        /* Key commitment: aciklama YAPILMADAN once red */
        OPENSSL_cleanse(commit, sizeof(commit));
        return -1;
    }
    nonce = blob + RAES6_MAGIC_SIZE + RAES6_COMMIT_SIZE;

    full_aad_len = RAES6_MAGIC_SIZE + RAES6_COMMIT_SIZE + RAES6_NONCE_SIZE + aad_len;
    full_aad = malloc(full_aad_len);
    if (full_aad == NULL) {
        OPENSSL_cleanse(commit, sizeof(commit));
        return -1;
    }
    memcpy(full_aad, blob, RAES6_MAGIC_SIZE + RAES6_COMMIT_SIZE + RAES6_NONCE_SIZE);
    if (aad_len != 0)
        memcpy(full_aad + RAES6_MAGIC_SIZE + RAES6_COMMIT_SIZE + RAES6_NONCE_SIZE,
               aad, aad_len);

    r = raes_gcmsiv_decrypt(ctx->key, RAES6_KEY_SIZE, nonce,
                            blob + RAES6_OVERHEAD - RAES6_TAG_SIZE,
                            pt_len_v + RAES6_TAG_SIZE,
                            full_aad, full_aad_len, pt);
    if (r >= 0 && (size_t)r == pt_len_v) {
        *pt_len = (size_t)r;
        ctx->messages += 1;
        ctx->bytes_total += pt_len_v;
    }
    OPENSSL_cleanse(full_aad, full_aad_len);
    OPENSSL_cleanse(commit, sizeof(commit));
    free(full_aad);
    return r >= 0 && (size_t)r == pt_len_v ? (int)*pt_len : -1;
}

void raes6_ctx_free(RAES6_CTX *ctx)
{
    if (ctx == NULL)
        return;
    OPENSSL_cleanse(ctx->key, RAES6_KEY_SIZE);
    memset(ctx, 0, sizeof(*ctx));
}
