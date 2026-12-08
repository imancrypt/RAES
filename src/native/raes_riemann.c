#include "raes/raes_riemann.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

/* Riemann kritik doğru sabitleri (orijinal projedeki RIEMANN_SIFIRLARI) */
static const uint8_t RIEMANN[16] = {
    14, 134, 21, 22, 25, 10, 30, 42, 32, 93, 37, 58, 40, 91, 43, 32
};
static const unsigned char MAGIC[RAESR_MAGIC_SIZE] = "RAESR";
static const unsigned char COMMIT_LABEL[] = "RAES-R-commit";
static const unsigned char INFO_KEY[] = "RAES-R-key";
static const unsigned char INFO_MAC[] = "RAES-R-mac-v3";
static const unsigned char INFO_REKEY[] = "RAES-R-rekey";

#define ROUNDS 16

static void round_key(const uint8_t master[32], unsigned round, uint8_t out[64])
{
    uint8_t buf[32 + 4 + 16];
    unsigned int len = 0;
    memcpy(buf, master, 32);
    buf[32] = (uint8_t)(round >> 24);
    buf[33] = (uint8_t)(round >> 16);
    buf[34] = (uint8_t)(round >> 8);
    buf[35] = (uint8_t)round;
    memcpy(buf + 36, RIEMANN, 16);
    if (EVP_Digest(buf, sizeof(buf), out, &len, EVP_sha512(), NULL) != 1 || len != 64)
        memset(out, 0, 64);
    OPENSSL_cleanse(buf, sizeof(buf));
}

/* S-box: pow(x,3,257)%256 — 256 baytlık tablo, mod çarpma yok.
 * Tablo Python referansıyla üretildi ve test_gcmsiv/test_riemann ile doğrulandı. */
static const uint8_t SBOX[256] = {
      0,   1,   8,  27,  64, 125, 216,  86, 255, 215, 229,  46, 186, 141, 174,  34,
    241,  30, 178, 177,  33,   9, 111,  88, 203, 205, 100, 151, 107, 231,  15, 236,
    129, 214, 240, 213, 139,  24, 131, 209,   7,  45,  72,  94, 117, 147, 190, 252,
     82, 200,  98,  39,  29,  74, 180,  96,  85, 153,  49,  36, 120,  50,  89, 243,
      4, 149, 170,  73, 121,  63, 162, 167,  84, 176, 192, 138,  20, 101, 130, 113,
     56, 222, 103, 219,  62, 152, 238,  69, 165,  18, 148,  47, 235, 204, 217,  23,
    142,  66,  58, 124,  13, 245,  55, 220, 232,  97,  78, 181, 155,   6, 254, 134,
    166,  99, 196, 206, 135, 246,  31,  10, 189,  60, 143, 187, 198, 182, 145,  93,
     32, 225, 164, 112,  75,  59,  70, 114, 197,  68, 247, 226,  11, 122,  51,  61,
    158,  91, 123,   3, 251, 102,  76, 179, 160,  25,  37, 202,  12, 244, 133, 199,
    191, 115, 234,  40,  53,  22, 210, 109, 239,  92, 188,  19, 105, 195,  38, 154,
     35, 201, 144, 127, 156, 237, 119,  65,  81, 173,  90,  95, 194, 136, 184,  87,
    108, 253,  14, 168, 207, 137, 221, 208, 104, 172, 161,  77, 183, 228, 218, 159,
     57, 175,   5,  67, 110, 140, 163, 185, 212, 250,  48, 126, 233, 118,  44,  17,
     43, 128,  21, 242,  26, 150, 106, 157,  52,  54, 169, 146, 248, 224,  80,  79,
    227,  16, 223,  83, 116,  71, 211,  28,  42,   2, 171,  41, 132, 193, 230, 249,
};

static inline uint8_t cubic_sbox(uint8_t x)
{
    return SBOX[x];
}

static inline void feistel_f(const uint8_t sag[8], const uint8_t rk[64],
                             unsigned round, uint8_t out[8])
{
    uint8_t onceki = rk[(round * 7u) % 64u];
    for (unsigned i = 0; i < 8; ++i) {
        uint8_t mirror = sag[7u - i];
        uint8_t neighbor = sag[(i + 1u) % 8u];
        uint8_t zeta = RIEMANN[(i + round) % 16u];
        uint8_t katsayi = rk[i];
        uint8_t kaotik = SBOX[sag[i] ^ katsayi ^ onceki];
        uint8_t sim = SBOX[mirror ^ zeta ^ neighbor];
        uint8_t kil = (uint8_t)(kaotik ^ sim ^ ((uint8_t)(katsayi * (round + 1u))));
        uint8_t rot = (uint8_t)((kil << 3) | (kil >> 5));
        out[i] = rot;
        onceki = rot;
    }
}

void raes_rkss_keys_init(RAES_RKSS_KEYS *keys, const uint8_t key[32])
{
    if (keys == NULL)
        return;
    for (unsigned t = 0; t < ROUNDS; ++t)
        round_key(key, t, keys->rk[t]);
}

void raes_rkss_encrypt_block_fast(const RAES_RKSS_KEYS *keys,
                                  const uint8_t in[16], uint8_t out[16])
{
    uint8_t d[16];
    memcpy(d, in, 16);
    for (unsigned tur = 0; tur < ROUNDS; ++tur) {
        uint8_t sol[8], sag[8], k[8], yeni[8];
        memcpy(sol, d, 8);
        memcpy(sag, d + 8, 8);
        feistel_f(sag, keys->rk[tur], tur, k);
        for (unsigned i = 0; i < 8; ++i)
            yeni[i] = (uint8_t)(sol[i] ^ k[i]);
        memcpy(d, sag, 8);
        for (unsigned i = 0; i < 8; ++i)
            d[8 + i] = yeni[7u - i];   /* reverse(yeni_sag) */
    }
    memcpy(out, d, 16);
    OPENSSL_cleanse(d, sizeof(d));
}

void raes_rkss_decrypt_block_fast(const RAES_RKSS_KEYS *keys,
                                  const uint8_t in[16], uint8_t out[16])
{
    uint8_t d[16];
    memcpy(d, in, 16);
    for (unsigned t = ROUNDS; t-- > 0;) {
        uint8_t sol[8], sag[8], yeni[8], k[8];
        memcpy(sag, d, 8);
        memcpy(yeni, d + 8, 8);
        for (unsigned i = 0; i < 8; ++i)
            d[8 + i] = yeni[7u - i];
        feistel_f(sag, keys->rk[t], t, k);
        for (unsigned i = 0; i < 8; ++i)
            sol[i] = (uint8_t)(d[8 + i] ^ k[i]);
        memcpy(d, sol, 8);
        memcpy(d + 8, sag, 8);
    }
    memcpy(out, d, 16);
    OPENSSL_cleanse(d, sizeof(d));
}

/* Geriye dönük API: tur anahtarlarını her çağrıda üretir (KAT/test için). */
void raes_rkss_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16])
{
    RAES_RKSS_KEYS keys;
    raes_rkss_keys_init(&keys, key);
    raes_rkss_encrypt_block_fast(&keys, in, out);
    OPENSSL_cleanse(&keys, sizeof(keys));
}

void raes_rkss_decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16])
{
    RAES_RKSS_KEYS keys;
    raes_rkss_keys_init(&keys, key);
    raes_rkss_decrypt_block_fast(&keys, in, out);
    OPENSSL_cleanse(&keys, sizeof(keys));
}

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

int raesr_generate_key(uint64_t label, uint8_t out_key[32])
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
    memcpy(ikm + 32, info, 8);
    ok = (hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt), info, info_len,
                      out_key, 32) == 0);
cleanup:
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(ikm, sizeof(ikm));
    OPENSSL_cleanse(info, sizeof(info));
    if (!ok) {
        OPENSSL_cleanse(out_key, 32);
        return -1;
    }
    return 0;
}

static void make_commitment(const uint8_t key[32], uint8_t out[32]);
static void derive_mac_key(const uint8_t key[32], uint8_t out[32]);

/* Tek seferlik önhesaplama: 16 tur anahtarı + MAC anahtarı + commitment.
 * Bu üçü mesaj başına yeniden hesaplansaydı 16 KB'lık mesaj için ~1024
 * gereksiz SHA-512 + 2 HKDF/HMAC çağrısı olurdu. */
static int ctx_precompute(RAESR_CTX *ctx)
{
    raes_rkss_keys_init(&ctx->rkss, ctx->key);
    derive_mac_key(ctx->key, ctx->mac_key);
    make_commitment(ctx->key, ctx->commit);
    if (CRYPTO_memcmp(ctx->mac_key, (const uint8_t[32]){0}, 32) == 0 ||
        CRYPTO_memcmp(ctx->commit, (const uint8_t[32]){0}, 32) == 0)
        return -1;
    return 0;
}

int raesr_ctx_init(RAESR_CTX *ctx, const uint8_t key[32])
{
    if (ctx == NULL || key == NULL)
        return -1;
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->key, key, 32);
    return ctx_precompute(ctx);
}

static int maybe_rotate(RAESR_CTX *ctx, size_t extra)
{
    uint8_t salt[32], info[32], new_key[32];
    size_t info_len = 0;
    int ok = 0;
    if (ctx->messages < RAESR_MAX_MESSAGES &&
        ctx->bytes_total + extra <= RAESR_MAX_BYTES)
        return 0;
    if (RAND_bytes(salt, sizeof(salt)) != 1)
        return -1;
    memcpy(info, INFO_REKEY, sizeof(INFO_REKEY) - 1);
    info_len = sizeof(INFO_REKEY) - 1;
    for (int i = 0; i < 8; ++i)
        info[info_len++] = (uint8_t)(ctx->rotations >> (8u * (7u - (unsigned)i)));
    if (hkdf_sha256(ctx->key, 32, salt, sizeof(salt), info, info_len,
                    new_key, 32) != 0)
        goto done;
    OPENSSL_cleanse(ctx->key, 32);
    memcpy(ctx->key, new_key, 32);
    if (ctx_precompute(ctx) != 0)
        goto done;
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

static void put_le64(uint8_t out[8], uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        out[i] = (uint8_t)(v >> (8u * (unsigned)i));
}

static void make_commitment(const uint8_t key[32], uint8_t out[32])
{
    unsigned int len = 0;
    if (HMAC(EVP_sha256(), key, 32, COMMIT_LABEL,
             sizeof(COMMIT_LABEL) - 1, out, &len) == NULL || len != 32)
        memset(out, 0, 32);
}

static void derive_mac_key(const uint8_t key[32], uint8_t out[32])
{
    uint8_t salt[32] = {0};
    if (hkdf_sha256(key, 32, salt, sizeof(salt), INFO_MAC,
                    sizeof(INFO_MAC) - 1, out, 32) != 0)
        memset(out, 0, 32);
    OPENSSL_cleanse(salt, sizeof(salt));
}

static void rkss_ctr(const RAES_RKSS_KEYS *keys, const uint8_t nonce[12],
                     const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t block[16], stream[16];
    uint32_t counter = 0;
    memcpy(block + 4, nonce, 12);
    while (len != 0) {
        size_t todo = len < 16 ? len : 16;
        for (int i = 0; i < 4; ++i)
            block[i] = (uint8_t)(counter >> (8u * (unsigned)i));
        raes_rkss_encrypt_block_fast(keys, block, stream);
        for (size_t i = 0; i < todo; ++i)
            out[i] = (uint8_t)(in[i] ^ stream[i]);
        counter += 1u;
        in += todo;
        out += todo;
        len -= todo;
    }
    OPENSSL_cleanse(stream, sizeof(stream));
}

static void compute_tag(const uint8_t mac_key[32],
                        const uint8_t header[49],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len,
                        uint8_t tag[32])
{
    size_t total = 49u + 16u + aad_len + ct_len;
    uint8_t *buf = malloc(total ? total : 1u);
    unsigned int len = 0;

    if (buf == NULL) {
        memset(tag, 0, 32);
        return;
    }
    /* Kanonik siralam: header | le64(aad_len) | aad | le64(ct_len) | ct.
     * Bu, Python referansindaki HMAC girdisiyle birebir ayni olmalidir. */
    memcpy(buf, header, 49);
    put_le64(buf + 49, (uint64_t)aad_len);
    if (aad_len != 0)
        memcpy(buf + 57, aad, aad_len);
    put_le64(buf + 57 + aad_len, (uint64_t)ct_len);
    if (ct_len != 0)
        memcpy(buf + 65 + aad_len, ct, ct_len);

    if (HMAC(EVP_sha256(), mac_key, 32, buf, total, tag, &len) == NULL || len != 32)
        memset(tag, 0, 32);
    OPENSSL_cleanse(buf, total);
    free(buf);
}

int raesr_ctx_encrypt(RAESR_CTX *ctx, const uint8_t *pt, size_t pt_len,
                      const uint8_t *aad, size_t aad_len,
                      uint8_t *out, size_t *out_len)
{
    uint8_t nonce[12], tag[32], header[49];
    int ok = 0;

    if (ctx == NULL || out == NULL || out_len == NULL ||
        (pt_len != 0 && pt == NULL) || (aad_len != 0 && aad == NULL) ||
        pt_len > ((size_t)1 << 36) || aad_len > ((size_t)1 << 36))
        return -1;
    if (maybe_rotate(ctx, pt_len) < 0)
        return -1;
    if (RAND_bytes(nonce, 12) != 1)
        goto cleanup;

    memcpy(header, MAGIC, 5);
    memcpy(header + 5, ctx->commit, 32);
    memcpy(header + 37, nonce, 12);

    rkss_ctr(&ctx->rkss, nonce, pt, out + 49, pt_len);
    compute_tag(ctx->mac_key, header, aad, aad_len, out + 49, pt_len, tag);

    memcpy(out, header, 49);
    memcpy(out + 49 + pt_len, tag, 32);
    *out_len = pt_len + RAESR_OVERHEAD;
    ctx->messages += 1;
    ctx->bytes_total += pt_len;
    ok = 1;

cleanup:
    OPENSSL_cleanse(nonce, sizeof(nonce));
    OPENSSL_cleanse(tag, sizeof(tag));
    if (!ok)
        OPENSSL_cleanse(out, pt_len + RAESR_OVERHEAD);
    return ok ? (int)*out_len : -1;
}

int raesr_ctx_decrypt(RAESR_CTX *ctx, const uint8_t *blob, size_t blob_len,
                      const uint8_t *aad, size_t aad_len,
                      uint8_t *pt, size_t *pt_len)
{
    uint8_t tag[32], header[49];
    size_t ct_len;
    int ok = 0;

    if (ctx == NULL || blob == NULL || pt == NULL || pt_len == NULL ||
        (aad_len != 0 && aad == NULL) || blob_len < RAESR_OVERHEAD ||
        blob_len > (((size_t)1 << 36) + RAESR_OVERHEAD))
        return -1;
    ct_len = blob_len - RAESR_OVERHEAD;
    if (maybe_rotate(ctx, ct_len) < 0)
        return -1;

    /* 1) format, 2) key commitment — HICBIR aciklama yapilmadan */
    if (CRYPTO_memcmp(blob, MAGIC, 5) != 0)
        return -1;
    if (CRYPTO_memcmp(blob + 5, ctx->commit, 32) != 0)
        goto cleanup;

    memcpy(header, blob, 49);
    compute_tag(ctx->mac_key, header, aad, aad_len, blob + 49, ct_len, tag);
    if (CRYPTO_memcmp(tag, blob + 49 + ct_len, 32) != 0)
        goto cleanup;

    rkss_ctr(&ctx->rkss, blob + 37, blob + 49, pt, ct_len);
    *pt_len = ct_len;
    ctx->messages += 1;
    ctx->bytes_total += ct_len;
    ok = 1;

cleanup:
    OPENSSL_cleanse(tag, sizeof(tag));
    if (!ok)
        OPENSSL_cleanse(pt, ct_len);
    return ok ? (int)*pt_len : -1;
}

void raesr_ctx_free(RAESR_CTX *ctx)
{
    if (ctx == NULL)
        return;
    OPENSSL_cleanse(ctx->key, 32);
    memset(ctx, 0, sizeof(*ctx));
}
