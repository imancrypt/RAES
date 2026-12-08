#ifndef RAES_V6_H
#define RAES_V6_H

#include <stdint.h>
#include <stddef.h>

/*
 * RAES v6 - tam yamali, standardize edilmis guvenli AEAD katmani.
 *
 *   Anahtar   : OS CSPRNG (RAND_bytes) + HKDF-SHA256 (RFC 5869)
 *   AEAD      : AES-256-GCM-SIV (RFC 8452), nonce misuse resistant
 *   Commitment: HMAC-SHA256(K,"RAES-v6-commit") -> base64 degil, 32 bayt
 *   AAD       : header magic||commit||nonce AAD'ye baglanir
 *   Butce     : 2^32 mesaj / 2^38 bayt, sonrasinda HKDF ile otomatik rekey
 *
 * Wire format:
 *   "RAES6"(5) || commit(32) || nonce(12) || AES256GCMSIV_ct(pt_len+16)
 *   Toplam overhead = 65 bayt.
 *
 * v5 formatiyla uyumlu DEGILDIR. Eski veri yeniden sifrelenmelidir.
 */

#define RAES6_KEY_SIZE      32
#define RAES6_NONCE_SIZE    12
#define RAES6_COMMIT_SIZE   32
#define RAES6_TAG_SIZE      16
#define RAES6_MAGIC_SIZE    5
#define RAES6_OVERHEAD      65
#define RAES6_MAX_MESSAGES  (1ULL << 32)
#define RAES6_MAX_BYTES     (1ULL << 38)

typedef struct {
    uint8_t  key[RAES6_KEY_SIZE];
    uint64_t messages;
    uint64_t bytes_total;
    uint64_t rotations;
} RAES6_CTX;

/** 256-bit anahtar: entropi RAND_bytes'tan; label sadece domain etiketi. 0 = basari. */
int raes6_generate_key(uint64_t label, uint8_t out_key[RAES6_KEY_SIZE]);

/** Context baslatir. Gonderen ve alici AYNI sirada kullanmalidir (rekey senkronu). */
int raes6_ctx_init(RAES6_CTX *ctx, const uint8_t key[RAES6_KEY_SIZE]);

/** Cikti tamponu >= pt_len + RAES6_OVERHEAD olmali. */
int raes6_ctx_encrypt(RAES6_CTX *ctx,
                      const uint8_t *pt, size_t pt_len,
                      const uint8_t *aad, size_t aad_len,
                      uint8_t *out, size_t *out_len);

/** out_len = blob_len - RAES6_OVERHEAD. Dogrulanmamis plaintext cikmaz. */
int raes6_ctx_decrypt(RAES6_CTX *ctx,
                      const uint8_t *blob, size_t blob_len,
                      const uint8_t *aad, size_t aad_len,
                      uint8_t *pt, size_t *pt_len);

/** Anahtari ve context'i guvenli sekilde temizler. */
void raes6_ctx_free(RAES6_CTX *ctx);

#endif
