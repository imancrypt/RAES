#ifndef RAES_RIEMANN_H
#define RAES_RIEMANN_H

#include <stdint.h>
#include <stddef.h>

/*
 * RAES-R — Riemann simetrik şifrelemesini (RKSS-256) gerçek bir AEAD içinde
 * kullanan sürüm. Riemann KALDIRILMADI; blok şifresi Bu dosyadadır.
 *
 * RKSS-256 v3 (düzeltilmiş Feistel):
 *   - 16 tur, 128-bit blok, 256-bit anahtar
 *   - s ↔ 1-s ayna simetrisi, x^3 mod 257 S-box, <<3 rotasyon
 *   - v2'deki tam-blok rotasyon hatası kaldırıldı (bayt 7 diffuziyonu)
 *
 * AEAD: RKSS-256-CTR + HMAC-SHA256 (encrypt-then-MAC) + key commitment.
 * DÜRÜST NOT: RKSS için bağımsız kriptanalitik güvenlik kanıtı YOKTUR.
 * Bu yapı, HMAC'ın güvenliği + RKSS'in PRP olduğu varsayımı altında
 * güvenlidir; AES-GCM-SIV (v6) ile aynı kanıt seviyesinde DEĞİLDİR.
 *
 * Wire format:
 *   "RAESR"(5) || commit(32) || nonce(12) || ct(pt_len) || HMAC(32)
 *   overhead = 81 bayt.
 */

#define RAESR_KEY_SIZE    32
#define RAESR_NONCE_SIZE  12
#define RAESR_COMMIT_SIZE 32
#define RAESR_TAG_SIZE    32
#define RAESR_MAGIC_SIZE  5
#define RAESR_OVERHEAD    81
#define RAESR_MAX_MESSAGES (1ULL << 32)
#define RAESR_MAX_BYTES    (1ULL << 38)

/* HIZ YOLU: 16 tur anahtarı/key + S-box + MAC/commit bir kez önhesaplanır.
 * 16 baytlık blok başına 16 SHA-512 çağrısı ortadan kalkar (~16x).
 */
typedef struct {
    uint8_t rk[16][64];
} RAES_RKSS_KEYS;

void raes_rkss_keys_init(RAES_RKSS_KEYS *keys, const uint8_t key[32]);
void raes_rkss_encrypt_block_fast(const RAES_RKSS_KEYS *keys, const uint8_t in[16], uint8_t out[16]);
void raes_rkss_decrypt_block_fast(const RAES_RKSS_KEYS *keys, const uint8_t in[16], uint8_t out[16]);

typedef struct {
    uint8_t        key[RAESR_KEY_SIZE];
    RAES_RKSS_KEYS rkss;          /* önhesaplanmış 16 tur anahtarı */
    uint8_t        mac_key[32];   /* HKDF ile türetilmiş, mesaj başına yeniden hesaplanmaz */
    uint8_t        commit[32];    /* HMAC(K,"RAES-R-commit"), mesaj başına yeniden hesaplanmaz */
    uint64_t       messages;
    uint64_t       bytes_total;
    uint64_t       rotations;
} RAESR_CTX;

/** Eski API (anahtardan her çağrıda tur anahtarları üretir; KAT/test için). */
void raes_rkss_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
void raes_rkss_decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);

int raesr_generate_key(uint64_t label, uint8_t out_key[32]);
int raesr_ctx_init(RAESR_CTX *ctx, const uint8_t key[32]);
/** out tampon >= pt_len + RAESR_OVERHEAD. */
int raesr_ctx_encrypt(RAESR_CTX *ctx, const uint8_t *pt, size_t pt_len,
                      const uint8_t *aad, size_t aad_len,
                      uint8_t *out, size_t *out_len);
/** Doğrulanmamış plaintext çıkmaz; etiket doğrulanmadan önce açıklama yapılmaz. */
int raesr_ctx_decrypt(RAESR_CTX *ctx, const uint8_t *blob, size_t blob_len,
                      const uint8_t *aad, size_t aad_len,
                      uint8_t *pt, size_t *pt_len);
void raesr_ctx_free(RAESR_CTX *ctx);

#endif
