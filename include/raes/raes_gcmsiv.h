#ifndef RAES_GCMSIV_H
#define RAES_GCMSIV_H

#include <stdint.h>
#include <stddef.h>

/*
 * RFC 8452 AES-GCM-SIV (nonce misuse-resistant AEAD), bagimsiz uygulama.
 * OpenSSL 3.0.13'te EVP_aes_*_gcm_siv bulunmadigi icin POLYVAL + anahtar
 * turetimi bu dosyada RFC 8452'ye gore implement edilmistir.
 *
 * Test vektorleri: RFC 8452 Appendix C.1 / C.2 (bkz. test_gcmsiv.c).
 */

/** key_len 16 (AES-128) veya 32 (AES-256) olmali. Cikti = pt_len + 16. */
int raes_gcmsiv_encrypt(const uint8_t *key, size_t key_len,
                        const uint8_t nonce[12],
                        const uint8_t *plaintext, size_t pt_len,
                        const uint8_t *aad, size_t aad_len,
                        uint8_t *ciphertext);

/** ciphertext = ct || 16-byte tag. Dogrulama constant-time. plaintext ciktilanmaz. */
int raes_gcmsiv_decrypt(const uint8_t *key, size_t key_len,
                        const uint8_t nonce[12],
                        const uint8_t *ciphertext, size_t ct_len,
                        const uint8_t *aad, size_t aad_len,
                        uint8_t *plaintext);

#endif
