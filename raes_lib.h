#ifndef RAES_LIB_H
#define RAES_LIB_H

#include <stdint.h>
#include <stddef.h>

/* 
 * RAES-256 Library (Riemann-AES Hybrid Engine) - Final Patched v4.0
 * Security: HKDF-SHA256 Key Derivation + AES-256-GCM Encryption
 */

#define RAES_KEY_SIZE   32      // 256 bit
#define RAES_IV_SIZE    12      // GCM Nonce size
#define RAES_TAG_SIZE   16      // Authentication Tag size

/**
 * @brief Generates a secure 256-bit key using Riemann entropy + HKDF.
 * @param seed Initial 64-bit seed (e.g., from /dev/urandom).
 * @param out_key Output buffer (must be at least 32 bytes).
 */
void raes_generate_key(uint64_t seed, uint8_t *out_key);

/**
 * @brief Encrypts plaintext using AES-256-GCM.
 * @param plaintext Input data.
 * @param pt_len Length of input data.
 * @param key 32-byte key (if NULL, auto-generated).
 * @param iv 12-byte IV (if NULL, auto-generated).
 * @param ciphertext Output buffer (size >= pt_len).
 * @param tag Output buffer for auth tag (size >= 16).
 * @return Length of ciphertext on success, -1 on error.
 */
int raes_encrypt(const uint8_t *plaintext, size_t pt_len,
                 const uint8_t *key, uint8_t *iv,
                 uint8_t *ciphertext, uint8_t *tag);

/**
 * @brief Decrypts and verifies ciphertext using AES-256-GCM.
 * @param ciphertext Encrypted data.
 * @param ct_len Length of encrypted data.
 * @param key 32-byte key.
 * @param iv 12-byte IV.
 * @param tag 16-byte auth tag.
 * @param plaintext Output buffer (size >= ct_len).
 * @return Length of decrypted plaintext on success, -1 if verification fails.
 */
int raes_decrypt(const uint8_t *ciphertext, size_t ct_len,
                 const uint8_t *key, const uint8_t *iv, const uint8_t *tag,
                 uint8_t *plaintext);

#endif // RAES_LIB_H
