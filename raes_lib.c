#include "raes_lib.h"
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/err.h>

// Riemann Constants (First 8 non-trivial zeros imaginary parts - simplified)
static const uint64_t RIEMANN_ZEROS[8] = {
    14134725, 21022039, 25010865, 30424876, 
    32935061, 37586178, 40918719, 43327073
};

// Internal: Riemann Entropy Expander (Creates unique Salt)
static void riemann_expand(uint64_t seed, uint8_t *output, size_t len) {
    uint64_t state = seed;
    for (size_t i = 0; i < len; i += 8) {
        uint64_t b = state;
        uint64_t r_const = RIEMANN_ZEROS[i % 8];
        uint64_t a = b ^ (r_const << 1);
        
        __uint128_t b_sq = (__uint128_t)b * (__uint128_t)b;
        __uint128_t term2 = (__uint128_t)4 * (__uint128_t)a * (__uint128_t)(b ^ r_const);
        __uint128_t disc = (b_sq > term2) ? (b_sq - term2) : (term2 - b_sq);
        
        uint64_t mix = (uint64_t)(disc & 0xFFFFFFFFFFFFFFFFULL);
        mix ^= a;
        mix ^= b;
        state = mix ^ (state >> 3); 
        
        size_t chunk = (len - i < 8) ? (len - i) : 8;
        memcpy(output + i, &mix, chunk);
    }
}

// Public API: Key Generation with HKDF
void raes_generate_key(uint64_t seed, uint8_t *out_key) {
    uint8_t riemann_stream[64];
    riemann_expand(seed, riemann_stream, sizeof(riemann_stream));
    
    const char *info = "RAES-Hybrid-Key-v4-Final";
    EVP_PKEY_CTX *pctx = NULL;

    // Initialize HKDF Context
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!pctx) goto err;

    if (EVP_PKEY_derive_init(pctx) <= 0) goto err;
    if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0) goto err;
    
    // Salt = Riemann Expanded Stream
    if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, riemann_stream, sizeof(riemann_stream)) <= 0) goto err;
    
    // IKM (Input Key Material) = Original Seed
    if (EVP_PKEY_CTX_set1_hkdf_key(pctx, (const uint8_t *)&seed, sizeof(seed)) <= 0) goto err;
    
    // Info String
    if (EVP_PKEY_CTX_add1_hkdf_info(pctx, (const uint8_t *)info, strlen(info)) <= 0) goto err;

    // Derive 32-byte Key
    size_t out_len = 32;
    if (EVP_PKEY_derive(pctx, out_key, &out_len) <= 0) goto err;

    goto cleanup;

err:
    if (out_key) OPENSSL_cleanse(out_key, 32);
    // Optional: Print error for debugging
    // ERR_print_errors_fp(stderr); 

cleanup:
    if (pctx) EVP_PKEY_CTX_free(pctx);
    OPENSSL_cleanse(riemann_stream, sizeof(riemann_stream));
}

// Public API: Encryption
int raes_encrypt(const uint8_t *plaintext, size_t pt_len,
                 const uint8_t *key, uint8_t *iv,
                 uint8_t *ciphertext, uint8_t *tag) {
    
    uint8_t local_iv[RAES_IV_SIZE];
    uint8_t local_key[RAES_KEY_SIZE];

    if (!key) {
        uint64_t seed;
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd == -1 || read(fd, &seed, sizeof(seed)) != sizeof(seed)) {
            if(fd != -1) close(fd);
            return -1;
        }
        close(fd);
        raes_generate_key(seed, local_key);
        key = local_key;
    }

    if (!iv) {
        if (RAND_bytes(local_iv, RAES_IV_SIZE) != 1) return -1;
        iv = local_iv;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int len, ct_len;
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv)) goto enc_err;
    if (1 != EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, pt_len)) goto enc_err;
    ct_len = len;
    if (1 != EVP_EncryptFinal_ex(ctx, ciphertext + len, &len)) goto enc_err;
    ct_len += len;
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, RAES_TAG_SIZE, tag)) goto enc_err;

    EVP_CIPHER_CTX_free(ctx);
    return ct_len;

enc_err:
    EVP_CIPHER_CTX_free(ctx);
    return -1;
}

// Public API: Decryption
int raes_decrypt(const uint8_t *ciphertext, size_t ct_len,
                 const uint8_t *key, const uint8_t *iv, const uint8_t *tag,
                 uint8_t *plaintext) {
    
    if (!key || !iv || !tag) return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int len, pt_len;
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv)) goto dec_err;
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, RAES_TAG_SIZE, (void*)tag)) goto dec_err;
    if (1 != EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ct_len)) goto dec_err;
    pt_len = len;
    
    // Verification happens here. If tag is wrong, this returns -1.
    if (1 != EVP_DecryptFinal_ex(ctx, plaintext + len, &len)) goto dec_err;
    
    pt_len += len;

    EVP_CIPHER_CTX_free(ctx);
    return pt_len;

dec_err:
    if (plaintext && ct_len > 0) {
        OPENSSL_cleanse(plaintext, ct_len);
    }
    EVP_CIPHER_CTX_free(ctx);
    return -1;
}
