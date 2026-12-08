#include "raes/raes_gcmsiv.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <immintrin.h>   /* PCLMULQDQ: donanım carry-less çarpımı */

#include <openssl/crypto.h>
#include <openssl/evp.h>

/* RFC 8452 Section 3: x^128 + x^127 + x^126 + x^121 + 1.
 * F = ((1<<128) | 0xC2000000000000000000000000000001) mod 2^128. */
#define POLY_LOW_HI 0xC200000000000000ULL
#define POLY_LOW_LO 0x0000000000000001ULL
/* RFC 8452 Section 7: x^-128 = x^127 + x^124 + x^121 + x^114 + 1. */
#define XINV_HI 0x9204000000000000ULL
#define XINV_LO 0x0000000000000001ULL

__extension__ typedef unsigned __int128 u128;

static u128 load_block(const uint8_t b[16])
{
    u128 v = 0;
    for (int j = 0; j < 16; ++j)
        v |= (u128)b[j] << (8u * (unsigned)j);
    return v;
}

static void store_block(uint8_t out[16], u128 v)
{
    for (int j = 0; j < 16; ++j)
        out[j] = (uint8_t)(v >> (8u * (unsigned)j));
}

/* Referans (skalar) çarpma: 128 adım. PCLMUL yoksa fallback olarak kalır. */
static u128 gf_mul_scalar(u128 a, u128 b)
{
    const u128 poly = ((u128)POLY_LOW_HI << 64) | (u128)POLY_LOW_LO;
    u128 z = 0, v = b;
    for (int i = 0; i < 128; ++i) {
        if ((a >> i) & 1u)
            z ^= v;
        uint64_t hi = (uint64_t)(v >> 64);
        v <<= 1;
        if ((hi >> 63) & 1u)
            v ^= poly;
    }
    return z;
}

#ifdef __PCLMUL__
/* Donanım carry-less çarpımı + Montgomery indirgemesi.
 * f_low = x^127+x^126+x^121+1 = 0xC200..0001 ve f_low^-1 mod x^128 = f_low
 * (kendini tersler). Bu yüzden tek bir PCLMUL dizisiyle a*b*x^-128 elde edilir.
 * Bu alan için x^256 ≡ 1 olduğundan polyval_dot = M(M(a,b), x^-128) doğru kalır. */
static inline void clmul_full(__m128i a, __m128i b, __m128i *lo, __m128i *hi)
{
    __m128i c0 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i c1 = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i mid = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x01),
                                _mm_clmulepi64_si128(a, b, 0x10));
    *lo = _mm_xor_si128(c0, _mm_slli_si128(mid, 8));
    *hi = _mm_xor_si128(c1, _mm_srli_si128(mid, 8));
}

static inline u128 gf_mul_clmul(u128 a, u128 b)
{
    __m128i A = _mm_loadu_si128((const __m128i *)&a);
    __m128i B = _mm_loadu_si128((const __m128i *)&b);
    __m128i tlo, thi, mlo, mhi;
    const __m128i FINV = _mm_set_epi64x((long long)0xC200000000000000ULL,
                                        (long long)0x0000000000000001ULL);
    clmul_full(A, B, &tlo, &thi);
    __m128i m;
    clmul_full(tlo, FINV, &m, &mhi);       /* m = t_low * f^-1 mod x^128 */
    (void)mlo;
    clmul_full(m, FINV, &mlo, &mhi);       /* f = f_inv bu alanda */
    __m128i res = _mm_xor_si128(_mm_xor_si128(thi, mhi), m);
    u128 out;
    _mm_storeu_si128((__m128i *)&out, res);
    return out;
}
#define GF_MUL gf_mul_clmul
#else
#define GF_MUL gf_mul_scalar
#endif

static u128 polyval_dot(u128 a, u128 b)
{
#ifdef __PCLMUL__
    /* Montgomery GF_MUL(a,b) = a*b*x^-128 = dot(a,b) doğrudan. */
    return GF_MUL(a, b);
#else
    /* Skalar yol düz çarpma olduğu için x^-128 ile ayrıca çarpılır. */
    const u128 xinv = ((u128)XINV_HI << 64) | (u128)XINV_LO;
    return GF_MUL(GF_MUL(a, b), xinv);
#endif
}

static u128 polyval_update(u128 s, u128 h, const uint8_t *data, size_t len)
{
    while (len >= 16) {
        s = polyval_dot(s ^ load_block(data), h);
        data += 16;
        len -= 16;
    }
    if (len != 0) {
        uint8_t buf[16] = {0};
        memcpy(buf, data, len);
        s = polyval_dot(s ^ load_block(buf), h);
    }
    return s;
}

static void put_le64(uint8_t out[8], uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        out[i] = (uint8_t)(v >> (8u * (unsigned)i));
}

static int ecb_transform(EVP_CIPHER_CTX *ctx, const uint8_t *in,
                         size_t nblocks, uint8_t *out)
{
    int len = 0;
    if (nblocks == 0)
        return 1;
    if (nblocks > (size_t)(INT_MAX / 16))
        return 0;
    if (EVP_EncryptUpdate(ctx, out, &len, in, (int)(nblocks * 16)) != 1)
        return 0;
    return len == (int)(nblocks * 16);
}

static int derive_keys(EVP_CIPHER_CTX *ctx, const uint8_t nonce[12],
                       uint8_t auth_key[16], uint8_t enc_key[32])
{
    uint8_t blocks[6 * 16];
    uint8_t out[6 * 16];

    for (int c = 0; c < 6; ++c) {
        uint8_t *b = blocks + c * 16;
        memset(b, 0, 16);
        b[0] = (uint8_t)c; /* 32-bit little-endian counter */
        memcpy(b + 4, nonce, 12);
    }
    if (!ecb_transform(ctx, blocks, 6, out))
        return 0;

    /* Her bloktan ilk 8 bayt kullanilir (RFC 8452 Section 4). */
    for (int i = 0; i < 2; ++i)
        memcpy(auth_key + i * 8, out + i * 16, 8);
    for (int i = 0; i < 4; ++i)
        memcpy(enc_key + i * 8, out + (i + 2) * 16, 8);
    memset(blocks, 0, sizeof(blocks));
    memset(out, 0, sizeof(out));
    return 1;
}

static int compute_tag(EVP_CIPHER_CTX *ctx,
                       const uint8_t nonce[12], u128 s, uint8_t tag[16])
{
    uint8_t input[16];
    store_block(input, s);
    for (int i = 0; i < 12; ++i)
        input[i] ^= nonce[i];
    input[15] &= 0x7Fu;
    return ecb_transform(ctx, input, 1, tag);
}

static void ctr_crypt(EVP_CIPHER_CTX *ctx, const uint8_t tag[16],
                      const uint8_t *in, uint8_t *out, size_t len)
{
    /* 64 counter bloğunu tek EVP çağrısında işle: blok başına ctx overhead kalkar. */
    uint8_t counters[64 * 16], streams[64 * 16];
    uint32_t counter = 0;
    uint8_t base[16];

    memcpy(base, tag, 16);
    base[15] |= 0x80u;
    /* RFC 8452: ilk counter bloğu tag'in ta kendisidir; sayaç bu 32 bit'ten başlar. */
    counter = 0;
    for (int i = 0; i < 4; ++i)
        counter |= (uint32_t)base[i] << (8u * (unsigned)i);
    while (len != 0) {
        size_t nblocks = (len + 15u) / 16u;
        if (nblocks > 64)
            nblocks = 64;
        for (size_t b = 0; b < nblocks; ++b) {
            uint8_t *blk = counters + b * 16;
            uint32_t c = counter + (uint32_t)b;
            memcpy(blk, base, 16);
            for (int i = 0; i < 4; ++i)
                blk[i] = (uint8_t)(c >> (8u * (unsigned)i));
        }
        if (!ecb_transform(ctx, counters, nblocks, streams)) {
            OPENSSL_cleanse(out, len);
            goto done;
        }
        for (size_t b = 0; b < nblocks; ++b) {
            size_t todo = len < 16 ? len : 16;
            const uint8_t *ks = streams + b * 16;
            for (size_t i = 0; i < todo; ++i)
                out[i] = (uint8_t)(in[i] ^ ks[i]);
            in += todo;
            out += todo;
            len -= todo;
        }
        counter += (uint32_t)nblocks; /* 2^32'de sarar (RFC 8452) */
    }
done:
    OPENSSL_cleanse(counters, sizeof(counters));
    OPENSSL_cleanse(streams, sizeof(streams));
    OPENSSL_cleanse(base, sizeof(base));
}

static EVP_CIPHER_CTX *new_ecb_ctx(const uint8_t *key, size_t key_len)
{
    const EVP_CIPHER *cipher = key_len == 16 ? EVP_aes_128_ecb() : EVP_aes_256_ecb();
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return NULL;
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

int raes_gcmsiv_encrypt(const uint8_t *key, size_t key_len,
                        const uint8_t nonce[12],
                        const uint8_t *plaintext, size_t pt_len,
                        const uint8_t *aad, size_t aad_len,
                        uint8_t *ciphertext)
{
    EVP_CIPHER_CTX *ctx = NULL, *msg_ctx = NULL;
    uint8_t auth_key[16], enc_key[32], tag[16], length_block[16];
    u128 h, s;
    int ok = 0;

    if ((key_len != 16 && key_len != 32) || nonce == NULL || key == NULL ||
        ciphertext == NULL || pt_len > ((size_t)1 << 36) ||
        aad_len > ((size_t)1 << 36))
        return -1;
    if ((pt_len != 0 && plaintext == NULL) || (aad_len != 0 && aad == NULL))
        return -1;

    ctx = new_ecb_ctx(key, key_len);
    if (ctx == NULL)
        goto done;
    if (!derive_keys(ctx, nonce, auth_key, enc_key))
        goto done;
    msg_ctx = new_ecb_ctx(enc_key, key_len);
    if (msg_ctx == NULL)
        goto done;

    h = load_block(auth_key);
    s = 0;
    s = polyval_update(s, h, aad, aad_len);
    s = polyval_update(s, h, plaintext, pt_len);
    put_le64(length_block, (uint64_t)aad_len * 8u);
    put_le64(length_block + 8, (uint64_t)pt_len * 8u);
    s = polyval_dot(s ^ load_block(length_block), h);

    if (!compute_tag(msg_ctx, nonce, s, tag))
        goto done;
    ctr_crypt(msg_ctx, tag, plaintext, ciphertext, pt_len);
    memcpy(ciphertext + pt_len, tag, 16);
    ok = 1;

done:
    if (msg_ctx != NULL)
        EVP_CIPHER_CTX_free(msg_ctx);
    if (ctx != NULL)
        EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(auth_key, sizeof(auth_key));
    OPENSSL_cleanse(enc_key, sizeof(enc_key));
    OPENSSL_cleanse(tag, sizeof(tag));
    if (!ok && pt_len != 0)
        OPENSSL_cleanse(ciphertext, pt_len);
    return ok ? (int)pt_len + 16 : -1;
}

int raes_gcmsiv_decrypt(const uint8_t *key, size_t key_len,
                        const uint8_t nonce[12],
                        const uint8_t *ciphertext, size_t ct_len,
                        const uint8_t *aad, size_t aad_len,
                        uint8_t *plaintext)
{
    EVP_CIPHER_CTX *ctx = NULL, *msg_ctx = NULL;
    uint8_t auth_key[16], enc_key[32], tag[16], expected[16], length_block[16];
    u128 h, s;
    size_t pt_len;
    int ok = 0;

    if ((key_len != 16 && key_len != 32) || nonce == NULL || key == NULL ||
        ciphertext == NULL || plaintext == NULL || ct_len < 16 ||
        ct_len > (((size_t)1 << 36) + 16) || aad_len > ((size_t)1 << 36))
        return -1;
    if (aad_len != 0 && aad == NULL)
        return -1;
    pt_len = ct_len - 16;

    ctx = new_ecb_ctx(key, key_len);
    if (ctx == NULL)
        goto done;
    if (!derive_keys(ctx, nonce, auth_key, enc_key))
        goto done;
    msg_ctx = new_ecb_ctx(enc_key, key_len);
    if (msg_ctx == NULL)
        goto done;

    memcpy(tag, ciphertext + pt_len, 16);
    ctr_crypt(msg_ctx, tag, ciphertext, plaintext, pt_len);

    h = load_block(auth_key);
    s = 0;
    s = polyval_update(s, h, aad, aad_len);
    s = polyval_update(s, h, plaintext, pt_len);
    put_le64(length_block, (uint64_t)aad_len * 8u);
    put_le64(length_block + 8, (uint64_t)pt_len * 8u);
    s = polyval_dot(s ^ load_block(length_block), h);

    if (!compute_tag(msg_ctx, nonce, s, expected))
        goto done;
    /* constant-time tag karsilastirmasi; plaintext dogrulanmadan cikmaz */
    if (CRYPTO_memcmp(tag, expected, 16) != 0)
        goto done;
    ok = 1;

done:
    if (msg_ctx != NULL)
        EVP_CIPHER_CTX_free(msg_ctx);
    if (ctx != NULL)
        EVP_CIPHER_CTX_free(ctx);
    if (!ok)
        OPENSSL_cleanse(plaintext, pt_len);
    OPENSSL_cleanse(auth_key, sizeof(auth_key));
    OPENSSL_cleanse(enc_key, sizeof(enc_key));
    OPENSSL_cleanse(expected, sizeof(expected));
    return ok ? (int)pt_len : -1;
}
