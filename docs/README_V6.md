# RAES v6 — teknik özellikler

**Sürüm:** 6.0 (son sürüm)  
**Kapsam:** `libraes_v6.so` (AES-256-GCM-SIV) ve `libraesr.so` (Riemann RKSS-256 AEAD).

## 1. Katmanlar

| Katman | v6 | RAES-R |
|---|---|---|
| Anahtar | OS CSPRNG + HKDF-SHA256 (RFC 5869) | OS CSPRNG + HKDF-SHA256 |
| AEAD | AES-256-GCM-SIV (RFC 8452, IANA 31) | RKSS-256-CTR + HMAC-SHA256 |
| Nonce | rastgele 96-bit, her mesajda yeni | rastgele 96-bit, her mesajda yeni |
| Kimlik doğrulama | GCM-SIV tag (128-bit) | HMAC-SHA256 (256-bit) |
| Key commitment | HMAC-SHA256(K,"RAES-v6-commit") | HMAC-SHA256(K,"RAES-R-commit") |
| AAD | başlık magic/commit/nonce AAD'ye bağlı | aynı |
| Bütçe | 2³² mesaj / 2³⁸ bayt, otomatik rekey | aynı |

## 2. Wire format

```
v6 : "RAES6"(5) || commit(32) || nonce(12) || ct(pt_len+16)     overhead 65 B
R  : "RAESR"(5) || commit(32) || nonce(12) || ct(pt_len) || HMAC(32)  overhead 81 B
```

Commitment, şifre çözmeden ve açıklama yapılmadan önce constant-time
karşılaştırılır. Bilinmeyen magic reddedilir (downgrade koruması).

## 3. Python API

```python
from raes import RAES

c = RAES()                    # Riemann, C/ctypes (~40x hızlı)
blob = c.encrypt(b"mesaj", b"aad")
pt = c.decrypt(blob, b"aad")

v6 = RAES(backend="v6")       # cryptography AESGCMSIV (~200 MB/s)
b2 = v6.encrypt(b"mesaj", b"aad")
p2 = v6.decrypt(b2, b"aad")
```

Doğrudan C bağlaması:

```python
from raes_ctypes import RAES6, RAESR
r = RAES6()                   # veya RAESR()
b = r.encrypt(b"mesaj", b"aad")
print(r.decrypt(b, b"aad"))
```

## 4. C API

```c
#include "raes_v6.h"       /* raes6_* */
#include "raes_riemann.h"  /* raesr_* */

int  raes6_generate_key(uint64_t label, uint8_t out[32]);
int  raes6_ctx_init(RAES6_CTX *ctx, const uint8_t key[32]);
int  raes6_ctx_encrypt(RAES6_CTX*, const uint8_t *pt, size_t pt_len,
                       const uint8_t *aad, size_t aad_len,
                       uint8_t *out, size_t *out_len);   /* out >= pt_len+65 */
int  raes6_ctx_decrypt(RAES6_CTX*, const uint8_t *blob, size_t blob_len,
                       const uint8_t *aad, size_t aad_len,
                       uint8_t *pt, size_t *pt_len);
void raes6_ctx_free(RAES6_CTX*);
```

RAES-R için aynı imzalar `raesr_` önekiyle ve `RAESR_CTX` ile kullanılır.

## 5. Optimizasyon

- Tur anahtarları (16 × SHA-512) context'te bir kez önhesaplanır.
- RKSS S-box 256 baytlık LUT; MAC/commit değerleri önhesaplanır.
- POLYVAL: PCLMULQDQ + Montgomery indirgemesi (128 adımlı döngü kalktı).
- CTR: 64 counter bloğu tek EVP çağrısında.
- `-O3 -march=native -funroll-loops`, RELRO/NOW, stack protector.
- Inline assembly yazılmadı; OpenSSL/cryptography donanım AES/SHA asm'ini
  zaten kullanıyor, darboğaz instruction değil algoritmik tekrarlardı.

Ölçülen çıktı: RKSS C 16 KB 0.81 → ~23 MB/s; Python→C Riemann ~3 MB/s;
Python v6 ~200 MB/s.

## 6. Güvenlik sınırları

- "Tam güvenlik" kanıtı yoktur. v6, RFC 8452 + Bellare–Namprempre
  encrypt-then-MAC indirgemesiyle koşullu olarak güvenlidir.
- RAES-R'ın güvenliği, HMAC + "RKSS iyi bir PRP'dir" varsayımına dayanır;
  bu öncül kanıtlanmamıştır (bkz. `RAES_R_PROOF.md`).
- Yan kanal (dudect/ctgrind) ve NIST SP 800-90B değerlendirmesi yapılmadı.
- v4/v5 formatlarıyla uyumluluk yok; eski veri yeniden şifrelenmelidir.

Kanıt geçmişi ve alıntılar: `SECURITY_RESEARCH.md`, `SECURITY_AUDIT.md`,
`RAES_R_PROOF.md`.
