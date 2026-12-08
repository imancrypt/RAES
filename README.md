# 🔐 RAES-256: Riemann-AES Hybrid Encryption Library

***DİSCLAIMER*** Bu proje yalnızca **eğitimsel/deneysel** amaçlıdır. Gerçek
sistemlerde (bankacılık, askeri, tıbbi) kullanılamaz. "Tam güvenlik" iddiası
yoktur; güvenlik, varsayımlara ve kullanım sınırlarına bağlıdır.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Language: C11 + OpenSSL 3](https://img.shields.io/badge/Language-C11%20%2B%20OpenSSL%203-blue.svg)](https://www.openssl.org/)
[![Language: Python 3](https://img.shields.io/badge/Language-Python_3-green.svg)](https://www.python.org/)
[![AEAD: AES-256-GCM-SIV](https://img.shields.io/badge/AEAD-AES--256--GCM--SIV-red.svg)](https://www.rfc-editor.org/rfc/rfc8452)
[![Riemann: RKSS-256](https://img.shields.io/badge/Riemann-RKSS--256-purple.svg)](docs/README_V6.md)

**RAES-256**, iki bağımsız AEAD sunan production düzeninde bir kripto kütüphanesidir:

| Backend | Yapı | Kısa ad |
|---|---|---|
| **v6** | RFC 8452 AES-256-GCM-SIV + HKDF-SHA256 + key commitment + AAD | `raes6_*` |
| **RAES-R** | Riemann RKSS-256-CTR + HMAC-SHA256 + key commitment + AAD | `raesr_*` |

Her iki modda da 256-bit anahtar OS CSPRNG'den (`RAND_bytes`) gelir;
kullanıcı `seed` yalnızca HKDF etiketidir, entropi kaynağı değildir.

---

## 🌟 Əsas Xüsusiyyətlər

- **🧬 Riemann simetrisi korundu:** RKSS-256 v3 blok şifresi (16 tur,
  `s ↔ 1−s` ayna simetrisi, `x³ mod 257` S-box, `<<3` rotasyon). v2'deki
  bayt-7 diffuziyon hatası düzeltildi.
- **🛡️ Standart AEAD:** v6, RFC 8452 AES-256-GCM-SIV kullanır; nonce
  tekrarında AES-GCM gibi felaketle çökmez.
- **🔑 Açar törətmə:** HKDF-SHA256 (RFC 5869), rastgele 32B salt + 32B IKM.
- **🔐 Key commitment:** `HMAC(K, label)` ciphertext başında; şifre çözmeden
  önce constant-time doğrulanır (partitioning oracle'a karşı).
- **📦 AAD + bütçe:** Başlık (magic/commit/nonce) AAD'ye bağlı; anahtar başına
  2³² mesaj / 2³⁸ bayt, aşımda otomatik rekey.
- **⚡ Performans:** Tur anahtarları önhesaplanır, S-box LUT, PCLMULQDQ +
  Montgomery POLYVAL, 64 blokluk CTR batching, `-O3 -march=native`.
- **🧹 Yaddaş təhlükəsizliyi:** Hassas tamponlar `OPENSSL_cleanse` ile silinir.
- **🐍 Python paketi:** `pip install -e .` veya `PYTHONPATH=src` ile kullanılır.

---

## 🏗️ Arxitektura

```mermaid
graph LR
    A[OS CSPRNG / RAND_bytes] --> B[HKDF-SHA256]
    B --> K[256-bit anahtar + MAC/commit anahtarları]
    K --> V6[AES-256-GCM-SIV\nRFC 8452]
    K --> RK[RKSS-256-CTR v3]
    RK --> HMAC[HMAC-SHA256 encrypt-then-MAC]
    V6 --> C1[RAES6 blob]
    HMAC --> C2[RAESR blob]
```

Production düzeni:

```
include/raes/   → public C header'lar
src/native/     → C kaynakları
src/raes/       → Python paketi (api / bindings / constants / v6)
lib/            → make çıktısı (.so), git'e girmez
build/          → make çıktısı (.o), git'e girmez
docs/           → güvenlik ve kanıt dokümanları
```

Bağlantı: `Makefile` → `src/native/*.c + include/raes/*.h` → `lib/*.so` →
`src/raes/bindings.py` → `src/raes/api.py` → kullanıcı.

---

## 🚀 Quraşdırma və İstifadə

### Tələblər

- GCC 9+ (C11 + OpenSSL 3 başlıkları)
- OpenSSL development (`libssl-dev`)
- Python 3.10+
- `make`, `cryptography>=43`

### 1. Derleme

```bash
python3 -m pip install -r requirements.txt
make                       # lib/libraes_v6.so + lib/libraesr.so
make install-dev           # opsiyonel: pip install -e .
```

Package kurulu değilse `PYTHONPATH=src` kullanılabilir. C kütüphaneleri
`RAES_LIB_DIR` ortam değişkeniyle de gösterilebilir.

### 2. Python istifadəsi

```python
from raes import RAES

c = RAES()                       # varsayılan: Riemann (RAES-R), C/ctypes
blob = c.encrypt("Salam Dünya!", "metadata")
print(c.decrypt(blob, "metadata"))

v6 = RAES(backend="v6")          # RFC 8452 AES-GCM-SIV
b2 = v6.encrypt(b"mesaj", b"aad")
print(v6.decrypt(b2, b"aad"))
```

Context durumludur: gönderen ve alıcı **aynı sırayla** `encrypt`/`decrypt`
çağırmalıdır (rekey senkronu için).

### 3. C istifadəsi

```c
#include <stdint.h>
#include "raes/raes_v6.h"     /* -Iinclude */

uint8_t key[32], out[128];
size_t n = 0;
RAES6_CTX ctx;

raes6_generate_key(0, key);
raes6_ctx_init(&ctx, key);
raes6_ctx_encrypt(&ctx, (const uint8_t *)"Salam Dünya!", 12,
                  NULL, 0, out, &n);
/* raes6_ctx_decrypt(...) ile doğrulanarak çözülür */
```

Kompilyasiya:

```bash
gcc app.c -Iinclude -Llib -lraes_v6 -lcrypto -Wl,-rpath,'$ORIGIN/lib' -o app
```

RAES-R için `raes/raes_riemann.h`, `raesr_*` API'si ve `-lraesr` kullanılır.

---

## 🧪 Test və ölçümlər

Test dosyaları production deposundan kaldırıldı. Geliştirme sırasında elde
edilen gerçek ölçümler `docs/SECURITY_RESEARCH.md` ve `docs/RAES_R_PROOF.md`
içinde saklanır (RFC 8452 vektörleri, 100/100 çapraz doğrulama, SAC/BIC/
diferansiyel/lineer/entropi sonuçları, ASan/UBSan fuzz).

---

## ⚠️ Təhlükəsizlik Qeydləri

- **Tam güvenlik kanıtı yoktur.** v6, yayınlanmış RFC 8452 ve
  Bellare–Namprempre encrypt-then-MAC indirgemesiyle koşullu güvenlidir.
- **RKSS-256** için bağımsız kriptanalitik güvenlik kanıtı yoktur; HMAC
  bütünlük sağlar ama blok şifresinin PRP olduğu varsayılır.
- Yan kanal (dudect/ctgrind) ve NIST SP 800-90B entropi değerlendirmesi
  yapılmadı.
- Aynı `Key + Nonce` çiftini tekrar kullanmayın.
- v4/v5 formatlarıyla uyumluluk yoktur; eski veri yeniden şifrelenmelidir.

---

## 📜 Lisenziya

MIT — bkz. [LICENSE](LICENSE).

---

⭐ [GitHub: imancrypt/RAES](https://github.com/imancrypt/RAES)

*Made with ❤️ and Mathematics.*
