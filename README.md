# 🔐 RAES-256: Riemann-AES Hybrid Encryption Library

***DİSCLAIMER*** Bu proje yalnızca **eğitimsel/deneysel** amaçlıdır. Gerçek
sistemlerde (bankacılık, askeri, tıbbi) kullanılamaz. "Tam güvenlik" iddiası
yoktur; güvenlik, varsayımlara ve kullanım sınırlarına bağlıdır.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Language: C11 + OpenSSL 3](https://img.shields.io/badge/Language-C11%20%2B%20OpenSSL%203-blue.svg)](https://www.openssl.org/)
[![Language: Python 3](https://img.shields.io/badge/Language-Python_3-green.svg)](https://www.python.org/)
[![AEAD: AES-256-GCM-SIV](https://img.shields.io/badge/AEAD-AES--256--GCM--SIV-red.svg)](https://www.rfc-editor.org/rfc/rfc8452)
[![Riemann: RKSS-256](https://img.shields.io/badge/Riemann-RKSS--256-purple.svg)](docs/README_V6.md)
[![Binaries: Linux / macOS / Windows](https://img.shields.io/badge/Binaries-Linux%20%7C%20macOS%20%7C%20Windows-orange.svg)](docs/BINARIES.md)
[![Release: v6.0.0](https://img.shields.io/badge/Release-v6.0.0-brightgreen.svg)](https://github.com/imancrypt/RAES/releases/tag/v6.0.0)

**RAES-256**, iki bağımsız AEAD sunan production düzeninde bir kripto kütüphanesidir:

| Backend | Yapı | Kısa ad |
|---|---|---|
| **v6** | RFC 8452 AES-256-GCM-SIV + HKDF-SHA256 + key commitment + AAD | `raes6_*` |
| **RAES-R** | Riemann RKSS-256-CTR + HMAC-SHA256 + key commitment + AAD | `raesr_*` |

Her iki modda da 256-bit anahtar OS CSPRNG'den gelir; kullanıcı `seed` yalnızca
HKDF etiketidir, entropi kaynağı değildir.

---

## 🌟 Əsas Xüsusiyyətlər

- **🧬 Riemann simetrisi korundu:** RKSS-256 v3 (16 tur, `s ↔ 1−s` ayna
  simetrisi, `x³ mod 257` S-box, `<<3` rotasyon). v2'deki bayt-7 hatası düzeltildi.
- **🛡️ Standart AEAD:** v6, RFC 8452 AES-256-GCM-SIV kullanır; nonce
  tekrarında AES-GCM gibi felaketle çökmez.
- **🔑 Açar törətmə:** HKDF-SHA256 (RFC 5869), rastgele 32B salt + 32B IKM.
- **🔐 Key commitment:** `HMAC(K, label)` ciphertext başında; şifre çözmeden
  önce constant-time doğrulanır (partitioning oracle'a karşı).
- **📦 AAD + bütçe:** Başlık AAD'ye bağlı; anahtar başına 2³² mesaj / 2³⁸ bayt,
  aşımda otomatik rekey.
- **⚡ Performans:** Tur anahtarları önhesaplanır, S-box LUT, PCLMULQDQ +
  Montgomery POLYVAL, 64 blokluk CTR batching, `-O3 -march=native`.
- **🧹 Yaddaş təhlükəsizliyi:** Hassas tamponlar `OPENSSL_cleanse` ile silinir.
- **🕳️ Şifreli tünel:** PSK tabanlı TCP forwarding (AES-GCM-SIV veya RKSS/HMAC).
- **📦 Tek dosyalık binary:** Her OS için ayrı çalıştırılabilir (`raes`).

---

## 🏗️ Arxitektura

```mermaid
graph LR
    A[OS CSPRNG] --> B[HKDF-SHA256]
    B --> K[256-bit anahtar + MAC/commit]
    K --> V6[AES-256-GCM-SIV / RFC 8452]
    K --> RK[RKSS-256-CTR v3]
    RK --> HMAC[HMAC-SHA256]
    V6 --> C1[RAES6 blob]
    HMAC --> C2[RAESR blob]
    C1 --> CLI[raes CLI / tek dosya binary]
    C2 --> CLI
    CLI --> TUN[raes-tunnel]
```

Production düzeni:

```
.github/workflows/ci.yml       → make + Python import smoke
.github/workflows/binaries.yml → Linux / macOS / Windows binary'leri
include/raes/                  → public C header'lar
src/native/                    → C kaynakları
src/raes/                      → Python paketi (api / bindings / constants / v6 / riemann_py)
src/raes_tunnel/               → şifreli TCP tüneli
src/raes_cli.py                → birleşik CLI giriş noktası
lib/, build/, dist/            → derleme çıktısı, git'e girmez
docs/                          → güvenlik/kanıt + TEST_VECTORS + TUNNEL + BINARIES
```

Bağlantı zinciri:
`Makefile` → `src/native/*.c + include/raes/*.h` → `lib/*.so` →
`src/raes/bindings.py` → `src/raes/api.py` → `src/raes_cli.py` → `dist/raes`.

C kütüphanesi olmayan platformlarda `bindings.py` tembel yükleme yapar ve
`src/raes/riemann_py.py` (saf Python RKSS) devreye girer.

---

## 🚀 Quraşdırma və İstifadə

### Tələblər

- **Binary kullanacaksan:** sadece indirip çalıştır (aşağıda)
- **Kaynaktan:** GCC 9+, OpenSSL 3 başlıkları (`libssl-dev`), Python 3.10+,
  `make`, `cryptography>=43`
- **Binary üreteceksen:** ek olarak `pyinstaller`

### 1. Tek dosyalık binary (önerilen hızlı başlangıç)

**Tek bir dosya üç OS'te native çalışmaz.** Her platform için ayrı binary vardır:

| Platform | Dosya |
|---|---|
| Linux | `raes-linux-amd64` |
| macOS | `raes-macos-arm64` |
| Windows | `raes-windows-amd64.exe` |

Bunlar `.github/workflows/binaries.yml` ile her runner'da üretilir; bir `v*`
tag'i push edince Release/artifact olarak gelir. Ayrıntı: [docs/BINARIES.md](docs/BINARIES.md).

Şu depoda Linux binary'si hazır:

```bash
./dist/raes --help
./dist/raes keygen --out pskey.txt
K=$(cat pskey.txt)
./dist/raes encrypt --text "Salam Dünya!" --key "$K" --backend riemann
./dist/raes decrypt --blob <hex> --key "$K" --backend riemann
```

Linux binary'si C `.so` dosyalarını kendi içine paketler; `lib/` silinse de
çalışır. Windows/macOS binary'lerinde C kütüphanesi yoktur: `riemann` saf
Python yedeğine düşer (~40x yavaş), `v6` yine `cryptography` kullanır.

Binary ile tünel:

```bash
./dist/raes server  --listen 0.0.0.0:8443 --target 127.0.0.1:8080 --key pskey.txt
./dist/raes client  --listen 127.0.0.1:9000 --server SUNUCU_IP:8443 --key pskey.txt
```

### 2. Kaynaktan / Python paketi

```bash
python3 -m pip install -r requirements.txt
make                       # lib/libraes_v6.so + lib/libraesr.so
make install-dev           # pip install -e . → raes + raes-tunnel komutları
```

Package kurulu değilse `PYTHONPATH=src` kullanılabilir. C kütüphaneleri
`RAES_LIB_DIR` ortam değişkeniyle de gösterilebilir.

### 3. Python API

```python
from raes import RAES

c = RAES()                       # varsayılan: Riemann (RAES-R)
blob = c.encrypt("Salam Dünya!", "metadata")
print(c.decrypt(blob, "metadata"))

v6 = RAES(backend="v6")          # RFC 8452 AES-GCM-SIV
b2 = v6.encrypt(b"mesaj", b"aad")
print(v6.decrypt(b2, b"aad"))
```

Context durumludur: gönderen ve alıcı **aynı sırayla** `encrypt`/`decrypt`
çağırmalıdır (rekey senkronu için).

`c.implementation` hangi yolun kullanıldığını gösterir:
`C/libraesr`, `C/libraes_v6`, `pure-Python/RKSS-256` veya
`cryptography/AESGCMSIV`.

### 4. C API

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
```

```bash
gcc app.c -Iinclude -Llib -lraes_v6 -lcrypto -Wl,-rpath,'$ORIGIN/lib' -o app
```

RAES-R için `raes/raes_riemann.h`, `raesr_*` API'si ve `-lraesr` kullanılır.

### 5. Tünel (Python kurulumuyla)

```bash
raes-tunnel keygen --out pskey.txt
raes-tunnel server --listen 0.0.0.0:8443 --target 127.0.0.1:8080 --key pskey.txt
raes-tunnel client --listen 127.0.0.1:9000 --server SUNUCU_IP:8443 --key pskey.txt
```

PSK tabanlı TCP tünelidir (TUN/VPN değildir): [docs/TUNNEL.md](docs/TUNNEL.md).

---

## 🧪 Test və ölçümlər

Test dosyaları production deposundan kaldırıldı. Gerçek ölçümler
`docs/SECURITY_RESEARCH.md`, `docs/RAES_R_PROOF.md` ve
`docs/TEST_VECTORS.md` içinde saklanır (RFC 8452 vektörleri, 100/100 çapraz
doğrulama, SAC/BIC/diferansiyel/lineer/entropi, ASan/UBSan fuzz).

Binary doğrulaması: şifreleme/deşifreleme iki backend'de geçti, `lib/` silinince
binary çalışmaya devam etti, binary ile tünel üzerinden HTTP **200** döndü.

---

## ⚠️ Təhlükəsizlik Qeydləri

- **Tam güvenlik kanıtı yoktur.** v6, RFC 8452 + Bellare–Namprempre
  encrypt-then-MAC indirgemesiyle koşullu güvenlidir.
- **RKSS-256** için bağımsız kriptanalitik kanıt yoktur; HMAC bütünlük sağlar,
  blok şifresinin PRP olduğu varsayılır.
- Yan kanal ve NIST SP 800-90B değerlendirmesi yapılmadı.
- Aynı `Key + Nonce` çiftini tekrar kullanmayın.
- Tünel **PSK only** → forward secrecy yok; gerçek sistemlerde WireGuard/TLS 1.3 kullanın.
- v4/v5 formatlarıyla uyumluluk yoktur.

---

## 📎 Depo dosyaları

- [SECURITY.md](SECURITY.md) — güvenlik modeli, desteklenen sürüm, açık bildirme
- [CHANGELOG.md](CHANGELOG.md) — sürüm geçmişi
- [CONTRIBUTING.md](CONTRIBUTING.md) — katkı kuralları
- [docs/BINARIES.md](docs/BINARIES.md) — çoklu-OS binary üretimi ve sınırlar
- [docs/TUNNEL.md](docs/TUNNEL.md) — tünel protokolü
- [docs/TEST_VECTORS.md](docs/TEST_VECTORS.md) — bilinen doğru değerler
- [.github/workflows/ci.yml](.github/workflows/ci.yml) — derleme CI'ı
- [.github/workflows/binaries.yml](.github/workflows/binaries.yml) — platform binary'leri

---

## 📜 Lisenziya

MIT — bkz. [LICENSE](LICENSE).

---

⭐ [GitHub: imancrypt/RAES](https://github.com/imancrypt/RAES)

*Made with ❤️ and Mathematics.*
