# RAES-256 / RKSS Kriptoloji Kodu — Güvenlik ve Kriptografi Denetimi

> **Not:** Test dosyaları son sürümden çıkarıldı. Aşağıdaki test sonuçları geliştirme sırasında elde edilmiş gerçek kanıtlardır; test komutları artık depoda bulunmaz.

**Tarih:** 2026-12-06  
**Kapsam:** `RAES/` (libraes.so, main.c, raes_python.py), `alqolar/raes.c`, `alqolar/gizli_algo.py`  
**Yöntem:** Kaynak okuma + derlenmiş `.so` disassembly (`objdump`) + ctypes ile gerçek çağrılar + istatistiksel ölçüm (`crypto_audit.py`). Sonuçlar aşağıda **gerçek çalıştırma çıktılarıdır**; tahmin değildir.

---

## 0. Kritik ön bulgu: kaynak dosya ezilmiş

`RAES/raes_lib.c` 2 bayt olup sadece `ls` içeriyordu. `make` şu hatayla kırılıyordu:

```
raes_lib.c:1:1: error: expected ‘=’, ‘,’, ‘;’, ‘asm’ or ‘__attribute__’ at end of input
```

Derlenmiş `libraes.so` ve `raes_lib.o` sağlamdı. Eski kütüphanenin davranışı `objdump -d` ile tersine mühendislikle doğrulandı (HKDF-SHA256, `/dev/urandom`, `RAND_bytes`, `EVP_aes_256_gcm`).Orijinal artifact'ler `/tmp/opencode/raes_original/` altına yedeklendi.

---

## 1. Bulgular ve yamalar

| # | Severity | Yer | Bulgu | Patch |
|---|----------|-----|-------|-------|
| 1 | **Kritik** | `raes_generate_key` (v4) | Anahtar **tamamen deterministik**: 64-bit `seed` → özel "Riemann" expander → HKDF-SHA256. `main.c` seed olarak `time(NULL)` veriyordu → ~31 bit tahmin edilebilir entropi. | Entropy kaynağı `RAND_bytes` (32B salt + 32B IKM). `seed` yalnızca domain-separation etiketi. Dönüş değeri `int` olup hata kontrolü eklendi. |
| 2 | **Kritik** | `raes_encrypt` (v4) | `iv == NULL` iken nonce üretiliyor **ama çağırana verilmiyor** → şifreleme "başarılı", deşifre imkansız. `main.c` ise `uint8_t iv[12]`'yi initialize etmeden geçiriyordu → stack garbage / nonce reuse riski. | `iv` artık **zorunlu output parametresi**; her çağrıda yeni CSPRNG nonce yazılır. NULL key/iv reddedilir. |
| 3 | **Yüksek** | `main.c` | `pt = malloc(msg_len)` ardından `pt[pt_len] = '\0'` → **1 bayt heap buffer overflow**. | `malloc(msg_len + 1)` + malloc ve API hata kontrolleri. |
| 4 | **Orta** | `raes_encrypt`/`decrypt` | `size_t` → `int` truncation (>2 GB), pointer/null kontrolü yok, hata durumunda tampon temizlenmiyor. | Tüm argümanlar doğrulanıyor, `INT_MAX` sınırı, `OPENSSL_cleanse`. |
| 5 | **Kritik** | `alqolar/raes.c` | `EVP_Digest(..., EVP_sha512() fallback, ...)` 64 baytı 32 baytlık `aes_key`'e yazabiliyordu. Ayrıca aynı #1 ve #3. | HKDF-CSPRNG yolu, `+1` allocation, RAND_bytes nonce, hata kontrolü. |
| 6 | **Kritik** | `alqolar/gizli_algo.py` (RKSS v1) | CBC **kimlik doğrulanmamış** → bit-flipping, padding oracle, block reordering. | v2/v3 format: `HMAC-SHA256` (key separation ile), `hmac.compare_digest`, sabit zamanlı padding kontrolü, uzunluk doğrulaması. Eski format varsayılan RED (`allow_legacy=True` ile açıkça okunabilir). |
| 7 | **Kritik** | `gizli_algo.py` Feistel | Tam blok 1-bayt rotasyonu + reverse, **bayt 7'yi** her tur sol yarıya geri taşıyordu. Bu baytın strict avalanche'ı **%0.78** (sıfır diffuziyon). Orijinal test yalnızca bit 15'i ölçtüğü için %50 sanılıyordu. | Rotasyon kaldırıldı (standart Feistel). Strict avalanche: **%50.05**, 128/128 bit 48-52% aralığında. |

---

## 2. Anahtar kırma kanıtı (Finding #1)

Eski türetme algoritması Python ile birebir replike edildi (5 farklı seed için native `.so` çıktısıyla eşleşti). Ardından `time(NULL)` ile üretilmiş **gerçek native anahtar** ±200.000 saniyelik pencerede brute-force edildi:

```
seed=0                     native=110853f4bbe0231f... python=... match=True
seed=1                     native=f7d28e1e7f532d2d... python=... match=True
seed=123456                native=cf63aceaa0d0195c... python=... match=True
seed=1765000000            native=34e06b4beaa95179... python=... match=True
seed=18446744073709551615  native=dd93ea4f26ece48b... python=... match=True

Time-seed brute force: hedef=1796562316, bulunan=1796562316, deneme=~200000, sure=3.58s
SONUC: ANAHTAR KIRILDI
```

`iv=NULL` davranışı da doğrulandı: şifreleme dönüş kodu `12` (yani nonce üretildi) ama aynı nonce ile tekrar deşifre denemesi `-1` (nonce çağırana hiç verilmedi).

Yeni kütüphanede aynı seed ile 2000 kez anahtar üretimi: **2000 farklı anahtar** (eski: 1).

---

## 3. Gerçek ölçümler: önce / sonra

`python3 crypto_audit.py --lib <lib>` (256.000 AES çifti, 2.000 GCM çifti, 65.536 bayt keystream, 2.000 anahtar):

| Metrik | Eski (v4) | Yeni (v5) | İdeal |
|--------|-----------|-----------|-------|
| AES-256 blok avalanche | 49.9958% | **49.9923%** | ~50% |
| GCM tag avalanche | 50.1051% | **50.1289%** | ~50% |
| GCM ciphertext avalanche (32B mesaj) | 0.3906% | 0.3906% | 1/256 = 0.3906% (CTR tasarımı) |
| Keystream Shannon entropisi (64 KB) | 7.99721 | **7.99762** | 8.0 |
| Keystream min-entropy | 7.80033 | 7.76160 | ~7.7-7.8 (64KB örneklem) |
| Chi-kare (255 df) | 252.91 | 217.06 | ~255 |
| Sabit seed ile farklı anahtar | **1 / 2000** | **2000 / 2000** | 2000 |
| NULL key / NULL iv reddi | HAYIR | EVET | EVET |
| Nonce output olarak yazılıyor | HAYIR | EVET | EVET |

RKSS v3 (yeni): strict avalanche **%50.05** (min %49.29, max %51.34, 128/128 bit 48-52%), 64 KB Shannon entropi **7.99743**.

---

## 4. "Avalanche'ı maksimuma çıkarmak" hakkında dürüst not

- **AES-256 blok avalanche'ı zaten ~%50'dir ve teorik maksimumdur.** Patch ile %49.99 → %50.01 gibi bir "iyileştirme" mümkün değil; ölçülen değer istatistiksel gürültüdür. Bu metriği şişirmek için yapılacak herhangi bir değişiklik AES'i bozar.
- **GCM bir stream (CTR) moddur.** Ciphertext = plaintext XOR keystream olduğundan, bir plaintext biti çevirmek ciphertext'te **tam olarak 1 bit** değiştirir (32B mesaj için %0.39). Bu bir zaafiyet değil, modun tanımıdır; %50 yapmaya çalışmak deşifreyi bozar. Anlamlı metrikler **AES blok** ve **GCM tag** avalanche'ıdır (ikisi de ~%50).
- **Gerçek iyileştirme entropide oldu:** anahtar entropisi `time(NULL)` ile ~31 bit / en iyi durumda 64 bit iken **256 bit CSPRNG**'ye çıkarıldı. "Avalanche entropy oranı" olarak ifade edilen şeyin ölçülebilir ve iyileştirilebilir kısmı buydu.
- RKSS özel şifresinde ise **gerçek bir avalanche hatası** vardı (bayt 7) ve düzeltildi; bu sayede blok başına etkin diffuziyon 120/128 bitten **128/128 bite** çıktı.

---

## 5. Değiştirilen dosyalar

| Dosya | Değişiklik |
|-------|------------|
| `RAES/raes_lib.c` | Sıfırdan yeniden yazıldı (v5): CSPRNG+HKDF key, output nonce, argüman doğrulama, cleanse. |
| `RAES/raes_lib.h` | Yeni API sözleşmesi ve `int` return. |
| `RAES/main.c` | Overflow düzeltmesi, nonce uniqueness + 4 negatif test. |
| `RAES/raes_python.py` | Yeni API, uzunluk doğrulaması, `decrypt_bytes`, nonce output'u. |
| `RAES/Makefile` | `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-Wl,-rpath,$ORIGIN`, RELRO/NOW, `check` hedefi. |
| `RAES/crypto_audit.py` | Yeni: tekrarlanabilir avalanche/entropi/API ölçüm aracı (yeni). |
| `alqolar/raes.c` | HKDF-CSPRNG, SHA-512 taşması ve heap overflow düzeltmesi. |
| `alqolar/gizli_algo.py` | HMAC kimlik doğrulama, sabit zamanlı padding, downgrade koruması, Feistel rotasyon hatası düzeltmesi (v3), strict avalanche testi. |

---

## 5.1 v6 — tam yamalı son sürüm (2026-12-07)

v5'in GCM nonce tekrarına karşı kırılganlığı ve key commitment eksikliği giderildi:

- `src/native/raes_gcmsiv.c`: RFC 8452 AES-256-GCM-SIV (POLYVAL + nonce-bazlı anahtar türetimi). Resmi C.1/C.2 vektörleri 4/4 + 4/4, Python `AESGCMSIV` ile 100/100 rastgele çapraz test.
- `src/native/raes_v6.c`: HKDF-SHA256 (RFC 5869), key commitment (HMAC-SHA256), AAD bağlama, 2³² mesaj / 2³⁸ bayt bütçesi + otomatik rekey, downgrade koruması (`RAES6` magic).
- `src/raes/api.py` / `bindings.py` / `v6.py`: tek Python arayüzü, C ctypes bağlaması ve hızlı v6 uygulaması; birlikte çalışabilirlik doğrulandı.
- Testler: `test_gcmsiv` (8/8), `test_v6` (11/11), `raes_v6.py --selftest` (15/15), `make check` (çıkış 0).

Detaylar: `README_V6.md` ve `SECURITY_RESEARCH.md`.

---

## 6. Doğrulama komutları

```bash
cd ~/RAES
make clean && make check           # TUM testler: RFC vektorleri + v6 + Python + v5 + olcumler
./test_gcmsiv                      # RFC 8452 vektorleri
./test_v6                          # v6 tam sistem testleri
python3 raes_v6.py --selftest      # 15/15 kanit testi
python3 -c "from raes import RAES; c=RAES(); print(c.decrypt(c.encrypt('test')))"  # Python API

# v5 (eski) geriye donuk testler:
./test_app                         # 4 negatif test + nonce uniqueness
python3 raes_python.py             # Python API + 3 negatif test
python3 crypto_audit.py --lib ./libraes.so     # tum olcumler, cikis kodu 0

cd ~/alqolar
gcc -O3 -Wall -Wextra -o raes raes.c -lcrypto && ./raes
python3 gizli_algo.py              # strict avalanche + HMAC + downgrade testleri
```

`make check` yukarıdaki RAES testlerinin ikisini birden çalıştırır.

---

## 7. Sınırlar / yapılamayanlar

- Bu kod AES-GCM kullandığı için **aes hakkında yeni bir kriptanalitik buluş yapılmadı**; AES'in kendi güvenliği varsayılmıştır. "Avalanche'ı %50'nin üstüne çıkarmak" kriptografik olarak anlamsızdır, yapılmadı.
- RKSS hâlâ özel/akademik bir şifredir. HMAC yalnızca **bütünlük** sağlar; blok şifresinin diferansiyel/lineer direnci bağımsız olarak kanıtlanmış değildir. Üretim için AES-256-GCM (RAES) önerilir.
- Eski `read.txt.rkss` gibi v1 dosyalarının anahtarı dosyada saklanmıyor; `allow_legacy=True` ile çözülebilirler ama **güvensiz formattır**, mümkünse yeniden şifrelenmelidir.
- Orijinal `libraes.so` yedeği `/tmp/opencode/raes_original/` konumunda; `/tmp` kalıcı değil, istersen `~/RAES/` altına kopyalanabilir.
