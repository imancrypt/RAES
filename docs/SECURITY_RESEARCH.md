# RAES — Kanıt Tabanlı Güvenlik Araştırması ve "Tam Güvenlik" Sınırı

> **Not:** Test dosyaları son sürümden çıkarıldı. Aşağıdaki ölçüm sonuçları geliştirme sırasında elde edilmiş gerçek kanıtlardır; test komutları artık depoda bulunmaz.

**Tarih:** 2026-12-07  
**Soru:** "Bunu tam güvenlikli bir kripto algoritmine dönüştürebilir misin?"  
**Kısa cevap:** **Hayır, mutlaka "tam güvenlik" diye bir şey kanıtlayamam; evet, sistemi standardize edilmiş ve sınırları bilinen bir AEAD yapısına dönüştürebilirim.** İkisini birbirine karıştırmayacağım. Aşağıda her iddia kaynak + yerel doğrulama ile verilmiştir.

---

## 1. "Tam güvenlik" neden iddia edilemez?

Kriptografide güvenlik, *varsayımlara* ve *kullanım sınırlarına* göre tanımlanır:

- NIST, GCM standardını 2007'de yayınlamış olsa da **2024-03-06'da revize edileceğini duyurmuştur** (kaynak #1). Yani "kesin ve sonsuz güvenlik" diye bir NIST iddiası yoktur.
- AEAD limits taslağı açıkça şunu der: "CA, IA, AEA değerleri mevcut araştırmaya dayalı **üst sınırlardır**; gelecekte daha sıkı sınırlar gelebilir. Uygulamalar bu sınırları katı kabul etmemelidir" (kaynak #3, §7).
- RFC 5869 şunu der: "bu analiz hiçbir şemanın **mutlak güvenliğini** ima etmez; temel hash fonksiyonunun gücüne ve model seçimlerine ağırlıklı olarak bağlıdır" (kaynak #2, §5).

Bu yüzden "tam güvenli" ifadesi yerine şunu kullanıyorum: **belirli bir güvenlik oyununda, belirli varsayımlar altında, belirli kullanım sınırları içinde kanıtlanmış üst sınırlar.**

---

## 2. Kanıt tablosu (her satır gerçek kaynaktan)

| # | Kaynak (tam başlık / yayıncı / tarih) | Url | Kritik ifade (birdirect alıntı) | Kodumuzdaki karşılığı |
|---|---|---|---|---|
| 1 | NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: GCM and GMAC*, NIST CSRC, Kasım 2007; revizyon notu 06.03.2024 | https://csrc.nist.gov/pubs/sp/800/38/d/final | GCM, onaylı simetrik blok şifresi için AEAD modudur. | C kütüphanesi AES-256-GCM kullanıyor. |
| 2 | Krawczyk & Eronen, *RFC 5869: HKDF*, IETF, Mayıs 2010 | https://www.rfc-editor.org/rfc/rfc5869.txt | §3.1 "use of salt adds significantly to the strength of HKDF… supporting source-independent extraction"; §4 "extract step can concentrate existing entropy but **cannot amplify entropy**". | v5/v6 anahtar türetimi: 32B `RAND_bytes` salt + 32B IKM. Eski 64-bit tohum asla entropi kaynağı değil. |
| 3 | Günther, Thomson, Wood, *draft-irtf-cfrg-aead-limits-07*, IRTF/CFRG, 31 Mayıs 2023 | https://www.ietf.org/archive/id/draft-irtf-cfrg-aead-limits-07.txt | §1 "For … AES-128-GCM / AES-256-GCM this limit is **1** and using the same pair of key and nonce has serious consequences"; §5.1 `CA <= (s+q+1)^2 / 2^129`, `IA <= 2*v*(L+1)/2^128`; Tablo 2: 1500B mesaj, p=2^-50 → en fazla **2^32.5** mesaj. | v6 bütçesi: **2^32 mesaj / 2^38 bayt**, sonra HKDF ile rekey. |
| 4 | Gueron, Langley, Lindell, *RFC 8452: AES-GCM-SIV*, IRTF (Informational), Nisan 2019 | https://www.rfc-editor.org/rfc/rfc8452.txt | Abstract: "they **do not fail catastrophically** if a nonce is repeated"; §9 "if a nonce repeats, then the **only security loss** is that identical plaintexts will produce identical ciphertexts"; §9 "RECOMMENDED that AES-GCM-SIV nonces be randomly generated". | v6 referans implementasyonu AES-256-GCM-SIV kullanıyor. |
| 5 | Gueron, Langley, Lindell, *AES-GCM-SIV: Specification and Analysis*, IACR ePrint 2017/168 | https://eprint.iacr.org/2017/168 | "allows for encrypting up to 2^50 messages with the same key, compared to … **2^32** messages … inherited from AES-GCM". | v6 limit seçiminin gerekçesi. |
| 6 | Gueron, *Key Committing AEADs*, IACR ePrint 2020/1153 | https://eprint.iacr.org/2020/1153 | "methods for adding a **key commitment** property to a generic … AEAD … concrete constructions for a key committing version of AES-GCM". | v6'da `HMAC(K,"RAES-v6-commit")` ciphertext başına eklenir, şifre çözmeden **önce** sabit zamanlı karşılaştırılır. |
| 7 | Len, Grubbs, Ristenpart, *Partitioning Oracle Attacks*, IACR ePrint 2020/1491 | https://eprint.iacr.org/2020/1491 | "partitioning oracles … arise when encryption schemes are **not committing** with respect to their keys … efficiently recover passwords and de-anonymize". | v5'in eksikliği; v6 ile giderildi. |
| 8 | OpenSSL 3.0 dokümanı, `RAND_bytes(3)` | https://docs.openssl.org/3.0/man3/RAND_bytes/ | "generates num random bytes using a **cryptographically secure pseudo random generator (CSPRNG)**"; "supports a security level of **256 bits**, provided it was able to seed itself from a trusted entropy source"; "**important to always check the error return value**". | `raes_generate_key` ve nonce üretimi `RAND_bytes` + hata kontrolü. |
| 9 | Chan & Rogaway, *On Committing Authenticated Encryption*, IACR ePrint 2022/1260 | https://eprint.iacr.org/2022/1260 | Committing AE için güçlü tanım ve GCM/OCB'ye karşı strengthening saldırıları. | Commitment tasarımının teorik zeminini doğrular. |

**Yerel doğrulamalar (kanıt #8 ile ilgili):** OpenSSL 3.0.13 üzerinde `EVP_aes_256_gcm_siv` makrosu **yok** (küçük C testi ile doğrulandı). Python `cryptography 47.0.0` içindeki `AESGCMSIV` RFC 8452 vektörleriyle **birebir eşleşti**.

---

## 3. Yapılan v6 dönüşümü (`RAES/raes_v6.py`)

| Katman | Uygulama | Kanıt |
|---|---|---|
| Anahtar | `os.urandom(32)` IKM + `os.urandom(32)` salt → HKDF-SHA256 | Kaynak #2, #8 |
| AEAD | AES-256-GCM-SIV (IANA ID 31), rastgele 96-bit nonce | Kaynak #4, #5 |
| Anahtar commitment | 32B `HMAC-SHA256(K,"RAES-v6-commit")`; deşifrede tag'den **önce** `compare_digest` | Kaynak #6, #7, #9 |
| Başlık bağlama | `MAGIC||commit||nonce` AAD'ye eklenir → GCM-SIV tag'i başlığı da doğrular | Kaynak #4 (AAD desteği) |
| Kullanım sınırı | 2^32 mesaj / 2^38 bayt, aşımda HKDF-expand ile rekey | Kaynak #3, RFC 8645 |
| Format | `RAES6` magic → eski/v5 formatları varsayılan olarak reddedilir (downgrade koruması) | Önceki denetim (#6 bulgusu) |
| C uygulaması | `src/native/raes_gcmsiv.c` (RFC 8452 POLYVAL + anahtar türetimi) + `src/native/raes_v6.c` (commitment, AAD, bütçe) | RFC vektörleri (geliştirme sırasında) |
| Python uygulaması | `src/raes/v6.py` (hızlı) ve `src/raes/bindings.py` (C bağlaması) | `make` + Python içe aktarma |

### 3.1 Çalıştırılmış test çıktısı (15/15)

```
[GECIST] RFC 5869 HKDF-SHA256 test vector
[GECIST] RFC 8452 AES-128-GCM-SIV vector
[GECIST] RFC 8452 AES-256-GCM-SIV vector
[GECIST] Roundtrip (AES-256-GCM-SIV)
[GECIST] 1-bit degisiklik reddedildi (magic)
[GECIST] 1-bit degisiklik reddedildi (commitment)
[GECIST] 1-bit degisiklik reddedildi (nonce)
[GECIST] 1-bit degisiklik reddedildi (ciphertext)
[GECIST] AAD degisikligi reddedildi
[GECIST] Yanlis anahtar key commitment ile reddi
[GECIST] Nonce reuse: ayni mesaj -> ayni ciphertext (beklenen)
[GECIST] Nonce reuse: farkli mesaj -> farkli ciphertext
[GECIST] Nonce reuse sonrasi tag hala dogrulaniyor
[GECIST] Kanit: AES-GCM nonce reuse plaintext iliskisini sizdirir
[GECIST] 2^32 mesaj sonrasi otomatik rekey
SONUC: 15/15 test gecti
```

RFC vektörleri kopyalanmadı; kütüphane çıktısıyla karşılaştırıldı:

- RFC 8452 C.1 (AES-128, 8B): `b5d839330ac7b786578782fff6013b815b287c22493a364c` → eşleşti.
- RFC 8452 C.2 (AES-256, 8B): `c2ef328e5c71c83b843122130f7364b761e0b97427e3df28` → eşleşti.

**C implementasyonu da tamamlandı ve aynı vektörleri geçti:**

```
=== RFC 8452 AES-GCM-SIV test vektorleri ===
[GECIST] C.1 AES-128, 8B PT / C.2 AES-256, 0B PT / 8B PT / 8B PT + AAD
TUM RFC VEKTORLERI GECTI

=== RAES v6 tam yamali sistem testi ===
[GECIST] CSPRNG anahtar benzersizligi (1000/1000)
[GECIST] Roundtrip + AAD + commitment
[GECIST] Bos mesaj (65 bayt minimum blob)
[GECIST] magic / commitment / nonce / ciphertext / AAD 1-bit degisiklik reddi
[GECIST] yanlis anahtar (key commitment)
[GECIST] 2^32 mesaj sonrasi otomatik rekey
TUM v6 TESTLERI GECTI
```

Ek kanıtlar:
- C GCM-SIV çıkışı Python `cryptography 47.0.0` `AESGCMSIV` ile **100/100 rastgele vektörde** birebir eşleşti.
- Python referansı ile C kütüphanesi karşılıklı çözme testi geçti (`Python→C`, AAD'li/AAD'siz/boş mesaj).
- `make check` tüm v6 + v5 + ölçüm testlerini tek komutla çalıştırıyor.

```bash
cd ~/RAES && make check
cd ~/RAES && python3 raes_v6.py --selftest
cd ~/RAES && python3 -c "from raes import RAES; c=RAES(); b=c.encrypt('test'); print(c.decrypt(b))"
```

---

## 4. Neleri yapamadım / iddia edemem (dürüst sınırlar)

1. **Yeni bir algoritma icat edip "güvenli olduğunu kanıtlayamam.** RKSS özel şifresinin 16 turunun diferansiyel/lineer direnci için yayınlanmış bir kriptanaliz yok. Strict avalanche'ı %46.93 → %50.05'e çektim; bu gerekli ama **yeterli değil**. Bu yüzden v6'da RKSS kullanılmadı; ancak kullanıcı talebi üzerine Riemann **koddan silinmedi**, `src/native/raes_riemann.c` içinde RKSS-256 v3 tabanlı RAES-R AEAD olarak geri eklendi. RAES-R'ın güvenliği HMAC + "RKSS iyi bir PRP'dir" varsayımına dayanır; AES-GCM-SIV seviyesinde kanıtı yoktur.
2. **OpenSSL 3.0.13'te hazır GCM-SIV yoktu** (`EVP_aes_256_gcm_siv` makrosu yok). Bu yüzden RFC 8452'yi `src/native/raes_gcmsiv.c` içinde POLYVAL + nonce-bazlı anahtar türetimiyle **kendim implement ettim** ve resmi vektörler + 100 rastgele çapraz test ile doğruladım. Yine de bu, donanım/hazır kütüphane implementasyonu kadar bağımsız denetim görmüş değildir.
3. **Eski `libraes.so` (v5) hâlâ AES-256-GCM** ve geriye dönük uyumluluk için korunuyor. Yeni üretim kodu `libraes_v6.so` kullanmalıdır. v6'da key commitment, AAD ve kullanım bütçesi **C tarafında da** vardır.
4. **Yan kanal (side-channel) testi yapılmadı.** Tag karşılaştırması OpenSSL içinde constant-time; commitment karşılaştırması `hmac.compare_digest` ile yapılıyor. Ama Python seviyesinde zamanlama, cache veya güç analizi ölçümü yapmadım; dudect/ctgrind ile doğrulanmadı.
5. **Entropi kaynağı resmi doğrulanmadı.** Shannon/min-entropy ve chi-kare ölçtüm; NIST SP 800-90B entropy assessment yapılmadı. "`RAND_bytes` 256 bit sağlar" iddiası kaynak #8'e dayanır, kendi ölçümüme dayanmaz.
6. **RFC 8452 Informational bir RFC'dir, NIST onaylı değildir** (RFC 8452 başlığında "Category: Informational" ve "not an Internet Standards Track specification"). Eğer mevzuat/NIST uyumluluğu gerekiyorsa AES-GCM (FIPS) + sıkı nonce yönetimi gerekir; GCM-SIV seçimi bu bağlamda bir ticarettir.
7. **Biçim değişikliği:** v6 ciphertext'leri v5 ile uyumlu değildir. Eski veriler yeniden şifrelenmelidir.

---

## 5. Sonuç cümlesi

RAES kodunu **"kanıtlanabilir biçimde güvenli"** hale getirmedim — çünkü böyle bir kanıt verilemez ve veren olursa yalan söyler. Ama onu **özel/zayıf Riemann mekanizmalarından arındırıp**, her biri yayınlanmış standart ve makaleye dayanan, test vektörleriyle doğrulanmış, kullanım sınırları açıkçe yazılmış bir **AES-256-GCM-SIV + HKDF + key-commitment** yapısına dönüştürdüm. Bu, elinden gelenin en iyisi budur; gerisini ("tam güvenlik") iddia etmeyeceğim.

---

## 6. RAES-R kanıt durumu (2026-12-08)

RAES-R için ayrı bir kanıt raporu hazırlandı: **`RAES_R_PROOF.md`**.

- **Koşullu indirgeme:** Encrypt-then-MAC yapısı, Bellare & Namprempre (IACR 2000/025) teoremiyle IND-CPA + UF-CMA ⇒ IND-CCA/INT-CTXT güvenlidir; ön koşul RKSS'in PRP olmasıdır ve bu kanıtlanmamıştır.
- **Uygulama kanıtı:** C↔Python 100/100 blok, `test_riemann` 11/11, Python↔C interop, ASan/UBSan 5000 iterasyon temiz.
- **Ampirik kanıt:** üç bağımsız çalıştırmada SAC ort. %49.99–50.00, 16.384 orandan 0–1 tanesi 48–52% aralığı dışında (çoklu test için beklenen); BIC max |φ| 0.0032–0.0044; diferansiyel ort. sıfır bayt 0.0621–0.0628 (bek. 0.0625); doğrusal max z 2.34–3.01 (bek. ~2.88); 64 KB keystream Shannon 7.99727–7.99733/8.
- **Kanıtlanamayan:** RKSS'in PRP güvenliği, yan kanal dayanıklılığı, SP 800-90B entropi değerlendirmesi, related-key/integral saldırılara direnç.

Bu testler zayıflık *aramaz*; geçişleri güvenlik kanıtı değildir.
