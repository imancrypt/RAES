# RAES-R Kanıt Raporu

> **Not:** Test dosyaları son sürümden çıkarıldı. Aşağıdaki test/ölçüm sonuçları geliştirme sırasında elde edilmiş gerçek kanıtlardır; test komutları artık depoda bulunmaz.

**Tarih:** 2026-12-08  
**Soru:** "RAES-R'ı kanıtlayabilir misin?"  
**Dürüst cevap:** RKSS-256'nın **güvenli olduğunu kanıtlayamam**. Üç şeyi kanıtlayabilirim:

1. **Koşullu güvenlik indirgemesi:** RAES-R'ın AEAD yapısı, standart bir teoremle güvenlidir — *eğer* RKSS iyi bir PRP ise.
2. **Uygulama doğruluğu:** C kodu referansla birebir aynı ve bellek güvenli.
3. **Ampirik red-testleri:** Bilinen zayıflık sınıflarında ölçülen istatistikler rastgele-permutasyon beklentisiyle uyumlu.

Bunların hiçbiri "RKSS güvenlidir" demek değildir. Aşağıda her katmanın kanıtı var.

---

## 1. Koşullu güvenlik kanıtı (matematiksel)

RAES-R = **RKSS-256-CTR** (gizlilik) + **HMAC-SHA256 encrypt-then-MAC** (bütünlük) + HKDF anahtar ayrımı.

**Teorem (Bellare & Namprempre, 2000):**

> "We analyze the security of authenticated encryption schemes designed by 'generic composition,' meaning making black-box use of a given symmetric encryption scheme and a given MAC. Three composition methods are considered, namely Encrypt-and-MAC, MAC-then-encrypt, and **Encrypt-then-MAC**. For each of these … we indicate whether or not the resulting scheme meets the notion in question assuming the given symmetric encryption scheme is secure against chosen-plaintext attack and the given MAC is unforgeable under chosen-message attack. **We provide proofs for the cases where the answer is 'yes'** …"

Kaynak: Mihir Bellare, Chanathip Namprempre, *Authenticated Encryption: Relations among notions and analysis of the generic composition paradigm*, IACR ePrint 2000/025, https://eprint.iacr.org/2000/025

**Uygulama:**

| Ön koşul | RAES-R'deki karşılığı | Durum |
|---|---|---|
| Şifreleme IND-CPA | RKSS-256-CTR, nonce/sayaç çifti benzersiz, 2³² mesaj bütçesi | **Koşullu**: RKSS PRP ise CTR güvenli (NIST SP 800-38A CTR modu tanımı: https://csrc.nist.gov/pubs/sp/800/38/a/final) |
| MAC UF-CMA | HMAC-SHA256, 32 baytlık anahtar, HKDF ile ayrı anahtar | Kanıtlanmış yapı: RFC 2104 §6, https://www.rfc-editor.org/rfc/rfc2104.txt; BCK96 |
| Bağımsız anahtarlar | MAC anahtarı = HKDF-SHA256(master, info="RAES-R-mac-v3") | RFC 5869 extract-then-expand, https://www.rfc-editor.org/rfc/rfc5869.txt |
| Başlık/AAD bağlılığı | MAC girdisi = `header‖le64(aad_len)‖aad‖le64(ct_len)‖ct` | Uzunluk önekleri ambiguous-encoding'i engeller |
| Key commitment | HMAC(master,"RAES-R-commit"), deşifre öncesi constant-time kontrol | Partitioning oracle'a karşı (IACR 2020/1153, 2020/1491) |

**Sonuç (koşullu):** RKSS-256 bir PRP ise ve HMAC-SHA256 UF-CMA ise, RAES-R **IND-CPA + INT-CTXT** (yani AE) güvenlidir. Bu bir indirgeme kanıtıdır; "RKSS bir PRP'dir" öncülünü kanıtlamaz.

---

## 2. Uygulama doğruluğu kanıtı

| Test | Sonuç |
|---|---|
| RKSS blok KAT (key=0x11…, block=0x22…) | `baabf763baebd9bf4872667b179c8479` — C = Python referansı birebir |
| C ↔ Python rastgele blok | **100/100** eşleşti |
| RFC 8452 vektörleri (v6 için) | 4/4 + 4/4 geçti |
| `test_riemann` | **11/11** (roundtrip, boş mesaj, 6 ayrı 1-bit değişiklik reddi, yanlış anahtar, rekey) |
| Python↔C interop | AAD'li, AAD'siz, boş mesajda iki yönde geçti |
| ASan + UBSan fuzz (5000 iterasyon: rastgele key/pt/aad uzunluğu, şifrele→çöz→boz→red) | **0 hata, 0 leaks** |
| `make check` | çıkış kodu 0, 45 `GECIST` satırı |

Bu, kodun *tanımladığı algoritmayı doğru uyguladığını* kanıtlar; algoritmanın güvenli olduğunu kanıtlamaz.

---

## 3. Ampirik red-testleri (`raes_r_stats.c`)

Üç bağımsız anahtarla çalıştırıldı (her biri ~28 sn):

| Metrik | 1. çalıştırma | 2. çalıştırma | 3. çalıştırma | Rastgele permütasyon beklentisi |
|---|---|---|---|---|
| **SAC** (128×128 = 16.384 oran, 10.000 örnek/pozisyon) | ort. %50.004, min %48.11, max %51.96, aralık dışı **0/16384** | ort. %49.9999, min %48.00, max %51.81, **0/16384** | ort. %49.9906, min %48.23, max %52.08, **1/16384** | ort. %50, σ≈%0.5; 16.384 testte 48–52% dışında ~1 değer beklenir |
| **BIC** (500 bit çifti × 640.000 gözlem) | max \|φ\| = **0.0041** | **0.0032** | **0.0044** | σ=1/√640000≈0.00125; 500 çiftin maksimumu ≈0.0044 |
| **Diferansiyel** (200.000 tek-bit çifti) | ort. sıfır bayt 0.0621, max 3, ≥5 sıfır bayt **0** | 0.0628, max 3, **0** | 0.0623, max 3, **0** | ort. 16/256=0.0625; P(Z≥5)=3.8e-9 → 200k'da ~0.0008 |
| **Doğrusal** (60 maske × 50.000 örnek) | max bias 0.00524 (z=2.34) | 0.00618 (z=2.76) | 0.00672 (z=3.01) | 60 maske için beklenen max z ≈ √(2 ln 60) ≈ 2.88; 3.01 normal dalgalanma |
| **Keystream entropisi** (65.536 bayt) | Shannon 7.99733/8, min-ent 7.7857, χ²=240.9 | 7.99733, 7.7379, χ²=243.1 | 7.99727, 7.8052, χ²=247.4 | Shannon →8, χ²≈255 |

Yorum: ölçülen sapmalar **çoklu-test istatistiğiyle uyumlu**; bu testler RKSS'a karşı bir red üretmedi. Ama bu, daha güçlü bir diferansiyel/lineer saldırının olmadığını kanıtlamaz — sadece bu ölçülen sınıflarda anomali bulunmadığını gösterir.

**Tekrarla:**

```bash
cd ~/RAES
make stats        # raes_r_stats (yaklaşık 28 saniye)
make fuzz         # ASan+UBSan 5000 iterasyon
```

---

## 4. Kanıtlayamadıklarım (net sınırlar)

1. **RKSS'in PRP olduğu öncülü kanıtlanmadı.** 16 tur için yayınlanmış diferansiyel/lineer kriptanaliz veya güvenlik indirgemesi yok. Bu yüzden bölüm 1'deki teorem koşullu kalıyor.
2. **Ampirik testler kanıt değildir.** SAC/BIC/diferansiyel/lineer testleri zayıflık *arar*; geçiş güvenlik göstermez.
3. **Yan kanal kanıtı yok.** `CRYPTO_memcmp` ve `hmac.compare_digest` constant-time; ama dudect/ctgrind ile ölçülmedi. CTR+HMAC yan kanal dayanıklılığı ayrıca incelenmedi.
4. **NIST SP 800-90B entropi değerlendirmesi yapılmadı.**
5. **Korelasyonlu/anahtarlı saldırılar** (related-key, invariant subspace, integral/square saldırısı) bu test kapsamında değil.
6. **RAES-R, v6'dan daha zayıf bir kanıt tabanına sahiptir.** AES-GCM-SIV (RFC 8452) bağımsız kriptanaliz görmüş bir standarttır; RKSS değildir.

---

## 5. Sonuç cümlesi

RAES-R'ı **"güvenli" diye kanıtlayamam**; bunu iddia etmek yalan olur. Kanıtlayabildiğim şey: **yapının koşullu AE güvenliği** (Bellare–Namprempre), **uygulamanın referansla birebir doğruluğu ve bellek güvenliği**, ve **ölçülen kriptanalitik istatistiklerin rastgele-permutasyon beklentisiyle uyumlu olduğu**. RKSS'in güvenliği hâlâ kanıtlanmamış bir varsayımdır. Bu nedenle üretim için en güçlü seçenek v6 (AES-GCM-SIV), Riemann simetrisini korumak isteyen çalışma için RAES-R kullanılmalıdır.
