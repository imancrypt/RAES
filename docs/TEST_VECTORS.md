# Test vektörleri (bilinen doğru değerler)

Bu dosya **dokümasyondur**; production deposunda test dosyası veya test
çalıştırıcısı bulunmaz. Aşağıdaki değerler geliştirme sırasında bağımsız
kaynaklarla doğrulandı ve son sürümde tekrar üretildi.

## 1. RFC 5869 — HKDF-SHA256

```
IKM  = 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b (22 bayt)
salt = 000102030405060708090a0b0c
info = f0f1f2f3f4f5f6f7f8f9
L    = 42
OKM  = 3cb25f25faacd57a90434f64d0362f2a
       2d2d0a90cf1a5a4c5db02d56ecc4c5bf
       34007208d5b887185865
```

Kaynak: https://www.rfc-editor.org/rfc/rfc5869.txt (Appendix A.1)

## 2. RFC 8452 — AES-GCM-SIV

Ortak nonce: `030000000000000000000000`

### C.1 — AEAD_AES_128_GCM_SIV

```
Key       = 01000000000000000000000000000000
Plaintext = 0100000000000000
AAD       = (yok)
Result    = b5d839330ac7b786578782fff6013b815b287c22493a364c
```

### C.2 — AEAD_AES_256_GCM_SIV (boş mesaj)

```
Key       = 01000000000000000000000000000000
            00000000000000000000000000000000
Plaintext = (0 bayt)
Result    = 07f5f4169bbf55a8400cd47ea6fd400f
```

### C.2 — AEAD_AES_256_GCM_SIV (8 bayt)

```
Key       = 01000000000000000000000000000000
            00000000000000000000000000000000
Plaintext = 0100000000000000
Result    = c2ef328e5c71c83b843122130f7364b761e0b97427e3df28
```

### C.2 — AEAD_AES_256_GCM_SIV (AAD'li)

```
Key       = 01000000000000000000000000000000
            00000000000000000000000000000000
Plaintext = 0200000000000000
AAD       = 01
Result    = 1de22967237a813291213f267e3b452f02d01ae33e4ec854
```

Kaynak: https://www.rfc-editor.org/rfc/rfc8452.txt (Appendix C.1 / C.2)

Doğrulama: C uygulaması (`src/native/raes_gcmsiv.c`) bu dört vektörü ve
Python `cryptography 47.0.0` `AESGCMSIV` ile **100/100 rastgele** çapraz
karşılaştırmayı geçti.

## 3. RKSS-256 blok şifresi (proje KAT'ı)

```
Key       = 11 11 ... 11 (32 bayt)
Block     = 22 22 ... 22 (16 bayt)
Ciphertext= baabf763baebd9bf4872667b179c8479
```

C uygulaması ile Python referansı (`gizli_algo.py`, v3 düzeltilmiş Feistel)
100/100 rastgele blokta birebir eşleşti. Blok roundtrip (`decrypt(encrypt(x))`)
doğrulandı.

## 4. Ampirik ölçüm özeti (geçmiş testlerden)

| Metrik | Sonuç |
|---|---|
| SAC (128×128, 10k örnek/pozisyon, 3 anahtar) | ort. %49.99–50.00, 16.384 orandan 0–1 aralık dışı |
| BIC (500 bit çifti × 640k gözlem) | max \|φ\| 0.0032–0.0044 |
| Diferansiyel (200k tek-bit çifti) | ort. sıfır bayt 0.0621–0.0628 (bek. 0.0625) |
| Doğrusal (60 maske × 50k) | max z 2.34–3.01 (bek. ~2.88) |
| Keystream (64 KB) | Shannon 7.99727–7.99733 / 8 |
| ASan + UBSan fuzz | 5000 iterasyon, 0 hata |

Detaylar: `RAES_R_PROOF.md`, `SECURITY_RESEARCH.md`.

> Bu vektörler doğrulama amaçlıdır; test dosyaları depoda yoktur. Harici bir
> doğrulama aracıyla kullanılabilirler.
