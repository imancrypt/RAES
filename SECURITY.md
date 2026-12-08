# Security Policy

## Supported versions

| Sürüm | Durum |
|---|---|
| **6.0.0** | Desteklenen tek production sürümü |
| 5.x | Depoda yok, geriye dönük uyumluluk sağlanmaz |
| 4.x | Bilinçli olarak kırılmış deterministic key derivation; kullanmayın |

## Önemli uyarı

Bu proje **eğitimsel/deneysel** bir kripto kütüphanesidir. "Tam güvenlik"
iddiası yoktur. Gerçek sistemlerde (bankacılık, askeri, tıbbi, fintech)
kullanılmamalıdır. Üretim kullanımı için NIST onaylı AES-GCM veya standart
AEAD kütüphaneleri (ör. libsodium, BoringSSL, `cryptography`) önerilir.

## Güvenlik modeli

**Sağlanan:**
- 256-bit anahtar, OS CSPRNG + HKDF-SHA256 (RFC 5869)
- AEAD: v6'da RFC 8452 AES-256-GCM-SIV; RAES-R'de RKSS-256-CTR + HMAC-SHA256
- Key commitment (HMAC-SHA256), şifre çözmeden önce constant-time doğrulama
- AAD ve başlık (magic/commit/nonce) bütünlüğü
- Anahtar başına 2³² mesaj / 2³⁸ bayt bütçe, sonrasında otomatik rekey
- Hassas tamponların `OPENSSL_cleanse` ile temizlenmesi

**Sağlanmayan / kanıtlanmamış:**
- RKSS-256'nın iyi bir PRP olduğu kanıtı yok (bak: `docs/RAES_R_PROOF.md`)
- Yan kanal (timing/cache/power) testi yapılmadı; `CRYPTO_memcmp` ve
  `hmac.compare_digest` constant-time olsa da dudect/ctgrind doğrulaması yok
- NIST SP 800-90B entropi kaynağı değerlendirmesi yapılmadı
- Related-key, integral/square saldırılarının bağımsız analizi yok
- v4/v5 veri formatlarıyla uyumluluk yok

## Açık bildirme

Güvenlik açıklarını **public issue olarak açmayın**. GitHub Security Advisory
kullanın:

`https://github.com/imancrypt/RAES/security/advisories/new`

Bildirimde şunları ekleyin: etkilenen sürüm (6.0.0), yeniden üretme adımları,
varsa PoC, etki analizi ve önerilen düzeltme. 90 gün içinde yanıt verilmesi
hedeflenir; düzeltme sonrası koordineli açıklama yapılır.

Kriptanalitik geri bildirimleri (akademik/teorik) memnuniyetle karşılanır;
bunları da önce özel kanaldan paylaşmanızı rica ederiz.

## Nonce uyarısı

Aynı `key + nonce` çiftini iki kez kullanmayın. v6 (GCM-SIV) bu durumda
felaketle çökmez; sadece "aynı mesaj → aynı ciphertext" bilgisi sızar.
RAES-R'de HMAC bütünlüğü korunur ama nonce tekrarından kaçınılmalıdır.
Sayaç tabanlı nonce kullanıyorsanız 2³² mesaj bütçesini aşmayın.
