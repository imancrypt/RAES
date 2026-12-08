# Changelog

Tüm önemli değişiklikler bu dosyada kaydedilir. Format:
[Keep a Changelog](https://keepachangelog.com/tr/1.1.0/), sürümleme:
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `raes_tunnel` paketi: PSK tabanlı şifreli TCP tüneli (`raes-tunnel` CLI)
- Protokol v1: 34 baytlık başlık, AAD bağlama, yön/sıra doğrulaması, replay koruması
- İki yönlü HKDF anahtarları, oturum başına `session_id`
- `docs/TUNNEL.md` protokol ve güvenlik sınırları

## [6.0.0] - 2026-12-08

### Added
- Production klasör düzeni: `include/raes/`, `src/native/`, `src/raes/`, `lib/`, `build/`, `docs/`
- `pyproject.toml` ile kurulabilir Python paketi (`raes-crypto`)
- `SECURITY.md`, `CONTRIBUTING.md`, `docs/TEST_VECTORS.md`, MIT `LICENSE`
- Minimal GitHub Actions CI (`make` + Python import smoke)
- v6: RFC 8452 AES-256-GCM-SIV + HKDF-SHA256 + key commitment + AAD
- RAES-R: RKSS-256 v3 blok şifresi üzerine CTR + HMAC-SHA256 AEAD
- 2³² mesaj / 2³⁸ bayt kullanım bütçesi ve otomatik rekey
- PCLMULQDQ + Montgomery tabanlı POLYVAL, 64 blokluk CTR batching
- Tur anahtarı/S-box/MAC/commit önhesaplama (~25x hız kazancı)

### Changed
- Anahtar entropisi artık yalnızca OS CSPRNG'den geliyor; kullanıcı `seed`
  yalnızca HKDF etiketi
- Python arayüzü tek `raes.RAES` sınıfında birleştirildi; backend otomatik seçiliyor
- README ve teknik dokümanlar son sürüme göre yeniden yazıldı

### Removed
- v4/v5 kodu (`raes_lib.*`, `raes_python.py`, `main.c`, `libraes.so`, `test_app`)
- Test dosyaları (kanıtlar `docs/TEST_VECTORS.md` ve güvenlik raporlarında)

### Fixed
- v4: `time(NULL)` tohumlu deterministik anahtarın kırılabilirliği
- v4: başlatılmamış IV / `iv=NULL` çağrısında nonce'in geri verilmemesi
- v4/v5: `pt[pt_len]='\0'` 1 baytlık heap overflow
- RKSS v2: bayt-7 rotasyonundan kaynaklanan %0.78 avalanche hatası
- GCM-SIV: CTR başlangıç sayacının tag'in ilk 32 biti olması gerekiyordu

### Security
- Key commitment eklendi (partitioning oracle'a karşı)
- Eski formatlar reddediliyor (downgrade koruması)
- RKSS için bağımsız güvenlik kanıtı olmadığı açıkça belirtildi

## [5.0.0] - 2026-12-06

### Added
- HKDF-SHA256 tabanlı anahtar türetimi
- AES-256-GCM + rastgele 96-bit nonce
- C ve Python API'leri, negatif testler

### Fixed
- Deterministik Riemann expander'ın entropi kaynağı olarak kullanılması
- Heap overflow ve NULL pointer kontrolleri

## [4.0.0] - 2026-12-05

### Added
- İlk Riemann + AES-GCM hibrit uygulama

### Deprecated
- 64-bit deterministik tohum entropisi; bu sürüm güvenli değildir
