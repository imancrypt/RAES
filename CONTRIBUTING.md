# Katkı sağlama

Teşekkürler! Katkılarınıza açığız — özellikle kriptanalitik geri bildirimler.

## Geliştirme ortamı

```bash
python3 -m pip install -r requirements.txt
make                       # lib/libraes_v6.so + lib/libraesr.so
make install-dev           # pip install -e . (opsiyonel)
PYTHONPATH=src python3 -c "from raes import RAES; c=RAES(); print(c.decrypt(c.encrypt('x')))"
```

Gereksinimler: GCC 9+, OpenSSL 3 geliştirme başlıkları (`libssl-dev`), Python 3.10+,
`make`, `cryptography>=43`.

## Yapı kuralları

- C kaynakları: `src/native/`; public header'lar: `include/raes/`
- C dosyaları header'ları `#include "raes/..."` ile dahil eder (`-Iinclude`)
- Python paketi: `src/raes/`; C/Python ortak sabitleri `constants.py`'dedir
- ctypes struct'ları (`bindings.py`) C struct'larıyla **aynı boyutta** olmalı
- Derleme çıktıları (`build/`, `lib/`, `*.so`, `__pycache__`) commit edilmez
- Test dosyaları production deposunda bulunmaz; bilinen vektörler
  `docs/TEST_VECTORS.md` içinde belgelenir

## Kod stili

- C: `-Wall -Wextra -Wpedantic` ile uyarısız derlenmeli
- Python: PEP 8, tip ipuçları tercih edilir
- Yeni API eklenirse hem C header'ını hem Python bağlamasını güncelleyin
- Güvenlikle ilgili değişikliklerde `SECURITY.md` ve `CHANGELOG.md` güncellenmeli

## Pull request

1. Issue açın (büyük değişiklikler için önce tartışalım)
2. Feature branch kullanın: `feature/kisa-aciklama`
3. Commit mesajları: `add:`, `fix:`, `docs:`, `perf:`, `refactor:`
4. PR açıklamasında ne değiştiğini ve nasıl doğruladığınızı yazın
5. Güvenlik açığı PR olarak gönderilmesin — `SECURITY.md`'ye bakın

## Güvenlik araştırması

RKSS-256 deneysel bir blok şifresidir; bağımsız kriptanaliz çok değerlidir.
Diferansiyel/lineer/integral/related-key analizi, yan kanal ölçümleri veya
uygulama hatalarını özel kanaldan bildirin. Kabul edilen bulgular
`CHANGELOG.md` ve `docs/` içinde dürüstçe belgelenir.

## Lisans

Katkılar MIT License altında yayınlanır (bkz. `LICENSE`).
