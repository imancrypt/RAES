# Tek dosyalık çalıştırılabilirler

## Gerçek sınır

**Tek bir dosya Windows, macOS ve Linux'ta native olarak çalışmaz.** Formatlar
farklıdır: `.exe` (PE), macOS Mach-O, Linux ELF. Bu yüzden her işletim sistemi
için ayrı binary üretilir.

`.github/workflows/binaries.yml`, her platformun kendi runner'ında şunu üretir:

| Runner | Çıktı |
|---|---|
| `ubuntu-latest` | `raes-linux-amd64` |
| `macos-latest` | `raes-macos-arm64` |
| `windows-latest` | `raes-windows-amd64.exe` |

Tetikleme: `v*` tag'i push edildiğinde veya workflow_dispatch ile elle.
Binary'ler GitHub Release/artifact olarak indirilir.

## Yerel Linux binary (şu ortamda üretildi)

```bash
make
python3 -m pip install pyinstaller
python3 -m PyInstaller --onefile --clean --name raes --paths src \
  --add-binary "lib/libraes_v6.so:." --add-binary "lib/libraesr.so:." \
  src/raes_cli.py
./dist/raes --help
```

Binary, C kütüphanelerini kendi içine paketler; ayrıca `make` gerekmez.
`lib/` silinse bile çalışır (PyInstaller `_MEIPASS` içinden yükler).

## Windows / macOS binary'leri

Bu Linux ortamında Windows veya macOS binary'si **üretilemez** (cross-compiler
ve hedef OpenSSL kütüphaneleri yok). Workflow dosyasını GitHub'a push edip
`Run workflow` ile üç platformu aynı anda derletebilirsin.

Ortak nokta: üç binary de aynı `raes` CLI'ını sunar:

```bash
raes keygen --out pskey.txt
raes encrypt  --text "mesaj" --key <hex-anahtar> --backend riemann
raes decrypt  --blob <hex>   --key <hex-anahtar> --backend riemann
raes server   --listen 0.0.0.0:8443 --target 127.0.0.1:8080 --key pskey.txt
raes client   --listen 127.0.0.1:9000 --server SUNUCU_IP:8443 --key pskey.txt
```

## Hangi backend kullanılır?

- Binary C kütüphanesiyle paketlendiyse (Linux): `riemann` C/ctypes, `v6`
  `cryptography` AESGCMSIV.
- C kütüphanesi paketlenmediyse (Windows/macOS workflow çıktısı): `riemann`
  otomatik olarak saf Python RKSS-256 yedeğine düşer (~40x yavaş); `v6` yine
  `cryptography` kullanır.

Bu yüzden Windows/macOS binary'si **çalışır**, ama Riemann yolu Linux binary'si
kadar hızlı değildir. Üretim performansı için C kütüphanesinin hedef platformda
derlenip pakete eklenmesi gerekir.

## Yerel doğrulama sonuçları

```
dist/raes keygen                         → PSK üretildi
encrypt/decrypt (riemann + v6)           → metin geri döndü
lib/ klasörü silindikten sonra tekrar     → ikisi de çalıştı (gömülü .so)
binary ile tünel sunucu+istemci + curl   → HTTP 200
binary boyutu                            → ~13 MB
```

## Güvenlik

Binary'ler de aynı disclaimer'a tabidir: eğitimsel/deneysel, forward secrecy
yok, PSK tabanlı tünel, bağımsız denetim yok. Bkz. `SECURITY.md`, `docs/TUNNEL.md`.
