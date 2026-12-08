# RAES Şifreli Tünel (deneysel)

Bu belge, RAES AEAD katmanı üzerine kurulan **şifreli TCP tünelini** anlatır.
Bu bir **VPN/TUN değildir**: TUN/TAP için root/CAP_NET_ADMIN gerekir ve bu
sürümde yoktur. Yaptığı şey, yerel bir TCP portunu RAES ile şifreleyip uzak
bir hedefe (host:port) taşımaktır (`ssh -L` benzeri).

## 1. Kurulum

```bash
python3 -m pip install -r requirements.txt
make
raes-tunnel keygen --out pskey.txt     # veya PYTHONPATH=src python3 -m raes_tunnel keygen
```

`pskey.txt`, 32 baytlık hex anahtardır. **Her iki tarafta da aynı olmalı**;
kimseyle paylaşmayın.

## 2. Çalıştırma

Sunucu (örnek: uzak makinede 8080'e giden trafiği 8443'te alır):

```bash
PYTHONPATH=src python3 -m raes_tunnel server \
  --listen 0.0.0.0:8443 --target 127.0.0.1:8080 \
  --key pskey.txt --backend riemann
```

İstemci (yerel 9000 portu → tünel → sunucunun hedefi):

```bash
PYTHONPATH=src python3 -m raes_tunnel client \
  --listen 127.0.0.1:9000 --server <SUNUCU_IP>:8443 \
  --key pskey.txt --backend riemann
```

`--backend v6` seçilirse RFC 8452 AES-256-GCM-SIV kullanılır (daha güçlü
kanıt tabanı, önerilen). Varsayılan `riemann` = RKSS-256 + HMAC-SHA256.

Kurulu pakette doğrudan `raes-tunnel ...` komutu kullanılabilir.

## 3. Protokol v1

Çerçeve:

```
magic(4) | version(1) | session_id(16) | direction(1) | seq(8) | length(4) | blob
```

- `magic = "RAES"`, `version = 1`
- `direction`: 1 = client→server, 2 = server→client
- `seq`: yön başına monotonic sayaç; alıcı `seq == beklenen` zorunluluğu
- `length`: RAES blob uzunluğu (payload + 65/81)
- **AAD = 34 baytlık başlığın tamamı** → yön, oturum ve sıra tag'e bağlı
- Aynı `session_id` ve yön için Blake/HMAC değil, **HKDF-SHA256** ile iki
  ayrı anahtar türetilir: `c2s` ve `s2c`

Handshake:
1. İstemci rastgele 16 bayt `session_id` üretir, `HELLO` çerçevesini c2s
   anahtarıyla şifreleyip gönderir.
2. Sunucu başlıktan `session_id`'yi okur, anahtarları türetir, HELLO'yu
   doğrular, `HELLO_ACK` çerçevesini s2c anahtarıyla döner.
3. İstemci ACK'ı doğrular; sonrasında iki yönlü veri akışı başlar.

## 4. Güvenlik özellikleri

| Özellik | Nasıl |
|---|---|
| Gizlilik + bütünlük | RAES AEAD (v6 veya RAES-R) |
| Yön karışması yok | `direction` AAD'de |
| Replay yok | `seq` AAD'de ve strict monotonic |
| Oturum ayrımı | `session_id` HKDF salt'ı + AAD |
| Anahtar yenileme | RAES context 2³² mesaj sonra otomatik rekey |
| Başlık bütünlüğü | Tüm 34 bayt AAD olarak doğrulanır |

## 5. Sınırlar / yapılmayanlar

- **PSK only:** Forward secrecy yok. PSK çalınırsa geçmiş trafik çözülür.
  Gerçek sistemlerde Noise/TLS 1.3 veya WireGuard kullanın.
- **Sunucu kimliği:** Yalnızca paylaşılan PSK ile doğrulanır; sertifika/PKI yok.
- **TUN/TAP yok:** IP paketi taşımaz; yalnızca TCP port forwarding.
- **Trafik analizi:** Paket boyutları/zamanlama gizlenmez.
- **DoP:** Kimlik doğrulamadan önce handshake dinleyen sunucu kaynak tüketebilir.
- **Üretim değil:** Eğitimsel/deneysel; bağımsız güvenlik denetimi yok.
- `seq` 2³²'ye ulaşmadan oturum kapatılmalı (mevcut uygulama hata verir).

## 6. Yerel doğrulama (gerçek çalıştırma)

Aynı makinede kurulan HTTP sunucusu üzerinden test edildi:

```
raes-tunnel keygen → pskey.txt
sunucu: 127.0.0.1:18443 -> hedef 127.0.0.1:18080   (backend=riemann)
istemci: 127.0.0.1:19000 -> 127.0.0.1:18443
curl http://127.0.0.1:19000/  → HTTP 200, dizin listesi tünelden geldi

backend=v6 ile aynı test                     → HTTP 200
yanlış PSK ile istemci                       → HTTP 000 (handshake reddi)
```

## 7. Dosya bağlantıları

```
src/raes_tunnel/crypto.py     → PSK + HKDF + yön anahtarları
src/raes_tunnel/protocol.py   → çerçeve, AAD, replay, pompalar
src/raes_tunnel/client.py     → yerel dinleyici + handshake + veri pompası
src/raes_tunnel/server.py     → uzak dinleyici + hedefe iletim
src/raes_tunnel/cli.py        → keygen / server / client
pyproject.toml                → raes-tunnel konsol script'i
```
