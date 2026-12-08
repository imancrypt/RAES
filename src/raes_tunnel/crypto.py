"""Tünel anahtar türetimi ve PSK yardımcıları."""

import hashlib
import hmac
import os
from pathlib import Path


def generate_psk() -> bytes:
    return os.urandom(32)


def save_psk(path: str | Path, key: bytes) -> None:
    if len(key) != 32:
        raise ValueError("PSK 32 bayt olmalı")
    Path(path).write_text(key.hex() + "\n", encoding="ascii")


def load_psk(path: str | Path) -> bytes:
    text = Path(path).read_text(encoding="ascii").strip()
    key = bytes.fromhex(text)
    if len(key) != 32:
        raise ValueError("PSK dosyası 32 baytlık hex anahtar içermeli")
    return key


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 extract-then-expand (SHA-256), yön bazlı anahtarlar için."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, counter = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def derive_session_keys(psk: bytes, session_id: bytes) -> tuple[bytes, bytes]:
    """İki yön için birbirinden bağımsız 256-bit anahtar."""
    if len(psk) != 32 or len(session_id) != 16:
        raise ValueError("PSK 32, session_id 16 bayt olmalı")
    c2s = hkdf_sha256(psk, session_id, b"raes-tunnel-c2s-v1")
    s2c = hkdf_sha256(psk, session_id, b"raes-tunnel-s2c-v1")
    return c2s, s2c
