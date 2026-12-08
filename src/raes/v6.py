"""Hızlı v6 uygulaması (cryptography AES-GCM-SIV).

C POLYVAL uygulamasından ~30x hızlıdır; `api.py` v6 backend'i olarak bunu
otomatik seçer, cryptography yoksa C ctypes yedeğine düşer.
"""

import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

from .constants import (
    COMMIT_SIZE, KEY_SIZE, MAGIC_SIZE, MAX_BYTES, MAX_MESSAGES,
    NONCE_SIZE, OVERHEAD_V6, TAG_GCM,
)

MAGIC = b"RAES6"
HKDF_INFO_KEY = b"RAES-v6-key"
HKDF_INFO_REKEY = b"RAES-v6-rekey"
COMMIT_LABEL = b"RAES-v6-commit"


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 extract-then-expand (SHA-256)."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, counter = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def generate_v6_key(seed_label=None) -> bytes:
    salt, ikm = os.urandom(32), os.urandom(32)
    label = (b"" if seed_label is None
             else int(seed_label & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big"))
    return hkdf_sha256(ikm, salt, HKDF_INFO_KEY + b"|" + label, KEY_SIZE)


def key_commitment(key: bytes) -> bytes:
    return hmac.new(key, COMMIT_LABEL, hashlib.sha256).digest()


class RAESV6:
    """Durumlu context: mesaj/bayt bütçesi, 2^32 sonrası otomatik rekey."""

    def __init__(self, key=None, aad=b""):
        self.key = key if key is not None else generate_v6_key()
        if len(self.key) != KEY_SIZE:
            raise ValueError("Anahtar 32 bayt olmalı")
        self.aad = aad if isinstance(aad, bytes) else aad.encode("utf-8")
        self.messages = 0
        self.bytes_total = 0
        self.rotations = 0
        self.overhead = OVERHEAD_V6

    def _maybe_rotate(self, extra: int):
        if self.messages >= MAX_MESSAGES or self.bytes_total + extra > MAX_BYTES:
            self.key = hkdf_sha256(
                self.key, os.urandom(32),
                HKDF_INFO_REKEY + b"|" + self.rotations.to_bytes(8, "big"), KEY_SIZE)
            self.messages = 0
            self.bytes_total = 0
            self.rotations += 1

    def _encrypt_raw(self, plaintext: bytes, nonce: bytes, aad: bytes) -> bytes:
        header = MAGIC + key_commitment(self.key) + nonce
        return header + AESGCMSIV(self.key).encrypt(nonce, plaintext, header + aad)

    def encrypt(self, plaintext, aad=b"") -> bytes:
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        if isinstance(aad, str):
            aad = aad.encode("utf-8")
        self._maybe_rotate(len(plaintext))
        nonce = os.urandom(NONCE_SIZE)
        out = self._encrypt_raw(plaintext, nonce, aad)
        self.messages += 1
        self.bytes_total += len(plaintext)
        return out

    def decrypt(self, blob: bytes, aad=b"") -> bytes:
        if isinstance(aad, str):
            aad = aad.encode("utf-8")
        minimum = MAGIC_SIZE + COMMIT_SIZE + NONCE_SIZE + TAG_GCM
        if len(blob) < minimum:
            raise ValueError("Şifreli veri çok kısa")
        if not hmac.compare_digest(blob[:MAGIC_SIZE], MAGIC):
            raise ValueError("Bilinmeyen format / downgrade")
        commit = blob[MAGIC_SIZE:MAGIC_SIZE + COMMIT_SIZE]
        nonce = blob[MAGIC_SIZE + COMMIT_SIZE:MAGIC_SIZE + COMMIT_SIZE + NONCE_SIZE]
        ct = blob[MAGIC_SIZE + COMMIT_SIZE + NONCE_SIZE:]
        if not hmac.compare_digest(commit, key_commitment(self.key)):
            raise ValueError("Key commitment başarısız: yanlış anahtar veya değiştirilmiş başlık")
        header = MAGIC + commit + nonce
        return AESGCMSIV(self.key).decrypt(nonce, ct, header + aad)
