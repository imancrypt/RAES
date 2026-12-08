"""RAES-R saf Python yedeği (C kütüphanesi olmayan platformlar için).

Wire format C uygulamasıyla birebir aynıdır:
    "RAESR"(5) | commit(32) | nonce(12) | ct | HMAC(32)

Hız C'den ~40x yavaştır; ama Windows/macOS gibi C derlemesi yapılmamış
ortamlarda tek dosyalık paketin çalışmasını sağlar.
"""

import hashlib
import hmac
import os

from .constants import COMMIT_SIZE, KEY_SIZE, MAGIC_SIZE, NONCE_SIZE, OVERHEAD_R

MAGIC = b"RAESR"
RIEMANN = bytes([14, 134, 21, 22, 25, 10, 30, 42, 32, 93, 37, 58, 40, 91, 43, 32])
COMMIT_LABEL = b"RAES-R-commit"
MAC_INFO = b"RAES-R-mac-v3"

SBOX = [pow(x, 3, 257) % 256 for x in range(256)]


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def _round_key(key: bytes, turn: int) -> bytes:
    return hashlib.sha512(key + turn.to_bytes(4, "big") + RIEMANN).digest()


def _f(sag: bytes, rk: bytes, turn: int) -> bytes:
    prev = rk[(turn * 7) % 64]
    out = bytearray()
    for i in range(8):
        mirror = sag[7 - i]
        neighbor = sag[(i + 1) % 8]
        zeta = RIEMANN[(i + turn) % 16]
        katsayi = rk[i]
        kaotik = SBOX[sag[i] ^ katsayi ^ prev]
        sim = SBOX[mirror ^ zeta ^ neighbor]
        kil = (kaotik ^ sim ^ ((katsayi * (turn + 1)) & 0xFF)) & 0xFF
        rot = ((kil << 3) | (kil >> 5)) & 0xFF
        out.append(rot)
        prev = rot
    return bytes(out)


def block_encrypt(key: bytes, block: bytes) -> bytes:
    d = bytearray(block)
    for turn in range(16):
        rk = _round_key(key, turn)
        sol, sag = bytes(d[:8]), bytes(d[8:])
        k = _f(sag, rk, turn)
        yeni = bytes(a ^ b for a, b in zip(sol, k))
        d = bytearray(sag + yeni[::-1])
    return bytes(d)


def block_decrypt(key: bytes, block: bytes) -> bytes:
    d = bytearray(block)
    for turn in range(15, -1, -1):
        rk = _round_key(key, turn)
        sag = bytes(d[:8])
        yeni = bytes(d[8:])[::-1]
        k = _f(sag, rk, turn)
        sol = bytes(a ^ b for a, b in zip(yeni, k))
        d = bytearray(sol + sag)
    return bytes(d)


class RKSS:
    def __init__(self, key: bytes):
        if len(key) != KEY_SIZE:
            raise ValueError("Anahtar 32 bayt olmalı")
        self.key = key
        self.rounds = [_round_key(key, t) for t in range(16)]

    def encrypt(self, block: bytes) -> bytes:
        d = bytearray(block)
        for turn in range(16):
            rk = self.rounds[turn]
            sol, sag = bytes(d[:8]), bytes(d[8:])
            k = _f(sag, rk, turn)
            yeni = bytes(a ^ b for a, b in zip(sol, k))
            d = bytearray(sag + yeni[::-1])
        return bytes(d)

    def decrypt(self, block: bytes) -> bytes:
        d = bytearray(block)
        for turn in range(15, -1, -1):
            rk = self.rounds[turn]
            sag = bytes(d[:8])
            yeni = bytes(d[8:])[::-1]
            k = _f(sag, rk, turn)
            sol = bytes(a ^ b for a, b in zip(yeni, k))
            d = bytearray(sol + sag)
        return bytes(d)


class RAESR:
    """Durumlu RAES-R context; C sürümüyle aynı format ve davranış."""

    def __init__(self, key=None, seed=0):
        if key is None:
            salt, ikm = os.urandom(32), os.urandom(32)
            info = b"RAES-R-key|" + int(seed & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
            key = hkdf_sha256(ikm, salt, info)
        if len(key) != KEY_SIZE:
            raise ValueError("Anahtar 32 bayt olmalı")
        self.key = bytes(key)
        self.messages = 0
        self.bytes_total = 0
        self.rotations = 0
        self.overhead = OVERHEAD_R
        self.implementation = "pure-Python/RKSS-256"
        self._precompute()

    def _precompute(self):
        self.rkss = RKSS(self.key)
        self.commit = hmac.new(self.key, COMMIT_LABEL, hashlib.sha256).digest()
        self.mac_key = hkdf_sha256(self.key, bytes(32), MAC_INFO)

    def _maybe_rotate(self, extra):
        if self.messages >= (1 << 32) or self.bytes_total + extra > (1 << 38):
            info = b"RAES-R-rekey|" + self.rotations.to_bytes(8, "big")
            self.key = hkdf_sha256(self.key, os.urandom(32), info)
            self.messages = 0
            self.bytes_total = 0
            self.rotations += 1
            self._precompute()

    @staticmethod
    def _le64(v):
        return v.to_bytes(8, "little")

    def _ctr(self, nonce, data):
        out = bytearray()
        cipher = self.rkss
        for i in range(0, len(data), 16):
            block = (i // 16).to_bytes(4, "little") + nonce
            ks = cipher.encrypt(block)
            chunk = data[i:i + 16]
            out.extend(a ^ b for a, b in zip(chunk, ks))
        return bytes(out)

    def _tag(self, header, aad, ct):
        msg = (header + self._le64(len(aad)) + aad +
               self._le64(len(ct)) + ct)
        return hmac.new(self.mac_key, msg, hashlib.sha256).digest()

    def encrypt(self, plaintext, aad=b""):
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        if isinstance(aad, str):
            aad = aad.encode()
        self._maybe_rotate(len(plaintext))
        nonce = os.urandom(NONCE_SIZE)
        header = MAGIC + self.commit + nonce
        ct = self._ctr(nonce, plaintext)
        return header + ct + self._tag(header, aad, ct)

    def decrypt(self, blob, aad=b""):
        if isinstance(aad, str):
            aad = aad.encode()
        if len(blob) < OVERHEAD_R or not hmac.compare_digest(blob[:MAGIC_SIZE], MAGIC):
            raise ValueError("Geçersiz RAES-R formatı")
        commit = blob[MAGIC_SIZE:MAGIC_SIZE + COMMIT_SIZE]
        nonce = blob[MAGIC_SIZE + COMMIT_SIZE:MAGIC_SIZE + COMMIT_SIZE + NONCE_SIZE]
        ct = blob[MAGIC_SIZE + COMMIT_SIZE + NONCE_SIZE:-32]
        tag = blob[-32:]
        if not hmac.compare_digest(commit, self.commit):
            raise ValueError("Key commitment başarısız")
        header = blob[:MAGIC_SIZE + COMMIT_SIZE + NONCE_SIZE]
        if not hmac.compare_digest(tag, self._tag(header, aad, ct)):
            raise ValueError("HMAC doğrulama başarısız")
        return self._ctr(nonce, ct)
