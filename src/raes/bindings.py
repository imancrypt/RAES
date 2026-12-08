"""C kütüphaneleri için ctypes bağlaması.

Kütüphaneler `make` tarafından depo kökündeki `lib/` klasörüne yazılır.
Kurulu pakette `RAES_LIB_DIR` ortam değişkeni veya paket içi `.so` kullanılır.
"""

import ctypes
import os
import sys
from pathlib import Path

from .constants import KEY_SIZE, OVERHEAD_V6, OVERHEAD_R

U8P = ctypes.POINTER(ctypes.c_ubyte)


def _lib_path(filename: str) -> Path:
    env = os.environ.get("RAES_LIB_DIR")
    if env:
        candidate = Path(env) / filename
        if candidate.exists():
            return candidate
        raise FileNotFoundError(f"RAES_LIB_DIR içinde {filename} bulunamadı: {env}")

    candidates = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bundle = Path(sys._MEIPASS)
        candidates += [bundle / filename, bundle / "lib" / filename]
    candidates += [
        Path(__file__).resolve().parents[2] / "lib" / filename,  # kaynak depo
        Path(__file__).resolve().parent / filename,               # kurulu paket
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise FileNotFoundError(
        f"{filename} bulunamadı. Depo kökünde `make` çalıştırın "
        f"(çıktı: lib/{filename})."
    )


_LIB_CACHE = {}


def _get_lib(filename: str):
    """Kütüphaneyi ilk kullanımda yükler (cross-platform fallback için)."""
    if filename not in _LIB_CACHE:
        _LIB_CACHE[filename] = ctypes.CDLL(str(_lib_path(filename)))
    return _LIB_CACHE[filename]


class RAES6_CTX(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_ubyte * KEY_SIZE),
        ("messages", ctypes.c_uint64),
        ("bytes_total", ctypes.c_uint64),
        ("rotations", ctypes.c_uint64),
    ]


class RAES_RKSS_KEYS(ctypes.Structure):
    _fields_ = [("rk", (ctypes.c_ubyte * 64) * 16)]


class RAESR_CTX(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_ubyte * KEY_SIZE),
        ("rkss", RAES_RKSS_KEYS),
        ("mac_key", ctypes.c_ubyte * 32),
        ("commit", ctypes.c_ubyte * 32),
        ("messages", ctypes.c_uint64),
        ("bytes_total", ctypes.c_uint64),
        ("rotations", ctypes.c_uint64),
    ]


assert ctypes.sizeof(RAES6_CTX) == 56
assert ctypes.sizeof(RAESR_CTX) == 1144


def _bind(lib, prefix, ctx_type):
    gen = getattr(lib, prefix + "_generate_key")
    gen.argtypes = [ctypes.c_uint64, U8P]
    gen.restype = ctypes.c_int
    init = getattr(lib, prefix + "_ctx_init")
    init.argtypes = [ctypes.POINTER(ctx_type), U8P]
    init.restype = ctypes.c_int
    sig = [ctypes.POINTER(ctx_type), U8P, ctypes.c_size_t,
           U8P, ctypes.c_size_t, U8P, ctypes.POINTER(ctypes.c_size_t)]
    enc = getattr(lib, prefix + "_ctx_encrypt")
    enc.argtypes = sig
    enc.restype = ctypes.c_int
    dec = getattr(lib, prefix + "_ctx_decrypt")
    dec.argtypes = sig
    dec.restype = ctypes.c_int
    free = getattr(lib, prefix + "_ctx_free")
    free.argtypes = [ctypes.POINTER(ctx_type)]
    free.restype = None
    return gen, init, enc, dec, free


B6 = ("raes6", RAES6_CTX, OVERHEAD_V6, "libraes_v6.so")
BR = ("raesr", RAESR_CTX, OVERHEAD_R, "libraesr.so")


def _buf(data: bytes):
    n = max(1, len(data))
    return (ctypes.c_ubyte * n)(*data) if data else (ctypes.c_ubyte * n)()


class _Base:
    """Durumlu context: gönderen/alıcı aynı sırayla encrypt/decrypt çağırmalı."""

    def __init__(self, spec, key=None, seed=0):
        prefix, ctx_type, overhead, filename = spec
        self._gen, self._init, self._enc, self._dec, self._free = _bind(
            _get_lib(filename), prefix, ctx_type)
        self._ctx = ctx_type()
        self.overhead = overhead
        if key is None:
            key = (ctypes.c_ubyte * KEY_SIZE)()
            if self._gen(ctypes.c_uint64(seed), key) != 0:
                raise RuntimeError("Anahtar üretimi başarısız")
            key = bytes(key)
        if len(key) != KEY_SIZE:
            raise ValueError("Anahtar 32 bayt olmalı")
        if self._init(ctypes.byref(self._ctx), _buf(key)) != 0:
            raise RuntimeError("Context başlatılamadı")

    def encrypt(self, plaintext, aad=b"") -> bytes:
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        if isinstance(aad, str):
            aad = aad.encode()
        out = (ctypes.c_ubyte * (len(plaintext) + self.overhead))()
        n = ctypes.c_size_t(0)
        r = self._enc(ctypes.byref(self._ctx), _buf(plaintext), len(plaintext),
                      _buf(aad), len(aad), out, ctypes.byref(n))
        if r < 0:
            raise RuntimeError("Encryption failed")
        return bytes(out[:n.value])

    def decrypt(self, blob: bytes, aad=b"") -> bytes:
        if isinstance(aad, str):
            aad = aad.encode()
        if len(blob) < self.overhead:
            raise ValueError("Geçersiz şifreli veri")
        out = (ctypes.c_ubyte * max(1, len(blob) - self.overhead))()
        n = ctypes.c_size_t(0)
        r = self._dec(ctypes.byref(self._ctx), _buf(blob), len(blob),
                      _buf(aad), len(aad), out, ctypes.byref(n))
        if r < 0:
            raise ValueError("Doğrulama başarısız: key/nonce/AAD/ciphertext uyuşmuyor")
        return bytes(out[:n.value])

    @property
    def rotations(self):
        return self._ctx.rotations

    def __del__(self):
        try:
            self._free(ctypes.byref(self._ctx))
        except Exception:
            pass


class RAES6(_Base):
    """RFC 8452 AES-256-GCM-SIV (C backend)."""
    def __init__(self, key=None, seed=0):
        super().__init__(B6, key, seed)


class RAESR(_Base):
    """Riemann RKSS-256 + HMAC-SHA256 AEAD (C backend)."""
    def __init__(self, key=None, seed=0):
        super().__init__(BR, key, seed)
