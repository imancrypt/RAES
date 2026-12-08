"""Tek kullanıcı arayüzü: backend seçimi otomatik ve tutarlı."""

from .bindings import RAES6, RAESR, KEY_SIZE
from .constants import OVERHEAD_R, OVERHEAD_V6

_BACKENDS = {"riemann", "r", "v6", "gcmsiv"}


class RAES:
    """RAES AEAD context'i.

    backend="riemann" -> C libraesr.so (RKSS-256 + HMAC-SHA256)
    backend="v6"      -> cryptography AESGCMSIV (yoksa C libraes_v6.so)

    Context durumludur: gönderen ve alıcı aynı sırayla encrypt/decrypt
    çağırmalıdır.
    """

    def __init__(self, backend="riemann", key=None, seed=0):
        backend = str(backend).lower()
        if backend not in _BACKENDS:
            raise ValueError(f"backend '{backend}' yok; seçenekler: {sorted(_BACKENDS)}")
        self.backend = backend
        self.overhead = OVERHEAD_R if backend in ("riemann", "r") else OVERHEAD_V6

        if backend in ("riemann", "r"):
            try:
                self._c = RAESR(key=key, seed=seed)
                self.implementation = "C/libraesr"
            except (FileNotFoundError, OSError):
                from .riemann_py import RAESR as RAESR_PY
                self._c = RAESR_PY(key=key, seed=seed)
                self.implementation = "pure-Python/RKSS-256"
        else:
            try:
                from .v6 import RAESV6, generate_v6_key
                self._c = RAESV6(key if key is not None else generate_v6_key(seed))
                self.implementation = "cryptography/AESGCMSIV"
            except ImportError:
                self._c = RAES6(key=key, seed=seed)
                self.implementation = "C/libraes_v6"

    def encrypt(self, plaintext, aad=b"") -> bytes:
        return self._c.encrypt(plaintext, aad)

    def decrypt(self, blob: bytes, aad=b"") -> bytes:
        return self._c.decrypt(blob, aad)

    @property
    def rotations(self):
        return self._c.rotations


__all__ = ["RAES", "RAES6", "RAESR", "KEY_SIZE"]
