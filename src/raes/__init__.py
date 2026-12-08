"""RAES — production paket.

    from raes import RAES
    c = RAES()
    blob = c.encrypt("mesaj", "aad")
    print(c.decrypt(blob, "aad"))
"""

from .api import KEY_SIZE, RAES, RAES6, RAESR
from .constants import (
    COMMIT_SIZE, MAX_BYTES, MAX_MESSAGES, NONCE_SIZE,
    OVERHEAD_R, OVERHEAD_V6,
)
try:
    from .v6 import RAESV6, generate_v6_key
except ImportError:  # cryptography kurulu değilse C yedeği kullanılabilir
    RAESV6 = None
    generate_v6_key = None

__version__ = "6.0.0"

__all__ = [
    "RAES", "RAES6", "RAESR", "KEY_SIZE",
    "NONCE_SIZE", "COMMIT_SIZE", "OVERHEAD_V6", "OVERHEAD_R",
    "MAX_MESSAGES", "MAX_BYTES", "__version__",
]
if RAESV6 is not None:
    __all__ += ["RAESV6", "generate_v6_key"]
