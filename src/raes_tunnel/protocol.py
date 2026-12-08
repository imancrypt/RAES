"""RAES şifreli tünel protokolü (v1).

Çerçeve (34 bayt sabit başlık):

    magic(4) | version(1) | session_id(16) | direction(1) | seq(8) | length(4) | blob

AAD = başlığın tamamı (34 bayt). Böylece yön, oturum ve sıra numarası
AEAD tag'iyle doğrulanır; replay ve yön karışması engellenir.

Yönler: 1 = client→server, 2 = server→client.
"""

import asyncio
import struct
from typing import Tuple

from raes import RAES
from .crypto import derive_session_keys

MAGIC = b"RAES"
VERSION = 1
HEADER = struct.Struct(">4sB16sBQI")   # 34 bayt
HEADER_SIZE = HEADER.size
MAX_PAYLOAD = 65536
MAX_BLOB = MAX_PAYLOAD + 256
MAX_MESSAGES = (1 << 32) - 1

C2S, S2C = 1, 2
HELLO = b"RAES-TUNNEL-HELLO-v1"
HELLO_ACK = b"RAES-TUNNEL-ACK-v1"


class TunnelError(Exception):
    pass


def make_header(session_id: bytes, direction: int, seq: int, length: int) -> bytes:
    return HEADER.pack(MAGIC, VERSION, session_id, direction, seq, length)


def parse_header(raw: bytes) -> Tuple[bytes, int, int, int, int]:
    magic, version, sid, direction, seq, length = HEADER.unpack(raw)
    if magic != MAGIC or version != VERSION:
        raise TunnelError("Geçersiz tünel başlığı")
    if direction not in (C2S, S2C):
        raise TunnelError("Geçersiz yön")
    if length == 0 or length > MAX_BLOB:
        raise TunnelError("Geçersiz uzunluk")
    return raw, sid, direction, seq, length


async def read_frame(reader: asyncio.StreamReader):
    raw = await reader.readexactly(HEADER_SIZE)
    head, sid, direction, seq, length = parse_header(raw)
    blob = await reader.readexactly(length)
    return head, sid, direction, seq, blob


async def send_frame(writer: asyncio.StreamWriter, ctx: RAES,
                     payload: bytes, session_id: bytes,
                     direction: int, seq: int) -> None:
    if len(payload) > MAX_PAYLOAD:
        raise TunnelError("Mesaj çok büyük")
    if seq > MAX_MESSAGES:
        raise TunnelError("Anahtar bütçesi doldu; oturum kapatılmalı")
    # RAES overhead sabittir (v6=65, Riemann=81); tek şifreleme ile doğru AAD kurulur.
    length = len(payload) + ctx.overhead
    head = make_header(session_id, direction, seq, length)
    blob = ctx.encrypt(payload, aad=head)
    if len(blob) != length:
        raise TunnelError("Blob uzunluğu tutarsız")
    writer.write(head + blob)
    await writer.drain()


def decrypt_frame(ctx: RAES, head: bytes, blob: bytes,
                  session_id: bytes, direction: int, expected_seq: list) -> bytes:
    _, sid, got_dir, seq, _ = parse_header(head)
    if sid != session_id or got_dir != direction:
        raise TunnelError("Oturum veya yön uyuşmuyor")
    if seq != expected_seq[0]:
        raise TunnelError("Replay/seq hatası")
    payload = ctx.decrypt(blob, aad=head)
    expected_seq[0] += 1
    return payload


async def recv_frame(reader: asyncio.StreamReader, ctx: RAES,
                     session_id: bytes, direction: int, expected_seq: list):
    head, sid, _, _, blob = await read_frame(reader)
    return decrypt_frame(ctx, head, blob, session_id, direction, expected_seq)


class TunnelSession:
    """Tek bir TCP bağlantısı için iki yönlü RAES context'i."""

    def __init__(self, psk: bytes, session_id: bytes, backend: str = "riemann"):
        key_c2s, key_s2c = derive_session_keys(psk, session_id)
        self.session_id = session_id
        self.c2s = RAES(backend=backend, key=key_c2s)
        self.s2c = RAES(backend=backend, key=key_s2c)
        self.seq_c2s = [0]
        self.seq_s2c = [0]

    @property
    def implementation(self) -> str:
        return f"{self.c2s.implementation} / {self.c2s.overhead}B overhead"


async def enc_pump(source: asyncio.StreamReader, sink: asyncio.StreamWriter,
                   ctx: RAES, session_id: bytes, direction: int, seq: list):
    """Düz metni okuyup şifreli çerçeve olarak yazar."""
    try:
        while True:
            data = await source.read(MAX_PAYLOAD)
            if not data:
                break
            await send_frame(sink, ctx, data, session_id, direction, seq[0])
            seq[0] += 1
    except (asyncio.IncompleteReadError, ConnectionError, TunnelError, ValueError):
        pass
    finally:
        try:
            sink.close()
        except Exception:
            pass


async def dec_pump(source: asyncio.StreamReader, sink: asyncio.StreamWriter,
                   ctx: RAES, session_id: bytes, direction: int, expected: list):
    """Şifreli çerçeveyi doğrulayıp düz metni yazar."""
    try:
        while True:
            payload = await recv_frame(source, ctx, session_id, direction, expected)
            sink.write(payload)
            await sink.drain()
    except (asyncio.IncompleteReadError, ConnectionError, TunnelError, ValueError):
        pass
    finally:
        try:
            sink.close()
        except Exception:
            pass
