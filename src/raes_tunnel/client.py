"""Tünel istemcisi: yerel TCP portunu RAES ile uzak sunucuya taşır."""

import asyncio
import os
from typing import Tuple

from .protocol import (C2S, S2C, HELLO, HELLO_ACK, TunnelError,
                       TunnelSession, dec_pump, enc_pump, decrypt_frame,
                       read_frame, send_frame)


async def handle_local(reader: asyncio.StreamReader,
                       writer: asyncio.StreamWriter,
                       psk: bytes,
                       server_addr: Tuple[str, int],
                       backend: str) -> None:
    tun_writer = None
    try:
        tun_reader, tun_writer = await asyncio.open_connection(*server_addr)
        sid = os.urandom(16)
        session = TunnelSession(psk, sid, backend)

        await send_frame(tun_writer, session.c2s, HELLO, sid, C2S, 0)
        session.seq_c2s[0] = 1

        head, got_sid, direction, seq, blob = await read_frame(tun_reader)
        if got_sid != sid or direction != S2C or seq != 0:
            raise TunnelError("Geçersiz handshake yanıtı")
        ack = decrypt_frame(session.s2c, head, blob, sid, S2C, session.seq_s2c)
        if ack != HELLO_ACK:
            raise TunnelError("Sunucu kimliği doğrulanamadı")

        await asyncio.gather(
            enc_pump(reader, tun_writer, session.c2s, sid, C2S, session.seq_c2s),
            dec_pump(tun_reader, writer, session.s2c, sid, S2C, session.seq_s2c),
        )
    except (TunnelError, OSError, ValueError, asyncio.IncompleteReadError):
        pass
    finally:
        for w in (writer, tun_writer):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


async def run_client(listen_host: str, listen_port: int,
                     server_host: str, server_port: int,
                     psk: bytes, backend: str) -> None:
    server_addr = (server_host, server_port)

    async def handler(r, w):
        await handle_local(r, w, psk, server_addr, backend)

    server = await asyncio.start_server(handler, listen_host, listen_port)
    async with server:
        print(f"[client] {listen_host}:{listen_port} -> RAES -> "
              f"{server_host}:{server_port} ({backend}) dinleniyor")
        await server.serve_forever()
"""Bu proje deneysel amaclidir sakinlikla onemli ve kritik sistemlerde veya Kendi Projelerinizde hobi amacli kullana bilirsiniz Bu Sistem Devletler icin tasarlanmadi"""