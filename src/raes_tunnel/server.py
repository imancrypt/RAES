"""Tünel sunucusu: şifreli istemciden alıp sabit hedefe (host:port) iletir."""

import asyncio
from typing import Tuple

from .protocol import (C2S, S2C, HELLO, HELLO_ACK, TunnelError,
                       TunnelSession, dec_pump, enc_pump, decrypt_frame,
                       read_frame, send_frame)


async def handle_client(reader: asyncio.StreamReader,
                        writer: asyncio.StreamWriter,
                        psk: bytes,
                        target: Tuple[str, int],
                        backend: str) -> None:
    target_writer = None
    try:
        head, sid, direction, seq, blob = await read_frame(reader)
        if direction != C2S or seq != 0:
            raise TunnelError("Geçersiz handshake çerçevesi")

        session = TunnelSession(psk, sid, backend)
        hello = decrypt_frame(session.c2s, head, blob, sid, C2S, session.seq_c2s)
        if hello != HELLO:
            raise TunnelError("Handshake doğrulanamadı")

        target_reader, target_writer = await asyncio.open_connection(*target)
        await send_frame(writer, session.s2c, HELLO_ACK, sid, S2C,
                         session.seq_s2c[0])
        session.seq_s2c[0] += 1

        await asyncio.gather(
            dec_pump(reader, target_writer, session.c2s, sid, C2S, session.seq_c2s),
            enc_pump(target_reader, writer, session.s2c, sid, S2C, session.seq_s2c),
        )
    except (TunnelError, OSError, ValueError, asyncio.IncompleteReadError):
        pass
    finally:
        for w in (writer, target_writer):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


async def run_server(listen_host: str, listen_port: int,
                     target_host: str, target_port: int,
                     psk: bytes, backend: str) -> None:
    target = (target_host, target_port)

    async def handler(r, w):
        await handle_client(r, w, psk, target, backend)

    server = await asyncio.start_server(handler, listen_host, listen_port)
    async with server:
        print(f"[server] {listen_host}:{listen_port} -> {target_host}:{target_port} "
              f"({backend}) dinleniyor")
        await server.serve_forever()
