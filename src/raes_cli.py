#!/usr/bin/env python3
"""RAES tek dosyalık CLI giriş noktası (PyInstaller için)."""

import argparse
import asyncio
import sys

from raes import RAES
from raes_tunnel.cli import endpoint
from raes_tunnel.client import run_client
from raes_tunnel.crypto import generate_psk, load_psk, save_psk
from raes_tunnel.server import run_server

BACKENDS = ("riemann", "v6")


def build_parser():
    p = argparse.ArgumentParser(prog="raes", description="RAES-256 güvenli AEAD + tünel")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="32 bayt PSK üret")
    k.add_argument("--out", default="pskey.txt")

    e = sub.add_parser("encrypt", help="metni şifrele (hex çıktı)")
    e.add_argument("--text", required=True)
    e.add_argument("--key", required=True, help="hex anahtar veya PSK dosyası")
    e.add_argument("--aad", default="")
    e.add_argument("--backend", choices=BACKENDS, default="riemann")

    d = sub.add_parser("decrypt", help="hex blob'u çöz")
    d.add_argument("--blob", required=True)
    d.add_argument("--key", required=True, help="hex anahtar veya PSK dosyası")
    d.add_argument("--aad", default="")
    d.add_argument("--backend", choices=BACKENDS, default="riemann")

    s = sub.add_parser("server", help="şifreli tünel sunucusu")
    s.add_argument("--listen", type=endpoint, default=endpoint("0.0.0.0:8443"))
    s.add_argument("--target", type=endpoint, required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--backend", choices=BACKENDS, default="riemann")

    c = sub.add_parser("client", help="şifreli tünel istemcisi")
    c.add_argument("--listen", type=endpoint, default=endpoint("127.0.0.1:8080"))
    c.add_argument("--server", type=endpoint, required=True)
    c.add_argument("--key", required=True)
    c.add_argument("--backend", choices=BACKENDS, default="riemann")
    return p


def _key(value: str) -> bytes:
    try:
        return load_psk(value)
    except (OSError, ValueError):
        return bytes.fromhex(value.strip())


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "keygen":
            save_psk(args.out, generate_psk())
            print(f"PSK oluşturuldu: {args.out}")
            return 0

        if args.cmd in ("encrypt", "decrypt"):
            cipher = RAES(backend=args.backend, key=_key(args.key))
            if args.cmd == "encrypt":
                print(cipher.encrypt(args.text, args.aad).hex())
            else:
                print(cipher.decrypt(bytes.fromhex(args.blob), args.aad).decode("utf-8"))
            return 0

        psk = load_psk(args.key)
        if args.cmd == "server":
            asyncio.run(run_server(*args.listen, *args.target, psk, args.backend))
        else:
            asyncio.run(run_client(*args.listen, *args.server, psk, args.backend))
    except (KeyboardInterrupt, ValueError, OSError, UnicodeDecodeError) as exc:
        print(f"hata: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
