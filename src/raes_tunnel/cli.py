#!/usr/bin/env python3
"""`raes-tunnel` komut satırı arayüzü."""

import argparse
import asyncio
import sys

from .client import run_client
from .crypto import generate_psk, load_psk, save_psk
from .server import run_server

BACKENDS = ("riemann", "v6")


def endpoint(value: str):
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit():
        raise argparse.ArgumentTypeError("HOST:PORT biçiminde olmalı")
    return host or "127.0.0.1", int(port)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="raes-tunnel",
                                description="RAES ile şifreli TCP tüneli")
    sub = p.add_subparsers(dest="command", required=True)

    k = sub.add_parser("keygen", help="32 baytlık PSK üret")
    k.add_argument("--out", default="pskey.txt")

    s = sub.add_parser("server", help="şifreli tünel sunucusu")
    s.add_argument("--listen", type=endpoint, default=endpoint("0.0.0.0:8443"))
    s.add_argument("--target", type=endpoint, required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--backend", choices=BACKENDS, default="riemann")

    c = sub.add_parser("client", help="yerel portu tünele bağla")
    c.add_argument("--listen", type=endpoint, default=endpoint("127.0.0.1:8080"))
    c.add_argument("--server", type=endpoint, required=True)
    c.add_argument("--key", required=True)
    c.add_argument("--backend", choices=BACKENDS, default="riemann")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "keygen":
            save_psk(args.out, generate_psk())
            print(f"PSK oluşturuldu: {args.out} (32 bayt hex) — güvenli saklayın")
            return 0

        psk = load_psk(args.key)
        if args.command == "server":
            asyncio.run(run_server(*args.listen, *args.target, psk, args.backend))
        else:
            asyncio.run(run_client(*args.listen, *args.server, psk, args.backend))
    except (KeyboardInterrupt, ValueError, OSError) as exc:
        print(f"hata: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
