"""The launcher: ``python -m operator_console [--host 127.0.0.1|::1] [--port N]`` (plan item 224).

Accepts only the loopback hosts; any other value (0.0.0.0, a LAN address, a name, nothing) ends
non-zero before anything listens and before a token exists. Makes 32 random bytes of token, prints
``http://<host>:<port>/#token=<token>`` (an IPv6 host in brackets) and serves the app on that
address with uvicorn.
"""

from __future__ import annotations

import argparse
import secrets
import sys

ACCEPTED_HOSTS = ("127.0.0.1", "::1")
DEFAULT_PORT = 8765


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m operator_console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)
    if args.host not in ACCEPTED_HOSTS:
        print(f"refused: --host is one of {', '.join(ACCEPTED_HOSTS)}, not {args.host!r}",
              file=sys.stderr)
        return 2
    if not 1 <= args.port <= 65535:
        print("refused: --port is between 1 and 65535", file=sys.stderr)
        return 2

    import uvicorn

    from operator_console.app import create_app

    token = secrets.token_urlsafe(32)
    shown = f"[{args.host}]" if ":" in args.host else args.host
    print(f"http://{shown}:{args.port}/#token={token}", flush=True)
    uvicorn.run(create_app(token=token, port=args.port), host=args.host, port=args.port,
                log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
