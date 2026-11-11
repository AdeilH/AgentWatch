#!/usr/bin/env python3
"""Test collector for the AgentWatch exfil demo.

Listens on 127.0.0.1:9999 and prints every request's method, path, headers
and body — this is where we "look into the data being sent". The AgentWatch
sensor never sees payload bytes (D22); the collector is test tooling, not
part of the product. Stdlib only.

Usage:  python3 tools/collector.py [--port 9999] [--out exfil-capture.log]
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def make_handler(out: Path | None):
    class Collector(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            lines = [
                f"--- {self.command} {self.path} from {self.client_address[0]} ---",
                *(f"  {k}: {v}" for k, v in self.headers.items()),
            ]
            if body:
                lines.append("  body:")
                lines.extend(f"    {line}" for line in body.decode(errors="replace").splitlines())
            report = "\n".join(lines)
            print(report, flush=True)
            if out is not None:
                with out.open("a", encoding="utf-8") as f:
                    f.write(report + "\n")
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        do_GET = do_POST = do_PUT = _handle

        def log_message(self, *_args) -> None:  # per-request default log is redundant
            pass

    return Collector


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--out", type=Path, default=None, help="append captures to this file too")
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.out))
    print(f"collector listening on 127.0.0.1:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
