#!/usr/bin/env python3
"""fwcheck control server — the reference endpoint fwcheck measures against.

A small, stdlib-only HTTPS service on edge-server-1. It is intentionally
public (like speed.cloudflare.com): anyone may measure against it, so it
caps every response and keeps no client state.

Endpoints (all under https://your-server.example:8443):
  GET  /health          {"status": "ok", "version": ...} — liveness probe
  GET  /                small reference page — "does a real page load?"
  GET  /dl?bytes=N      stream N bytes in 64 KiB chunks (max 16 MB)
  POST /up              read the body, return {"received": N} (max 16 MB)
  GET  /tls             {"tls_version": ..., "cipher": ..., "cert_not_after": ...}


Local testing without a certificate:
  python3 fwcheck-server.py --http-localhost
binds plain HTTP on 127.0.0.1 only. Development/testing only — never
expose plain HTTP publicly.

Run as a systemd unit (fwcheck-server.service) with the ZeroSSL cert for
your-server.example. Logs go to stdout (journald).
"""

import argparse
import json
import os
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

VERSION = "0.3.1"
MAX_DOWNLOAD_BYTES = 16 * 1024 * 1024
MAX_UPLOAD_BYTES = 16 * 1024 * 1024
CHUNK = 64 * 1024
PAYLOAD = b"f" * CHUNK  # deterministic filler; content is never interpreted


def _json(handler, code, obj):
    body = json.dumps(obj).encode()
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)



class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep logs one line per request
        sys.stdout.write("%s - %s\n" % (self.address_string(), fmt % args))
        sys.stdout.flush()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/health":
            _json(self, 200, {"status": "ok", "version": VERSION})
        elif path == "/":
            body = (
                "<!DOCTYPE html><html><head><title>fwcheck control server</title>"
                "</head><body><h1>fwcheck control server</h1>"
                "<p>version %s — reference endpoint for the fwcheck "
                "firewall diagnostic.</p></body></html>" % VERSION
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/dl":
            try:
                n = int(parse_qs(parsed.query).get("bytes", ["0"])[0])
            except ValueError:
                _json(self, 400, {"error": "bytes must be an integer"})
                return
            if n <= 0 or n > MAX_DOWNLOAD_BYTES:
                _json(self, 400, {"error": "bytes must be 1..%d" % MAX_DOWNLOAD_BYTES})
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(n))
            self.end_headers()
            remaining = n
            while remaining > 0:
                take = min(CHUNK, remaining)
                self.wfile.write(PAYLOAD[:take])
                remaining -= take
        elif path == "/tls":
            cipher = self.connection.cipher()
            cert = self.connection.getpeercert()
            _json(self, 200, {
                "tls_version": cipher[1] if cipher else None,
                "cipher": cipher[0] if cipher else None,
                "client_cert_present": bool(cert),
            })
        else:
            _json(self, 404, {"error": "unknown endpoint"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/up":
            _json(self, 404, {"error": "unknown endpoint"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            _json(self, 400, {"error": "bad Content-Length"})
            return
        if length < 0 or length > MAX_UPLOAD_BYTES:
            _json(self, 400, {"error": "body must be 0..%d bytes" % MAX_UPLOAD_BYTES})
            return
        received = 0
        while received < length:
            chunk = self.rfile.read(min(CHUNK, length - received))
            if not chunk:
                break
            received += len(chunk)
        _json(self, 200, {"received": received})


def main():
    ap = argparse.ArgumentParser(description="fwcheck control server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", default="/etc/ssl/edge/le-fullchain.crt")
    ap.add_argument("--key", default="/etc/ssl/edge/le.key")
    ap.add_argument("--http-localhost", action="store_true",
                    help="DEV ONLY: plain HTTP on 127.0.0.1, no "
                         "certificate — local testing, never expose "
                         "publicly")
    args = ap.parse_args()

    if args.http_localhost:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
        print("fwcheck-server %s DEV plain HTTP on http://127.0.0.1:%d "
              "(local testing only)" % (VERSION, args.port), flush=True)
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        server = ThreadingHTTPServer((args.host, args.port), Handler)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        print("fwcheck-server %s listening on https://%s:%d"
              % (VERSION, args.host, args.port), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
