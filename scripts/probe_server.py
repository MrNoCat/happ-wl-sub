"""Operator's loopback benchmark endpoint. Put behind a restricted TLS reverse proxy."""

import argparse
import hashlib
import os
import re
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BYTES = 8 * 2**20


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10

    def log_message(self, *args):
        pass

    def answer(self, status, payload=b""):
        self.send_response(status)
        self.send_header("Cache-Control", "no-store, no-transform")
        self.send_header("Content-Type", "application/octet-stream")
        challenge = self.headers.get("X-Probe", "")
        if re.fullmatch("[a-f0-9]{32}", challenge):
            self.send_header("X-Probe", challenge)
        if status != 204:
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-SHA256", hashlib.sha256(payload).hexdigest())
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def do_HEAD(self):
        if self.path != "/health":
            self.send_error(404)
            return
        self.answer(204)

    def do_GET(self):
        if self.path == "/health":
            self.answer(204)
            return
        match = re.fullmatch(r"/download\?bytes=(\d{1,8})", self.path)
        if not match or not 1 <= int(match[1]) <= MAX_BYTES:
            self.send_error(400)
            return
        self.answer(200, os.urandom(int(match[1])))

    def do_POST(self):
        size = self.headers.get("Content-Length", "")
        if (
            self.path != "/upload"
            or self.headers.get("Transfer-Encoding")
            or not re.fullmatch(r"\d{1,8}", size)
            or not 1 <= int(size) <= MAX_BYTES
        ):
            self.send_error(400)
            return
        body = self.rfile.read(int(size))
        if len(body) != int(size):
            self.send_error(400)
            return
        self.answer(200, hashlib.sha256(body).hexdigest().encode())


def serve(port, cert=None, key=None):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", default=9090, type=int)
    args = parser.parse_args()
    with serve(args.port) as httpd:
        httpd.serve_forever()
