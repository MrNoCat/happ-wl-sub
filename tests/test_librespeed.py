import base64
import http.client
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scripts import benchmark, profiles

PUBLIC = "https://amsspeed.sharktech.net"
URI = "vless://11111111-2222-4333-8444-555555555555@vpn.example.org:443?security=tls&sni=vpn.example.org&fp=qq#Test"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/backend/empty.php?r="):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store, no-cache")
            self.end_headers()
            return
        if not self.path.startswith("/backend/garbage.php?ckSize=1&r="):
            self.send_error(404)
            return
        size = 2**20 + self.server.extra
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(f"{size:x}\r\n".encode() + os.urandom(size) + b"\r\n0\r\n\r\n")
        self.close_connection = True

    def do_POST(self):
        n = int(self.headers["Content-Length"])
        self.server.uploaded = len(self.rfile.read(n))
        self.do_GET()


class LibreSpeed(unittest.TestCase):
    def test_control_retries_then_aborts_without_counting_a_node(self):
        from unittest.mock import patch

        probe = benchmark.make_probe(PUBLIC, 5)
        with (
            patch("scripts.benchmark.http.client.HTTPSConnection"),
            patch.object(probe, "request", side_effect=TimeoutError) as request,
            patch("scripts.benchmark.time.sleep"),
        ):
            with self.assertRaises(RuntimeError):
                probe.check_service()
            self.assertEqual(request.call_count, 2)

    def test_sub_txt_updates_and_auto_uses_204(self):
        node = profiles.parse(URI)
        files = profiles.render([node], PUBLIC)
        self.assertTrue(files["sub.txt"].startswith(b"#profile-update-interval: 2\nvless://"))
        self.assertEqual(
            base64.b64decode(files["sub_base64.txt"]), files["sub.txt"].split(b"\n", 1)[1]
        )
        cfg = json.loads(files["sub_auto.json"])[0]
        self.assertTrue(
            cfg["burstObservatory"]["pingConfig"]["destination"].endswith("/generate_204")
        )
        profiles.validate(files, PUBLIC)

    def test_librespeed_size_and_upload(self):
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                probe = benchmark.LibreSpeedProbe(PUBLIC, 3, None)
                from contextlib import closing

                probe.tunnel = lambda port: closing(
                    http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                )
                port = server.server_port
                server.extra = 0
                self.assertGreater(probe.ping(port)[1], 0)
                self.assertGreater(probe.speed(port, 2**20, False), 0)
                self.assertGreater(probe.speed(port, 65536, True), 0)
                self.assertEqual(server.uploaded, 65536)
                for extra in (-1, 1):
                    server.extra = extra
                    with self.assertRaises(benchmark.BadResponse):
                        probe.speed(port, 2**20, False)
            finally:
                server.shutdown()

    def test_declared_public_probe_only(self):
        self.assertIsInstance(benchmark.make_probe(PUBLIC, 5), benchmark.LibreSpeedProbe)
        self.assertIs(type(benchmark.make_probe("https://probe.example.org", 5)), benchmark.Probe)
