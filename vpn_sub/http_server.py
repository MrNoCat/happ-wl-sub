"""
Optional lightweight stdlib HTTP subscription server for Russian VPS / Docker deployment.
Serves all 7 feeds + backward-compatible root URLs with Happ & Incy HTTP response headers,
ETag caching, strict path allow-listing, and per-IP rate limiting.
"""

from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import urllib.parse

from .config import AppConfig
from .security import DomainRateLimiter


ALLOWED_FILES: dict[str, tuple[str, str]] = {
    "/sub.txt": ("sub.txt", "text/plain; charset=utf-8"),
    "/sub_base64.txt": ("sub_base64.txt", "text/plain; charset=utf-8"),
    "/sub_auto_x26.json": ("sub_auto_x26.json", "application/json; charset=utf-8"),
    "/sub_auto.json": ("sub_auto.json", "application/json; charset=utf-8"),
    "/status.json": ("status.json", "application/json; charset=utf-8"),
    "/report.md": ("report.md", "text/markdown; charset=utf-8"),
    "/manifest.json": ("manifest.json", "application/json; charset=utf-8"),
    "/feeds/checksums.sha256": (os.path.join("feeds", "checksums.sha256"), "text/plain; charset=utf-8"),
}

for _feed in ("main", "fast", "stable", "vless", "hysteria2", "lte", "auto"):
    ALLOWED_FILES[f"/feeds/{_feed}.txt"] = (os.path.join("feeds", f"{_feed}.txt"), "text/plain; charset=utf-8")
    ALLOWED_FILES[f"/feeds/{_feed}_b64.txt"] = (os.path.join("feeds", f"{_feed}_b64.txt"), "text/plain; charset=utf-8")
    ALLOWED_FILES[f"/feeds/{_feed}_x26.json"] = (os.path.join("feeds", f"{_feed}_x26.json"), "application/json; charset=utf-8")
    ALLOWED_FILES[f"/feeds/{_feed}_legacy.json"] = (os.path.join("feeds", f"{_feed}_legacy.json"), "application/json; charset=utf-8")


def create_subscription_server(repo_dir: str, cfg: AppConfig, host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    abs_repo = os.path.abspath(repo_dir)
    limiter = DomainRateLimiter(max_per_sec=5.0)
    title_b64 = "base64:" + base64.b64encode(cfg.profile_title.encode("utf-8")).decode("ascii")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args):
            return  # Keep logs quiet & avoid leaking query params

        def _send_happ_headers(self):
            self.send_header("Profile-Title", title_b64)
            self.send_header("Profile-Update-Interval", "2")
            self.send_header("Subscription-Userinfo", "upload=0; download=0; total=0; expire=0")
            self.send_header("ping-type", "proxy-head")
            self.send_header("proxy-ping-mode", "default")
            self.send_header("subscription-autoconnect", "1")
            self.send_header("subscription-autoconnect-type", "lowestdelay")
            self.send_header("check-url-via-proxy", cfg.check_url)
            self.send_header("Cache-Control", "public, max-age=120")

        def do_HEAD(self):
            self._handle(head_only=True)

        def do_GET(self):
            self._handle(head_only=False)

        def _handle(self, head_only: bool):
            client_ip = self.client_address[0] if self.client_address else "unknown"
            limiter.wait(client_ip)
            path = urllib.parse.urlsplit(self.path).path

            if path == "/healthz":
                body = b'{"status":"ok"}\n'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)
                return

            spec = ALLOWED_FILES.get(path)
            if not spec:
                self.send_error(404, "Not Found")
                return

            rel_path, content_type = spec
            full_path = os.path.abspath(os.path.join(abs_repo, rel_path))
            if not full_path.startswith(abs_repo) or not os.path.isfile(full_path):
                self.send_error(404, "Feed Not Yet Generated")
                return

            with open(full_path, "rb") as f:
                data = f.read()
            etag = f'"{hashlib.sha256(data).hexdigest()[:16]}"'
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.end_headers()
                return

            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("ETag", etag)
            if path.endswith(".txt") or path.endswith(".json"):
                self._send_happ_headers()
            self.end_headers()
            if not head_only:
                self.wfile.write(data)

    return ThreadingHTTPServer((host, port), Handler)
