"""Independent TLS connections for probes. Serialize throughput tests across nodes."""

import hashlib
import http.client
import logging
import os
import secrets
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from urllib.parse import urlsplit

from . import xray
from .profiles import LIBRESPEED
from .quality import Sample, health, reachable

logger = logging.getLogger(__name__)


class BadResponse(Exception):
    pass


NETWORK_ERRORS = (OSError, http.client.HTTPException, BadResponse)


class Probe:
    def __init__(self, origin, timeout, context):
        self.target = urlsplit(origin)
        self.timeout = timeout
        self.ctx = context

    @contextmanager
    def tunnel(self, port):
        conn = http.client.HTTPSConnection(
            "127.0.0.1", port, timeout=self.timeout, context=self.ctx
        )
        conn.set_tunnel(self.target.hostname, self.target.port or 443)
        try:
            yield conn
        finally:
            conn.close()

    def request(self, conn, method, path, expected_size=0, body=None):
        token = secrets.token_hex(16)
        headers = {"X-Probe": token, "Accept-Encoding": "identity", "Cache-Control": "no-cache"}
        start = time.perf_counter()
        conn.request(method, path, body=body, headers=headers)
        with conn.getresponse() as r:
            if (
                r.status != (200 if expected_size else 204)
                or r.getheader("X-Probe") != token
                or r.getheader("Transfer-Encoding")
                or r.getheader("Content-Encoding", "identity") != "identity"
                or r.getheader("Content-Length", "0") != str(expected_size)
                or not conn.sock
            ):
                raise BadResponse()
            data = bytearray()
            while len(data) < expected_size:
                remaining = self.timeout - (time.perf_counter() - start)
                if remaining <= 0:
                    raise TimeoutError()
                conn.sock.settimeout(remaining)
                part = r.read1(min(65536, expected_size - len(data)))
                if not part:
                    raise BadResponse()
                data.extend(part)
            # Finish a zero-length response so the same TLS socket can be reused.
            r.read(1)
            elapsed = time.perf_counter() - start
            if elapsed > self.timeout or elapsed <= 0:
                raise TimeoutError()
            if (
                expected_size
                and r.getheader("X-Content-SHA256") != hashlib.sha256(data).hexdigest()
            ):
                raise BadResponse()
            conn.sock.settimeout(self.timeout)
            return elapsed, data

    def ping(self, port):
        with self.tunnel(port) as conn:
            cold, _ = self.request(conn, "HEAD", "/health")
            warm, _ = self.request(conn, "HEAD", "/health")
            return cold * 1000, warm * 1000

    def speed(self, port, size, upload):
        body = os.urandom(size) if upload else None
        with self.tunnel(port) as conn:
            self.request(conn, "HEAD", "/health")
            if upload:
                elapsed, ack = self.request(conn, "POST", "/upload", 64, body)
                if ack != hashlib.sha256(body).hexdigest().encode():
                    raise BadResponse()
            else:
                elapsed, _ = self.request(conn, "GET", f"/download?bytes={size}", size)
            return size * 8 / elapsed / 1e6


class LibreSpeedProbe(Probe):
    """Public LibreSpeed PHP backend. No private credentials or telemetry."""

    def check_service(self):
        """A shared backend outage must not poison the connection history of all nodes."""
        for attempt in range(2):
            try:
                with closing(
                    http.client.HTTPSConnection(
                        self.target.hostname, timeout=self.timeout, context=self.ctx
                    )
                ) as conn:
                    self.request(conn, "GET", "")
                return
            except NETWORK_ERRORS as exc:
                if attempt:
                    raise RuntimeError(
                        "LibreSpeed unavailable. Discarding inconclusive series."
                    ) from exc
                time.sleep(1)

    def request(self, conn, method, path, expected_size=0, body=None):
        download = bool(expected_size)
        route = f"garbage.php?ckSize={expected_size // 2**20}&" if download else "empty.php?"
        route = "/backend/" + route + "r=" + secrets.token_hex(12)
        headers = {"Accept-Encoding": "identity", "Cache-Control": "no-cache"}
        if body is not None:
            headers["Content-Type"] = "application/octet-stream"
        start = time.perf_counter()
        conn.request("POST" if body is not None else "GET", route, body=body, headers=headers)
        with conn.getresponse() as response:
            if (
                response.status != 200
                or not conn.sock
                or "no-store" not in response.getheader("Cache-Control", "").lower()
                or response.getheader("Content-Encoding", "identity") != "identity"
                or (download and response.headers.get_content_type() != "application/octet-stream")
            ):
                raise BadResponse()
            if not response.chunked and response.length != expected_size:
                raise BadResponse()
            data = bytearray()
            while len(data) <= expected_size:
                remaining = self.timeout - (time.perf_counter() - start)
                if remaining <= 0:
                    raise TimeoutError()
                conn.sock.settimeout(remaining)
                chunk = response.read1(min(65536, expected_size + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            elapsed = time.perf_counter() - start
            if len(data) != expected_size or (download and len(set(data[:4096])) < 128):
                raise BadResponse()
            if not 0 < elapsed <= self.timeout:
                raise TimeoutError()
            conn.sock.settimeout(self.timeout)
            return elapsed, data

    def speed(self, port, size, upload):
        if not upload and size % 2**20:
            raise ValueError("LibreSpeed download_bytes must be a whole number of MiB")
        body = os.urandom(size) if upload else None
        with self.tunnel(port) as conn:
            self.request(conn, "GET", "")
            elapsed, _ = self.request(
                conn, "POST" if upload else "GET", "", 0 if upload else size, body
            )
            return size * 8 / elapsed / 1e6


def make_probe(origin, timeout, context=None):
    cls = LibreSpeedProbe if origin == LIBRESPEED else Probe
    return cls(origin, timeout, context or ssl.create_default_context())


def measure(nodes, exe, p, origin, quick=False, context=None):
    if not quick:
        p.check_budget(len(nodes))
    probe = make_probe(origin, p.timeout, context)
    ports = {}
    cfg = {"log": {"loglevel": "none"}, "inbounds": [], "outbounds": [], "routing": {"rules": []}}
    for i, (key, node) in enumerate(nodes.items()):
        port = xray.free_port()
        while port in ports.values():
            port = xray.free_port()
        ports[key] = port
        tag = f"in-{i}"
        out = f"out-{i}"
        cfg["inbounds"].append(
            {"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "http"}
        )
        cfg["outbounds"].append(node.outbound(out, True))
        cfg["routing"]["rules"].append({"type": "field", "inboundTag": [tag], "outboundTag": out})

    def ping(key):
        s = Sample([], [], [], [])
        for attempt in range(p.quick if quick else p.samples):
            try:
                cold, warm = probe.ping(ports[key])
            except NETWORK_ERRORS as exc:
                logger.info("%s HTTPS attempt %d failed (%s)", key, attempt + 1, type(exc).__name__)
                cold = warm = None
                time.sleep(0.15)
            s.cold.append(cold)
            s.warm.append(warm)
        return s

    with xray.running(exe, cfg, next(iter(ports.values()))):
        with ThreadPoolExecutor(max_workers=p.workers) as pool:
            result = dict(zip(nodes, pool.map(ping, nodes)))
        if isinstance(probe, LibreSpeedProbe) and not any(
            health(s)["successes"] for s in result.values()
        ):
            probe.check_service()
        for key, s in result.items():
            r = health(s)
            logger.info("%s HTTPS %d/%d", key, r["successes"], r["attempts"])
            if quick or not reachable(r, p):
                continue
            for _ in range(p.rounds):
                for values, size, upload in (
                    (s.down, p.download_bytes, False),
                    (s.up, p.upload_bytes, True),
                ):
                    try:
                        values.append(probe.speed(ports[key], size, upload))
                    except NETWORK_ERRORS as exc:
                        logger.info(
                            "%s %s failed (%s)",
                            key,
                            "POST" if upload else "GET",
                            type(exc).__name__,
                        )
                        values.append(None)
        return result
