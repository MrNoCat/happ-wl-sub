"""Independent TLS connections for probes. Serialize throughput tests across nodes."""

import hashlib
import http.client
import logging
import os
import secrets
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from urllib.parse import urlsplit

from . import xray
from .quality import Sample, health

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


def measure(nodes, exe, p, origin, quick=False, context=None):
    if not quick:
        p.check_budget(len(nodes))
    probe = Probe(origin, p.timeout, context or ssl.create_default_context())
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
                logger.info("%s HEAD %d failed (%s)", key, attempt + 1, type(exc).__name__)
                cold = warm = None
                time.sleep(0.15)
            s.cold.append(cold)
            s.warm.append(warm)
        return s

    with xray.running(exe, cfg, next(iter(ports.values()))):
        with ThreadPoolExecutor(max_workers=p.workers) as pool:
            result = dict(zip(nodes, pool.map(ping, nodes)))
        for key, s in result.items():
            r = health(s)
            logger.info("%s HTTPS %d/%d", key, r["successes"], r["attempts"])
            if (
                quick
                or r["success"] < p.min_success
                or r["reconnect_success"] < p.min_success
                or r["latency_ms"] is None
                or r["latency_ms"] > p.max_ms
                or r["jitter_ms"] is None
                or r["jitter_ms"] > p.max_jitter
            ):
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
