"""
Adaptive-concurrency Xray-core prober measuring exact connection breakdown:
  - DNS resolution availability
  - TCP / Proxy tunnel connect time (connect_ms)
  - TLS handshake time with strict cert verification (tls_ms)
  - HTTP HEAD response time (http_ms)
  - Total HTTPS HEAD latency & sequential keep-alive stability (stddev, success rate, disconnects)
  - Real tunnel exit country & entry GeoIP/ASN
  - SSRF blackhole protection inside every Xray benchmark config
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import http.client
import json
import math
import os
import platform
import re
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.request
import zipfile
from typing import Any

from .config import AppConfig
from .models import NetworkType, ProbeResult, ServerNode
from .parsers import build_xray_outbound
from .security import (
    BLOCKED_ENTRY_ASNS,
    SSRF_BLOCK_CIDRS,
    build_strict_tls_context,
    mask_secrets,
    resolve_safe_ipv4,
)


SUBPROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
GSTATIC_HOST = "www.gstatic.com"
GSTATIC_PATH = "/generate_204"


def ensure_xray_binary(cfg: AppConfig, repo_dir: str = ".") -> str:
    """Locate or download the pinned official Xray-core binary."""
    if cfg.xray_path and os.path.isfile(cfg.xray_path):
        return os.path.abspath(cfg.xray_path)

    system = platform.system().lower()
    exe_name = "xray.exe" if system == "windows" else "xray"

    local_bin = os.path.abspath(os.path.join(repo_dir, "xray_bin", exe_name))
    if os.path.isfile(local_bin):
        return local_bin

    in_path = shutil.which(exe_name)
    if in_path:
        return in_path

    arch = platform.machine().lower()
    if system == "windows":
        asset = "Xray-windows-64.zip"
    elif system == "linux":
        asset = "Xray-linux-arm64-v8a.zip" if ("arm" in arch or "aarch64" in arch) else "Xray-linux-64.zip"
    elif system == "darwin":
        asset = "Xray-macos-arm64-v8a.zip" if "arm" in arch else "Xray-macos-64.zip"
    else:
        raise RuntimeError(f"Unsupported OS: {system}/{arch}")

    url = f"https://github.com/XTLS/Xray-core/releases/download/{cfg.pinned_xray_version}/{asset}"
    bin_dir = os.path.join(repo_dir, "xray_bin")
    os.makedirs(bin_dir, exist_ok=True)
    zip_path = os.path.join(bin_dir, asset)
    ctx = build_strict_tls_context()
    req = urllib.request.Request(url, headers={"User-Agent": "happ-wl-sub/2.0"})
    with urllib.request.urlopen(req, timeout=60, context=ctx) as resp, open(zip_path, "wb") as out:
        shutil.copyfileobj(resp, out)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(bin_dir)
    os.remove(zip_path)
    if system != "windows" and os.path.isfile(local_bin):
        os.chmod(local_bin, os.stat(local_bin).st_mode | stat.S_IEXEC)
    if not os.path.isfile(local_bin):
        raise RuntimeError(f"Downloaded Xray archive did not contain {local_bin}")
    return local_bin


def detect_xray_flat_schema(xray_exe: str) -> bool:
    """Xray 26.12+ uses flat outbound settings for VLESS/Trojan/Shadowsocks."""
    try:
        out = subprocess.check_output([xray_exe, "version"], text=True, timeout=5, creationflags=SUBPROCESS_FLAGS)
        m = re.search(r"Xray\s+(\d+)\.(\d+)\.", out)
        if m:
            major, minor = int(m.group(1)), int(m.group(2))
            return (major > 26) or (major == 26 and minor >= 12)
    except Exception:
        pass
    return True


def _open_proxy_tls_tunnel(
    proxy_port: int,
    target_host: str,
    target_port: int,
    timeout: float,
    tls_ctx: ssl.SSLContext,
) -> tuple[ssl.SSLSocket, float, float]:
    """
    Establish HTTP CONNECT tunnel through local Xray proxy and perform strict TLS handshake.
    Returns (tls_sock, connect_ms, tls_ms).
    """
    t0 = time.perf_counter()
    raw_sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    raw_sock.settimeout(timeout)
    try:
        connect_req = (
            f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
            f"Host: {target_host}:{target_port}\r\n"
            f"Proxy-Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        raw_sock.sendall(connect_req)

        header_buf = b""
        while b"\r\n\r\n" not in header_buf:
            chunk = raw_sock.recv(4096)
            if not chunk:
                raise ConnectionResetError("proxy closed connection during CONNECT")
            header_buf += chunk
            if len(header_buf) > 16384:
                raise ValueError("proxy CONNECT response header too large")

        status_line = header_buf.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
        if " 200 " not in status_line:
            raise ConnectionError(f"proxy CONNECT rejected: {status_line[:80]}")
        connect_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        t_tls = time.perf_counter()
        tls_sock = tls_ctx.wrap_socket(raw_sock, server_hostname=target_host)
        tls_ms = round((time.perf_counter() - t_tls) * 1000.0, 1)
        return tls_sock, connect_ms, tls_ms
    except Exception:
        try:
            raw_sock.close()
        except Exception:
            pass
        raise


def _send_https_head_on_socket(tls_sock: ssl.SSLSocket, host: str, path: str, close: bool = False) -> tuple[int, float]:
    """Send a single HTTP/1.1 HEAD request over an established TLS socket and measure HTTP response time."""
    conn_hdr = "close" if close else "keep-alive"
    req = (
        f"HEAD {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: Happ/2.0\r\n"
        f"Connection: {conn_hdr}\r\n\r\n"
    ).encode("ascii")
    t0 = time.perf_counter()
    tls_sock.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = tls_sock.recv(4096)
        if not chunk:
            raise ConnectionResetError("unexpected EOF reading HTTPS HEAD response")
        buf += chunk
        if len(buf) > 32768:
            break
    http_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    first_line = buf.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
    parts = first_line.split(" ")
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, http_ms


def _classify_exception(exc: Exception) -> str:
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, (ConnectionResetError, BrokenPipeError, EOFError)):
        return "reset"
    if isinstance(exc, socket.gaierror):
        return "dns"
    msg = str(exc).lower()
    if "timed out" in msg:
        return "timeout"
    if "ssl" in msg or "cert" in msg or "tls" in msg:
        return "tls_error"
    if "eof" in msg or "reset" in msg or "closed" in msg:
        return "reset"
    return "connect_error"


def measure_https_head_detailed(
    proxy_port: int,
    server_id: str,
    probe_id: str,
    network_type: NetworkType,
    target_host: str = GSTATIC_HOST,
    target_path: str = GSTATIC_PATH,
    timeout: float = 3.5,
    sequential_probes: int = 3,
    cold_max_ms: float = 3200.0,
) -> ProbeResult:
    """
    Execute a full real HTTPS HEAD timing breakdown through the established Xray proxy:
      1) Warmup CONNECT + strict TLS handshake + HEAD 204 -> connect_ms, tls_ms, http_ms, total_https_ms
      2) `sequential_probes` sequential keep-alive HTTPS HEAD probes -> median, min, stddev, success rate, disconnects
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tls_ctx = build_strict_tls_context()
    tls_sock: ssl.SSLSocket | None = None
    disconnects = 0

    try:
        tls_sock, connect_ms, tls_ms = _open_proxy_tls_tunnel(proxy_port, target_host, 443, timeout, tls_ctx)
        status, http_ms = _send_https_head_on_socket(tls_sock, target_host, target_path, close=False)
        total_ms = round(connect_ms + tls_ms + http_ms, 1)
        if status not in (200, 204):
            return ProbeResult(
                server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
                success=False, dns_ok=True, connect_ms=connect_ms, tls_ms=tls_ms, http_ms=http_ms,
                total_https_ms=total_ms, probes_attempted=1, probes_passed=0, success_rate_pct=0.0,
                http_status=status, error_type="http_error", error_detail=f"unexpected HTTP status {status}",
            )
        if total_ms > cold_max_ms:
            return ProbeResult(
                server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
                success=False, dns_ok=True, connect_ms=connect_ms, tls_ms=tls_ms, http_ms=http_ms,
                total_https_ms=total_ms, probes_attempted=1, probes_passed=0, success_rate_pct=0.0,
                http_status=status, error_type="timeout", error_detail=f"cold handshake {total_ms}ms > {cold_max_ms}ms",
            )

        ka_samples: list[float] = []
        last_err_type = ""
        last_err_detail = ""
        for i in range(sequential_probes):
            is_last = (i == sequential_probes - 1)
            try:
                st, dt = _send_https_head_on_socket(tls_sock, target_host, target_path, close=is_last)
                if st in (200, 204):
                    ka_samples.append(dt)
                else:
                    last_err_type = "http_error"
                    last_err_detail = f"probe {i+1} status {st}"
            except Exception as e:
                disconnects += 1
                last_err_type = _classify_exception(e)
                last_err_detail = mask_secrets(str(e))[:160]
                try:
                    tls_sock.close()
                except Exception:
                    pass
                tls_sock = None
                if not is_last:
                    try:
                        tls_sock, _, _ = _open_proxy_tls_tunnel(proxy_port, target_host, 443, timeout, tls_ctx)
                    except Exception:
                        break

        passed = len(ka_samples)
        rate = round((passed / max(sequential_probes, 1)) * 100.0, 1)
        if passed == 0:
            return ProbeResult(
                server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
                success=False, dns_ok=True, connect_ms=connect_ms, tls_ms=tls_ms, http_ms=http_ms,
                total_https_ms=total_ms, probes_attempted=sequential_probes, probes_passed=0,
                success_rate_pct=0.0, disconnect_count=disconnects, http_status=status,
                error_type=last_err_type or "reset", error_detail=last_err_detail,
            )

        s_sorted = sorted(ka_samples)
        mid = len(s_sorted) // 2
        med = s_sorted[mid] if len(s_sorted) % 2 == 1 else round((s_sorted[mid - 1] + s_sorted[mid]) / 2.0, 1)
        mean_val = sum(ka_samples) / len(ka_samples)
        stddev = round(math.sqrt(sum((x - mean_val) ** 2 for x in ka_samples) / len(ka_samples)), 2)

        return ProbeResult(
            server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
            success=(passed >= max(2, sequential_probes - 1)), dns_ok=True,
            connect_ms=connect_ms, tls_ms=tls_ms, http_ms=http_ms, total_https_ms=total_ms,
            keepalive_med_ms=med, keepalive_min_ms=s_sorted[0],
            probes_attempted=sequential_probes, probes_passed=passed, success_rate_pct=rate,
            latency_stddev_ms=stddev, disconnect_count=disconnects, http_status=status,
            error_type=last_err_type if passed < sequential_probes else "",
            error_detail=last_err_detail if passed < sequential_probes else "",
        )
    except Exception as e:
        return ProbeResult(
            server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
            success=False, dns_ok=True, probes_attempted=sequential_probes, probes_passed=0,
            success_rate_pct=0.0, disconnect_count=disconnects,
            error_type=_classify_exception(e), error_detail=mask_secrets(str(e))[:160],
        )
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass


def _quick_https_head_screen(proxy_port: int, target_host: str = GSTATIC_HOST, target_path: str = GSTATIC_PATH, timeout: float = 3.5) -> float | None:
    tls_ctx = build_strict_tls_context()
    tls_sock = None
    t0 = time.perf_counter()
    try:
        tls_sock, _, _ = _open_proxy_tls_tunnel(proxy_port, target_host, 443, timeout, tls_ctx)
        status, _ = _send_https_head_on_socket(tls_sock, target_host, target_path, close=True)
        if status in (200, 204):
            return round((time.perf_counter() - t0) * 1000.0, 1)
        return None
    except Exception:
        return None
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass


def detect_exit_country(proxy_port: int, timeout: float = 2.8) -> str:
    """Detect true tunnel exit country ISO via HTTPS api.country.is through the local Xray proxy."""
    try:
        ctx = build_strict_tls_context()
        op = urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{proxy_port}"}),
            urllib.request.HTTPSHandler(context=ctx),
        )
        req = urllib.request.Request("https://api.country.is/", headers={"User-Agent": "Happ/2.0"})
        with op.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(1024).decode("utf-8", errors="ignore"))
            cc = str(data.get("country") or "").upper()
            if len(cc) == 2 and cc.isalpha():
                return cc
    except Exception:
        pass
    return ""


def batch_lookup_entry_geoip(ips: list[str], proxy_url: str | None = None) -> dict[str, tuple[str, str]]:
    """Lookup (countryCode, ASN) for unique public IPv4s via ip-api.com batch endpoint."""
    uniq = sorted({ip for ip in ips if ip})
    result: dict[str, tuple[str, str]] = {}
    handlers: list[Any] = []
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    opener = urllib.request.build_opener(*handlers)
    for i in range(0, len(uniq), 90):
        chunk = uniq[i : i + 90]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode,as",
                data=json.dumps(chunk).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "happ-wl-sub/2.0"},
            )
            with opener.open(req, timeout=8) as resp:
                rows = json.loads(resp.read(131072).decode("utf-8", errors="ignore"))
                for row in rows:
                    q = row.get("query")
                    cc = str(row.get("countryCode") or "").upper()
                    asn = str(row.get("as") or "").split(" ", 1)[0].upper()
                    if q:
                        result[q] = (cc, asn)
        except Exception:
            break
    return result


def build_bench_xray_config(
    nodes: list[ServerNode],
    base_port: int,
    flat_schema: bool = True,
    bind_interface: str | None = None,
) -> dict[str, Any]:
    """
    Build a multi-port Xray benchmark configuration with SSRF internal-network blocking rule
    so no proxy target can reach localhost, RFC1918, CGNAT, or cloud metadata endpoints.
    """
    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = [{"tag": "block", "protocol": "blackhole"}]
    rules: list[dict[str, Any]] = [
        {"type": "field", "ip": list(SSRF_BLOCK_CIDRS), "outboundTag": "block"},
    ]
    for idx, node in enumerate(nodes):
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        inbounds.append({"tag": in_tag, "listen": "127.0.0.1", "port": base_port + idx, "protocol": "http"})
        outbounds.append(build_xray_outbound(node, out_tag, flat_schema=flat_schema, bind_interface=bind_interface))
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})

    return {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


class AdaptiveConcurrency:
    """Adaptive batch-size controller reacting to ISP saturation, timeouts, and startup health."""

    def __init__(self, initial: int = 30, minimum: int = 10, maximum: int = 45):
        self.current = max(minimum, min(maximum, initial))
        self.minimum = minimum
        self.maximum = maximum
        self.adjustments: list[str] = []

    def record_batch(self, batch_len: int, working_len: int, elapsed_sec: float, timeout_sec: float, had_bisect: bool = False):
        if had_bisect or elapsed_sec > timeout_sec * 1.55:
            new_val = max(self.minimum, int(self.current * 0.7))
            if new_val != self.current:
                self.adjustments.append(f"down:{self.current}->{new_val}(elapsed={elapsed_sec:.1f}s,bisect={had_bisect})")
                self.current = new_val
        elif elapsed_sec < timeout_sec * 1.25 and working_len > 0 and batch_len >= self.current:
            new_val = min(self.maximum, self.current + 5)
            if new_val != self.current:
                self.adjustments.append(f"up:{self.current}->{new_val}(ok={working_len}/{batch_len})")
                self.current = new_val


class XrayProber:
    """Two-stage adaptive Xray prober (Stage 1 parallel screen + Stage 2 sequential full breakdown)."""

    def __init__(self, xray_exe: str, cfg: AppConfig, flat_schema: bool = True):
        self.xray_exe = xray_exe
        self.cfg = cfg
        self.flat_schema = flat_schema
        self.adaptive = AdaptiveConcurrency(
            initial=cfg.concurrency.initial_batch_size,
            minimum=cfg.concurrency.min_batch_size,
            maximum=cfg.concurrency.max_batch_size,
        )

    def _run_screen_chunk(self, nodes: list[ServerNode], base_port: int, timeout: float, depth: int = 0) -> tuple[list[tuple[ServerNode, float]], bool]:
        if not nodes:
            return [], False

        cfg = build_bench_xray_config(nodes, base_port, flat_schema=self.flat_schema, bind_interface=self.cfg.bind_interface)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(cfg, tf)
            cfg_path = tf.name
        log_path = cfg_path + ".log"

        proc = None
        log_fh = None
        try:
            log_fh = open(log_path, "wb")
            proc = subprocess.Popen(
                [self.xray_exe, "run", "-c", cfg_path],
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                creationflags=SUBPROCESS_FLAGS,
            )
            started = False
            for _ in range(35):
                if proc.poll() is not None:
                    log_fh.close()
                    log_fh = None
                    try:
                        with open(log_path, "r", encoding="utf-8", errors="ignore") as lf:
                            out_err = lf.read()
                    except Exception:
                        out_err = ""
                    m = re.search(r"tag out_(\d+)", out_err)
                    if m and depth < 15:
                        bad_idx = int(m.group(1))
                        cleaned = [n for i, n in enumerate(nodes) if i != bad_idx]
                        res, _ = self._run_screen_chunk(cleaned, base_port, timeout, depth + 1)
                        return res, True
                    if len(nodes) > 1 and depth < 8:
                        mid = len(nodes) // 2
                        left, _ = self._run_screen_chunk(nodes[:mid], base_port, timeout, depth + 1)
                        right, _ = self._run_screen_chunk(nodes[mid:], base_port, timeout, depth + 1)
                        return left + right, True
                    return [], True
                try:
                    s = socket.create_connection(("127.0.0.1", base_port), timeout=0.15)
                    s.close()
                    started = True
                    break
                except Exception:
                    time.sleep(0.08)

            if not started:
                return [], True

            working: list[tuple[ServerNode, float]] = []
            with ThreadPoolExecutor(max_workers=min(len(nodes), 45)) as ex:
                fut_map = {
                    ex.submit(_quick_https_head_screen, base_port + idx, GSTATIC_HOST, GSTATIC_PATH, timeout): node
                    for idx, node in enumerate(nodes)
                }
                for fut in as_completed(fut_map):
                    node = fut_map[fut]
                    dt = fut.result()
                    if dt is not None:
                        working.append((node, dt))
            return working, False
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    proc.kill()
            if log_fh:
                try:
                    log_fh.close()
                except Exception:
                    pass
            for pth in (cfg_path, log_path):
                try:
                    os.remove(pth)
                except Exception:
                    pass

    def screen_candidates(self, nodes: list[ServerNode], timeout: float = 3.8, start_port: int = 24000) -> list[tuple[ServerNode, float]]:
        """Run adaptive-concurrency Stage-1 parallel HTTPS HEAD screening."""
        winners: list[tuple[ServerNode, float]] = []
        idx = 0
        batch_num = 0
        while idx < len(nodes):
            sz = self.adaptive.current
            chunk = nodes[idx : idx + sz]
            idx += sz
            t0 = time.perf_counter()
            base_port = start_port + (batch_num % 10) * 60
            res, had_bisect = self._run_screen_chunk(chunk, base_port=base_port, timeout=timeout)
            elapsed = time.perf_counter() - t0
            self.adaptive.record_batch(len(chunk), len(res), elapsed, timeout, had_bisect=had_bisect)
            winners.extend(res)
            batch_num += 1
        winners.sort(key=lambda pair: pair[1])
        return winners

    def verify_sequential(
        self,
        nodes: list[ServerNode],
        base_port: int = 25000,
        detect_exit: bool = True,
        speed_runner: Any | None = None,
    ) -> tuple[list[ProbeResult], dict[str, Any]]:
        """
        Stage-2 sequential full breakdown (TCP connect, TLS handshake, HTTP HEAD, keep-alive stability,
        exit country, and optional bounded speed/jitter test on passing <= max_ms nodes).
        """
        if not nodes:
            return [], {}

        net_type = NetworkType(self.cfg.network_type)
        valid_nodes: list[ServerNode] = []
        results: list[ProbeResult] = []
        speed_map: dict[str, Any] = {}
        ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Resolve DNS safely first (SSRF guard + carrier DNS failure telemetry)
        for node in nodes:
            ip = resolve_safe_ipv4(node.host, allow_cloudflare=self.cfg.allow_public_cloudflare_ips)
            if not ip:
                results.append(
                    ProbeResult(
                        server_id=node.server_id,
                        probe_id=self.cfg.probe_id,
                        network_type=net_type,
                        timestamp_utc=ts_now,
                        success=False,
                        dns_ok=False,
                        error_type="dns",
                        error_detail="DNS resolution failed or blocked by SSRF/CF policy",
                    )
                )
                continue
            node.resolved_ipv4 = ip
            valid_nodes.append(node)

        if not valid_nodes:
            return results, speed_map

        cfg_obj = build_bench_xray_config(
            valid_nodes, base_port, flat_schema=self.flat_schema, bind_interface=self.cfg.bind_interface
        )
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(cfg_obj, tf)
            cfg_path = tf.name

        proc = None
        try:
            proc = subprocess.Popen(
                [self.xray_exe, "run", "-c", cfg_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=SUBPROCESS_FLAGS,
            )
            started = False
            for _ in range(35):
                if proc.poll() is not None:
                    break
                try:
                    s = socket.create_connection(("127.0.0.1", base_port), timeout=0.15)
                    s.close()
                    started = True
                    break
                except Exception:
                    time.sleep(0.08)

            if not started:
                for node in valid_nodes:
                    results.append(
                        ProbeResult(
                            server_id=node.server_id,
                            probe_id=self.cfg.probe_id,
                            network_type=net_type,
                            timestamp_utc=ts_now,
                            success=False,
                            error_type="xray_start_failed",
                            error_detail="Xray benchmark process failed to start",
                        )
                    )
                return results, speed_map

            timeout_sec = max(self.cfg.quality.cold_max_ms / 1000.0, 3.0)
            for idx, node in enumerate(valid_nodes):
                port = base_port + idx
                pr = measure_https_head_detailed(
                    proxy_port=port,
                    server_id=node.server_id,
                    probe_id=self.cfg.probe_id,
                    network_type=net_type,
                    timeout=timeout_sec,
                    sequential_probes=self.cfg.quality.probes_per_server,
                    cold_max_ms=self.cfg.quality.cold_max_ms,
                )
                if pr.success and pr.effective_latency_ms is not None and pr.effective_latency_ms <= self.cfg.quality.max_latency_ms:
                    if detect_exit and (node.country_iso in ("EU", "RU") or node.entry_cc == "RU" or not node.exit_cc):
                        ex_cc = detect_exit_country(port, timeout=2.5)
                        if ex_cc:
                            pr.exit_cc = ex_cc
                            node.exit_cc = ex_cc
                    if speed_runner is not None and self.cfg.enable_speedtest:
                        sp = speed_runner(port, node.server_id, net_type)
                        if sp is not None:
                            speed_map[node.server_id] = sp
                results.append(pr)
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    proc.kill()
            try:
                os.remove(cfg_path)
            except Exception:
                pass

        return results, speed_map
