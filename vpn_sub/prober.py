"""
Adaptive-concurrency Xray-core prober (Stage 2 precision upgrade):
  - Real direct TCP SYN-ACK RTT to proxy endpoint (bypassing VPN TUN via IP_UNICAST_IF on Windows when configured)
  - Separated cold proxy+TLS handshake (tls_ms), cold TTFB (ttfb_ms), cold HTTP headers (http_ms), cold total (total_https_ms)
  - Separated repeat (warm keep-alive) HTTPS HEAD statistics: Median (P50), P95, Max, Min, Stddev, Repeat TTFB
  - Multi-endpoint HTTPS exit geolocation verification (api.country.is -> ipwho.is -> ifconfig.co)
  - Hardened child process management via ManagedXrayProcess (Windows Job Object + zero orphan guarantee)
  - SSRF blackhole protection inside every Xray benchmark config
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import math
import os
import platform
import re
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import time
import urllib.request
import zipfile
from typing import Any

from .config import AppConfig
from .models import NetworkType, ProbeResult, ServerNode, probe_passes_sla
from .parsers import build_xray_outbound
from .proc_manager import IS_WINDOWS, ManagedXrayProcess, SUBPROCESS_FLAGS
from .security import (
    SSRF_BLOCK_DOMAINS,
    SafeRedirectHandler,
    XRAY_SSRF_BLOCK_CIDRS,
    build_strict_tls_context,
    mask_secrets,
    resolve_safe_ipv4,
)


GSTATIC_HOST = "www.gstatic.com"
GSTATIC_PATH = "/generate_204"
_IF_INDEX_CACHE: dict[str, int | None] = {}


def compute_percentile(values: list[float], pct: float) -> float | None:
    """Compute linear-interpolated percentile (e.g. 50.0 or 95.0) on a non-empty numeric sample."""
    if not values:
        return None
    s = sorted(values)
    if len(s) == 1:
        return round(s[0], 1)
    k = (len(s) - 1) * (pct / 100.0)
    lo = int(math.floor(k))
    hi = int(math.ceil(k))
    if lo == hi:
        return round(s[lo], 1)
    return round(s[lo] + (s[hi] - s[lo]) * (k - lo), 1)


def _get_windows_interface_index(alias: str | None) -> int | None:
    if not alias or not IS_WINDOWS:
        return None
    if alias in _IF_INDEX_CACHE:
        return _IF_INDEX_CACHE[alias]
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"(Get-NetIPInterface -InterfaceAlias '{alias}' -AddressFamily IPv4 -ErrorAction SilentlyContinue).ifIndex"],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=SUBPROCESS_FLAGS,
        )
        txt = res.stdout.strip().splitlines()[0].strip() if res.stdout.strip() else ""
        idx = int(txt) if txt.isdigit() else None
    except Exception:
        idx = None
    _IF_INDEX_CACHE[alias] = idx
    return idx


def measure_direct_tcp_rtt(ipv4: str, port: int, timeout: float = 2.5, bind_interface: str | None = None) -> float | None:
    """Measure real network TCP SYN-ACK RTT directly to the remote VPN server (bypassing VPN TUN via IP_UNICAST_IF)."""
    if not ipv4:
        return None
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if bind_interface and IS_WINDOWS:
            if_idx = _get_windows_interface_index(bind_interface)
            if if_idx is not None:
                # Windows IPPROTO_IP (0), IP_UNICAST_IF (31) takes network-byte-order interface index
                s.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", if_idx))
        t0 = time.perf_counter()
        s.connect((ipv4, int(port)))
        return round((time.perf_counter() - t0) * 1000.0, 1)
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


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
    req = urllib.request.Request(url, headers={"User-Agent": "happ-wl-sub/2.1"})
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
    Returns (tls_sock, local_connect_ms, tunnel_tls_ms).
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
        local_connect_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        t_tls = time.perf_counter()
        tls_sock = tls_ctx.wrap_socket(raw_sock, server_hostname=target_host)
        tunnel_tls_ms = round((time.perf_counter() - t_tls) * 1000.0, 1)
        return tls_sock, local_connect_ms, tunnel_tls_ms
    except Exception:
        try:
            raw_sock.close()
        except Exception:
            pass
        raise


def _send_https_head_with_ttfb(tls_sock: ssl.SSLSocket, host: str, path: str, close: bool = False) -> tuple[int, float, float]:
    """
    Send HTTP/1.1 HEAD over an established TLS socket and measure BOTH:
      - ttfb_ms: time from request send to receipt of first response byte
      - total_http_ms: time from request send to full HTTP header block (\r\n\r\n)
    """
    conn_hdr = "close" if close else "keep-alive"
    req = (
        f"HEAD {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: Happ/2.0\r\n"
        f"Connection: {conn_hdr}\r\n\r\n"
    ).encode("ascii")
    t0 = time.perf_counter()
    tls_sock.sendall(req)

    # First byte -> exact TTFB
    first = tls_sock.recv(1)
    if not first:
        raise ConnectionResetError("unexpected EOF before TTFB")
    ttfb_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    buf = first
    while b"\r\n\r\n" not in buf:
        chunk = tls_sock.recv(4096)
        if not chunk:
            raise ConnectionResetError("unexpected EOF reading HTTPS HEAD headers")
        buf += chunk
        if len(buf) > 32768:
            break
    http_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    first_line = buf.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
    parts = first_line.split(" ")
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, ttfb_ms, http_ms


def _send_https_head_on_socket(tls_sock: ssl.SSLSocket, host: str, path: str, close: bool = False) -> tuple[int, float]:
    """Backward-compatible wrapper returning (status, total_http_ms)."""
    status, _ttfb, http_ms = _send_https_head_with_ttfb(tls_sock, host, path, close=close)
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
    sequential_probes: int = 5,
    cold_max_ms: float = 3200.0,
    direct_tcp_ms: float | None = None,
) -> ProbeResult:
    """
    Execute a separated Cold vs Repeat HTTPS HEAD measurement through the established Xray proxy:
      - Cold phase: direct_tcp_ms (real SYN-ACK to proxy), tls_ms (proxy + target TLS handshake),
        ttfb_ms (cold TTFB), http_ms (cold response complete), total_https_ms (complete cold duration)
      - Repeat phase: `sequential_probes` warm keep-alive HTTPS HEAD requests -> P50 (median), P95, Max, Min,
        Stddev, Repeat TTFB median, success rate %, disconnect count.
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tls_ctx = build_strict_tls_context()
    tls_sock: ssl.SSLSocket | None = None
    disconnects = 0

    try:
        t_cold_start = time.perf_counter()
        tls_sock, local_conn_ms, tls_ms = _open_proxy_tls_tunnel(proxy_port, target_host, 443, timeout, tls_ctx)
        status, cold_ttfb_ms, cold_http_ms = _send_https_head_with_ttfb(tls_sock, target_host, target_path, close=False)
        cold_total_ms = round((time.perf_counter() - t_cold_start) * 1000.0, 1)
        tcp_ms = direct_tcp_ms if direct_tcp_ms is not None else local_conn_ms

        if status not in (200, 204):
            return ProbeResult(
                server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
                success=False, dns_ok=True, connect_ms=tcp_ms, tls_ms=tls_ms,
                ttfb_ms=cold_ttfb_ms, http_ms=cold_http_ms, total_https_ms=cold_total_ms,
                probes_attempted=1, probes_passed=0, success_rate_pct=0.0,
                http_status=status, error_type="http_error", error_detail=f"unexpected HTTP status {status}",
            )
        if cold_total_ms > cold_max_ms:
            return ProbeResult(
                server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
                success=False, dns_ok=True, connect_ms=tcp_ms, tls_ms=tls_ms,
                ttfb_ms=cold_ttfb_ms, http_ms=cold_http_ms, total_https_ms=cold_total_ms,
                probes_attempted=1, probes_passed=0, success_rate_pct=0.0,
                http_status=status, error_type="timeout", error_detail=f"cold handshake {cold_total_ms}ms > {cold_max_ms}ms",
            )

        ka_totals: list[float] = []
        ka_ttfbs: list[float] = []
        last_err_type = ""
        last_err_detail = ""
        for i in range(sequential_probes):
            is_last = (i == sequential_probes - 1)
            try:
                st, r_ttfb, r_tot = _send_https_head_with_ttfb(tls_sock, target_host, target_path, close=is_last)
                if st in (200, 204):
                    ka_totals.append(r_tot)
                    ka_ttfbs.append(r_ttfb)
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

        passed = len(ka_totals)
        rate = round((passed / max(sequential_probes, 1)) * 100.0, 1)
        if passed == 0:
            return ProbeResult(
                server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
                success=False, dns_ok=True, connect_ms=tcp_ms, tls_ms=tls_ms,
                ttfb_ms=cold_ttfb_ms, http_ms=cold_http_ms, total_https_ms=cold_total_ms,
                probes_attempted=sequential_probes, probes_passed=0, success_rate_pct=0.0,
                disconnect_count=disconnects, http_status=status,
                error_type=last_err_type or "reset", error_detail=last_err_detail,
            )

        med = compute_percentile(ka_totals, 50.0)
        p95 = compute_percentile(ka_totals, 95.0)
        max_v = round(max(ka_totals), 1)
        min_v = round(min(ka_totals), 1)
        ttfb_med = compute_percentile(ka_ttfbs, 50.0)
        mean_val = sum(ka_totals) / len(ka_totals)
        stddev = round(math.sqrt(sum((x - mean_val) ** 2 for x in ka_totals) / len(ka_totals)), 2)

        min_required = max(2, int(math.ceil(sequential_probes * 0.6)))
        return ProbeResult(
            server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
            success=(passed >= min_required), dns_ok=True,
            connect_ms=tcp_ms, tls_ms=tls_ms, ttfb_ms=cold_ttfb_ms, http_ms=cold_http_ms,
            total_https_ms=cold_total_ms,
            keepalive_med_ms=med, keepalive_p95_ms=p95, keepalive_max_ms=max_v, keepalive_min_ms=min_v,
            repeat_ttfb_med_ms=ttfb_med,
            probes_attempted=sequential_probes, probes_passed=passed, success_rate_pct=rate,
            latency_stddev_ms=stddev, disconnect_count=disconnects, http_status=status,
            error_type=last_err_type if passed < sequential_probes else "",
            error_detail=last_err_detail if passed < sequential_probes else "",
        )
    except Exception as e:
        return ProbeResult(
            server_id=server_id, probe_id=probe_id, network_type=network_type, timestamp_utc=ts,
            success=False, dns_ok=True, connect_ms=direct_tcp_ms,
            probes_attempted=sequential_probes, probes_passed=0,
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
        status, _, _ = _send_https_head_with_ttfb(tls_sock, target_host, target_path, close=True)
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


def detect_exit_country(proxy_port: int, timeout: float = 2.0) -> tuple[str, bool]:
    """
    Verify actual tunnel exit country via multiple strict-TLS HTTPS GeoIP endpoints.
    Returns (iso_code, geo_verified). Never guesses from remarks.
    """
    ctx = build_strict_tls_context()
    op = urllib.request.build_opener(
        urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{proxy_port}"}),
        SafeRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )
    endpoints = [
        ("https://api.country.is/", "json", "country"),
        ("https://www.cloudflare.com/cdn-cgi/trace", "trace", "loc"),
        ("https://ipwho.is/", "json", "country_code"),
        ("https://ifconfig.co/country-iso", "text", ""),
    ]
    hard_fails = 0
    for url, kind, field in endpoints:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Happ/2.0"})
            with op.open(req, timeout=timeout) as resp:
                raw = resp.read(2048).decode("utf-8", errors="ignore").strip()
                cc = ""
                if kind == "json":
                    data = json.loads(raw)
                    cc = str(data.get(field) or "").upper()
                elif kind == "trace":
                    for line in raw.splitlines():
                        if line.startswith(f"{field}="):
                            cc = line.split("=", 1)[1].strip().upper()
                            break
                else:
                    cc = raw.splitlines()[0].strip().upper()
                if len(cc) == 2 and cc.isalpha():
                    return cc, True
        except Exception as e:
            msg = str(e).lower()
            if "eof" in msg or "timed out" in msg or "reset" in msg:
                hard_fails += 1
                if hard_fails >= 2:
                    break
            continue
    return "", False


def verify_real_internet_target(proxy_port: int, timeout: float = 2.5) -> bool:
    """
    Secondary real-internet check (YouTube / Wikipedia) to eliminate decoy/paywalled servers
    that whitelist www.gstatic.com/generate_204 while dropping all real internet traffic.
    """
    tls_ctx = build_strict_tls_context()
    for host, path in (("www.youtube.com", "/generate_204"), ("www.wikipedia.org", "/")):
        tls_sock = None
        try:
            tls_sock, _, _ = _open_proxy_tls_tunnel(proxy_port, host, 443, timeout, tls_ctx)
            st, _, _ = _send_https_head_with_ttfb(tls_sock, host, path, close=True)
            if st in (200, 204, 301, 302):
                return True
        except Exception:
            continue
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except Exception:
                    pass
    return False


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
                headers={"Content-Type": "application/json", "User-Agent": "happ-wl-sub/2.1"},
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
    """Build multi-port Xray benchmark config with mandatory IPv4 + IPv6 + internal-domain SSRF blackhole protection."""
    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = [{"tag": "block", "protocol": "blackhole"}]
    rules: list[dict[str, Any]] = [
        {"type": "field", "ip": list(XRAY_SSRF_BLOCK_CIDRS), "outboundTag": "block"},
        {"type": "field", "domain": list(SSRF_BLOCK_DOMAINS), "outboundTag": "block"},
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
    """Two-stage adaptive Xray prober using ManagedXrayProcess for zero orphan processes."""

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

        cfg_obj = build_bench_xray_config(nodes, base_port, flat_schema=self.flat_schema, bind_interface=self.cfg.bind_interface)
        with ManagedXrayProcess(self.xray_exe, cfg_obj, ready_port=base_port, capture_log=True) as mx:
            if not mx.started:
                out_err = mx.read_log()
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

            working: list[tuple[ServerNode, float]] = []
            with ThreadPoolExecutor(max_workers=min(len(nodes), 64)) as ex:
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
            base_port = start_port + (batch_num % 10) * 70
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
        Stage-2 sequential precision breakdown:
          - Real direct TCP RTT to proxy endpoint
          - Cold proxy+TLS, Cold TTFB, Cold HTTP, Cold Total
          - Repeat (5x) HTTPS HEAD P50/P95/Max/Min/Stddev/TTFB
          - Mandatory exit geolocation verification on every passing server
          - Optional bounded download/upload/jitter speedtest
        """
        if not nodes:
            return [], {}

        net_type = NetworkType(self.cfg.network_type)
        valid_nodes: list[ServerNode] = []
        results: list[ProbeResult] = []
        speed_map: dict[str, Any] = {}
        ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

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
        with ManagedXrayProcess(self.xray_exe, cfg_obj, ready_port=base_port, capture_log=False) as mx:
            if not mx.started:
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
            seq_probes = max(3, int(self.cfg.quality.probes_per_server))
            for idx, node in enumerate(valid_nodes):
                port = base_port + idx
                tcp_rtt = (
                    measure_direct_tcp_rtt(node.resolved_ipv4, node.port, timeout=2.5, bind_interface=self.cfg.bind_interface)
                    if node.protocol_family != "hysteria2"
                    else None
                )
                pr = measure_https_head_detailed(
                    proxy_port=port,
                    server_id=node.server_id,
                    probe_id=self.cfg.probe_id,
                    network_type=net_type,
                    timeout=timeout_sec,
                    sequential_probes=seq_probes,
                    cold_max_ms=self.cfg.quality.cold_max_ms,
                    direct_tcp_ms=tcp_rtt,
                )
                if probe_passes_sla(pr, max_ms=self.cfg.quality.max_latency_ms, max_cold_ms=self.cfg.quality.cold_max_ms):
                    real_ok = False
                    if detect_exit:
                        ex_cc, geo_ok = detect_exit_country(port, timeout=2.0)
                        if geo_ok and ex_cc:
                            real_ok = True
                            pr.exit_cc = ex_cc
                            pr.geo_verified = True
                            node.exit_cc = ex_cc
                            node.geo_verified = True
                            if node.remark_cc and node.remark_cc not in ("EU", "") and node.remark_cc != ex_cc:
                                node.geo_mismatch = True
                        else:
                            real_ok = verify_real_internet_target(port, timeout=2.5)
                    else:
                        real_ok = True

                    if not real_ok:
                        pr.success = False
                        pr.error_type = "decoy_gstatic_only"
                        pr.error_detail = "Server only passed gstatic.com and dropped real internet/GeoIP traffic"
                    elif speed_runner is not None and self.cfg.enable_speedtest:
                        sp = speed_runner(port, node.server_id, net_type)
                        if sp is not None:
                            speed_map[node.server_id] = sp
                results.append(pr)

        return results, speed_map
