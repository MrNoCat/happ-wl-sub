"""
Bounded throughput, jitter (RFC 3550), packet/probe loss, stability, and reconnect-count testing
through an established local Xray proxy. Strictly byte-capped to avoid overloading infrastructure.
"""

from __future__ import annotations

from datetime import datetime, timezone
import http.client
import math
import time

from .config import QualityConfig
from .models import NetworkType, SpeedResult
from .prober import GSTATIC_HOST, GSTATIC_PATH, _open_proxy_tls_tunnel, _send_https_head_on_socket
from .security import build_strict_tls_context


def _measure_bounded_download(
    proxy_port: int,
    max_bytes: int,
    timeout: float,
) -> tuple[float | None, float | None, int]:
    """
    Download a bounded payload through the proxy via strict HTTPS.
    Returns (download_mbps, throughput_stability_pct, bytes_downloaded).
    """
    targets = [
        ("speed.cloudflare.com", f"/__down?bytes={max_bytes}"),
        ("ajax.googleapis.com", "/ajax/libs/jquery/3.7.1/jquery.min.js"),
        ("cdn.jsdelivr.net", "/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"),
    ]
    ctx = build_strict_tls_context()
    overall_deadline = time.perf_counter() + max(timeout * 1.8, 5.0)
    for host, path in targets:
        if time.perf_counter() >= overall_deadline:
            break
        conn = None
        try:
            rem = max(1.0, min(timeout, overall_deadline - time.perf_counter()))
            conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=rem, context=ctx)
            conn.set_tunnel(host, 443)
            conn.request("GET", path, headers={"Host": host, "User-Agent": "Happ/2.0", "Connection": "close"})
            resp = conn.getresponse()
            if resp.status not in (200, 206):
                resp.read(1024)
                continue

            total = 0
            chunk_rates: list[float] = []
            t_start = time.perf_counter()
            dl_deadline = min(overall_deadline, t_start + timeout)
            while total < max_bytes and time.perf_counter() < dl_deadline:
                tc = time.perf_counter()
                data = resp.read(min(16384, max_bytes - total))
                if not data:
                    break
                dt_c = max(time.perf_counter() - tc, 1e-4)
                total += len(data)
                chunk_rates.append((len(data) * 8.0) / (dt_c * 1_000_000.0))

            elapsed = max(time.perf_counter() - t_start, 1e-3)
            if total < 4096:
                continue
            mbps = round((total * 8.0) / (elapsed * 1_000_000.0), 2)

            if len(chunk_rates) >= 2:
                mean_r = sum(chunk_rates) / len(chunk_rates)
                std_r = math.sqrt(sum((x - mean_r) ** 2 for x in chunk_rates) / len(chunk_rates))
                cv = std_r / max(mean_r, 0.01)
                stability = round(max(0.0, min(100.0, 100.0 * (1.0 - min(cv, 1.0)))), 1)
            else:
                stability = 85.0
            return mbps, stability, total
        except Exception:
            continue
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return None, None, 0


def _measure_bounded_upload(proxy_port: int, payload_bytes: int, timeout: float) -> tuple[float | None, int]:
    """Send a small bounded HTTPS POST payload to measure upload throughput (Mbps)."""
    ctx = build_strict_tls_context()
    conn = None
    try:
        payload = b"0" * payload_bytes
        conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=timeout, context=ctx)
        conn.set_tunnel("speed.cloudflare.com", 443)
        t0 = time.perf_counter()
        conn.request(
            "POST",
            "/__up",
            body=payload,
            headers={
                "Host": "speed.cloudflare.com",
                "Content-Type": "application/octet-stream",
                "Content-Length": str(payload_bytes),
                "User-Agent": "Happ/2.0",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        resp.read(1024)
        elapsed = max(time.perf_counter() - t0, 1e-3)
        if 200 <= resp.status < 300:
            mbps = round((payload_bytes * 8.0) / (elapsed * 1_000_000.0), 2)
            return mbps, payload_bytes
        return None, 0
    except Exception:
        return None, 0
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _measure_jitter_and_loss(
    proxy_port: int,
    samples: int = 5,
    timeout: float = 2.5,
) -> tuple[float | None, float, int]:
    """
    Send `samples` rapid sequential HTTPS HEAD probes over a persistent TLS tunnel.
    Returns (jitter_ms, packet_loss_pct, reconnect_count).
    """
    ctx = build_strict_tls_context()
    tls_sock = None
    rtts: list[float] = []
    reconnects = 0
    try:
        tls_sock, _, _ = _open_proxy_tls_tunnel(proxy_port, GSTATIC_HOST, 443, timeout, ctx)
        for i in range(samples):
            is_last = (i == samples - 1)
            try:
                st, dt = _send_https_head_on_socket(tls_sock, GSTATIC_HOST, GSTATIC_PATH, close=is_last)
                if st in (200, 204):
                    rtts.append(dt)
            except Exception:
                reconnects += 1
                try:
                    tls_sock.close()
                except Exception:
                    pass
                tls_sock = None
                if not is_last:
                    try:
                        tls_sock, _, _ = _open_proxy_tls_tunnel(proxy_port, GSTATIC_HOST, 443, timeout, ctx)
                    except Exception:
                        break
    except Exception:
        pass
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass

    loss_pct = round(((samples - len(rtts)) / max(samples, 1)) * 100.0, 1)
    if len(rtts) >= 2:
        diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
        jitter = round(sum(diffs) / len(diffs), 2)
    elif len(rtts) == 1:
        jitter = 0.0
    else:
        jitter = None
    return jitter, loss_pct, reconnects


def run_bounded_speedtest(
    proxy_port: int,
    server_id: str,
    network_type: NetworkType,
    quality_cfg: QualityConfig,
) -> SpeedResult:
    """Execute bounded download + upload + jitter/loss measurements through the proxy."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    dl_mbps, stab_pct, dl_bytes = _measure_bounded_download(
        proxy_port, max_bytes=quality_cfg.speed_download_bytes, timeout=quality_cfg.speed_timeout_sec
    )
    ul_mbps, ul_bytes = _measure_bounded_upload(
        proxy_port, payload_bytes=quality_cfg.speed_upload_bytes, timeout=quality_cfg.speed_timeout_sec
    )
    jitter_ms, loss_pct, reconnects = _measure_jitter_and_loss(
        proxy_port, samples=5, timeout=min(quality_cfg.speed_timeout_sec, 2.5)
    )
    return SpeedResult(
        server_id=server_id,
        network_type=network_type,
        timestamp_utc=ts,
        download_mbps=dl_mbps,
        upload_mbps=ul_mbps,
        packet_loss_pct=loss_pct,
        jitter_ms=jitter_ms,
        throughput_stability_pct=stab_pct,
        reconnect_count=reconnects,
        bytes_downloaded=dl_bytes,
        bytes_uploaded=ul_bytes,
    )
