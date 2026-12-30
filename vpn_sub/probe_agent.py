"""
Distributed probe-agent report export & ingestion protocol.

Enables running separate Russian probe agents (e.g. home ISP + mobile LTE device / RU VPS)
that export signed JSON probe reports tagged with `probe_id` and `network_type` ('home' | 'lte'),
which the central controller ingests into SQLite without ever conflating home and LTE results.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from typing import Any

from .models import NetworkType, ProbeResult, SpeedResult
from .state_db import StateDB


def _sign_payload(payload_bytes: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()


def export_probe_report(
    probe_id: str,
    network_type: NetworkType,
    probe_results: list[ProbeResult],
    speed_results: list[SpeedResult],
    out_path: str,
    hmac_secret: str | None = None,
) -> str:
    """Serialize real probe & speed measurements to a JSON report file (optionally HMAC-SHA256 signed)."""
    body = {
        "schema_version": 1,
        "probe_id": probe_id,
        "network_type": network_type.value,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "probes": [p.to_dict() for p in probe_results],
        "speeds": [s.to_dict() for s in speed_results],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    envelope: dict[str, Any] = {"payload": body}
    if hmac_secret:
        envelope["hmac_sha256"] = _sign_payload(canonical, hmac_secret)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(envelope, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, out_path)
    return out_path


def ingest_probe_report(
    db: StateDB,
    report_path: str,
    hmac_secret: str | None = None,
    max_ms: float = 400.0,
    recovery_required: int = 2,
) -> tuple[int, int]:
    """
    Verify and ingest a remote probe-agent report into SQLite.
    Returns (probes_ingested, speeds_ingested). Raises ValueError on invalid signature/schema.
    """
    with open(report_path, "r", encoding="utf-8") as f:
        envelope = json.load(f)

    if not isinstance(envelope, dict) or "payload" not in envelope:
        raise ValueError("Invalid probe report envelope")

    body = envelope["payload"]
    if hmac_secret:
        provided = str(envelope.get("hmac_sha256") or "")
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        expected = _sign_payload(canonical, hmac_secret)
        if not hmac.compare_digest(provided, expected):
            raise ValueError("Probe report HMAC signature verification failed")

    net_type = NetworkType(body["network_type"])
    probe_id = str(body["probe_id"])
    p_count = 0
    s_count = 0

    for row in body.get("probes", []):
        if not db.get_server_row(row["server_id"]):
            continue
        pr = ProbeResult(
            server_id=row["server_id"],
            probe_id=row.get("probe_id", probe_id),
            network_type=net_type,
            timestamp_utc=row["timestamp_utc"],
            success=bool(row["success"]),
            dns_ok=bool(row.get("dns_ok", True)),
            connect_ms=row.get("connect_ms"),
            tls_ms=row.get("tls_ms"),
            ttfb_ms=row.get("ttfb_ms"),
            http_ms=row.get("http_ms"),
            total_https_ms=row.get("total_https_ms"),
            keepalive_med_ms=row.get("keepalive_med_ms"),
            keepalive_p95_ms=row.get("keepalive_p95_ms"),
            keepalive_max_ms=row.get("keepalive_max_ms"),
            keepalive_min_ms=row.get("keepalive_min_ms"),
            repeat_ttfb_med_ms=row.get("repeat_ttfb_med_ms"),
            probes_attempted=int(row.get("probes_attempted", 5)),
            probes_passed=int(row.get("probes_passed", 0)),
            success_rate_pct=float(row.get("success_rate_pct", 0.0)),
            latency_stddev_ms=row.get("latency_stddev_ms"),
            disconnect_count=int(row.get("disconnect_count", 0)),
            http_status=row.get("http_status"),
            exit_cc=str(row.get("exit_cc") or ""),
            geo_verified=bool(row.get("geo_verified", False)),
            error_type=str(row.get("error_type") or ""),
            error_detail=str(row.get("error_detail") or ""),
        )
        db.record_probe(pr, max_ms=max_ms, recovery_required=recovery_required)
        p_count += 1

    for row in body.get("speeds", []):
        if not db.get_server_row(row["server_id"]):
            continue
        sp = SpeedResult(
            server_id=row["server_id"],
            network_type=net_type,
            timestamp_utc=row["timestamp_utc"],
            download_mbps=row.get("download_mbps"),
            upload_mbps=row.get("upload_mbps"),
            packet_loss_pct=float(row.get("packet_loss_pct", 0.0)),
            jitter_ms=row.get("jitter_ms"),
            throughput_stability_pct=row.get("throughput_stability_pct"),
            reconnect_count=int(row.get("reconnect_count", 0)),
            bytes_downloaded=int(row.get("bytes_downloaded", 0)),
            bytes_uploaded=int(row.get("bytes_uploaded", 0)),
        )
        db.record_speed(sp)
        s_count += 1

    return p_count, s_count
