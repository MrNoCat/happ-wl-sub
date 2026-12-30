"""Real-data statistics aggregation and monitoring report generation (status.json + report.md)."""

from __future__ import annotations

import json
import os
import statistics
from typing import Any

from .config import AppConfig
from .models import (
    LatencyCategory,
    ProbeResult,
    QualifiedServer,
    RunMetrics,
    classify_latency,
)


def compute_run_metrics(
    run_id: str,
    cfg: AppConfig,
    started_at_utc: str,
    finished_at_utc: str,
    duration_sec: float,
    total_fetched: int,
    duplicates_removed: int,
    invalid_rejected: int,
    all_probes: list[ProbeResult],
    published_slots: list[QualifiedServer],
    leader: QualifiedServer | None,
    state_distribution: dict[str, int],
    source_stats: dict[str, int],
    feed_counts: dict[str, int],
    fallback_preserved: bool,
    warnings: list[str],
) -> RunMetrics:
    """Compute all Section-12 statistics strictly from real measurement records."""
    total_checked = len(all_probes)
    working_probes = [
        p for p in all_probes
        if p.success and p.effective_latency_ms is not None and p.effective_latency_ms <= cfg.quality.max_latency_ms
    ]
    over_400 = [
        p for p in all_probes
        if p.success and p.effective_latency_ms is not None and p.effective_latency_ms > cfg.quality.max_latency_ms
    ]

    latencies = [float(p.effective_latency_ms) for p in working_probes if p.effective_latency_ms is not None]
    mean_ms = round(sum(latencies) / len(latencies), 1) if latencies else None
    med_ms = round(statistics.median(latencies), 1) if latencies else None
    avail_pct = round((len(working_probes) / total_checked) * 100.0, 2) if total_checked > 0 else 0.0

    buckets: dict[str, int] = {
        LatencyCategory.EXCELLENT.value: 0,
        LatencyCategory.GOOD.value: 0,
        LatencyCategory.ACCEPTABLE.value: 0,
        LatencyCategory.TOLERABLE.value: 0,
        LatencyCategory.EXCLUDED.value: 0,
    }
    for p in all_probes:
        cat = classify_latency(p.effective_latency_ms, max_ms=cfg.quality.max_latency_ms) if p.success else LatencyCategory.EXCLUDED
        buckets[cat.value] = buckets.get(cat.value, 0) + 1

    country_dist: dict[str, int] = {}
    proto_dist: dict[str, int] = {}
    for item in published_slots:
        country_dist[item.node.country_iso] = country_dist.get(item.node.country_iso, 0) + 1
        proto_dist[item.node.protocol_type.value] = proto_dist.get(item.node.protocol_type.value, 0) + 1

    return RunMetrics(
        run_id=run_id,
        probe_id=cfg.probe_id,
        network_type=cfg.network_type,
        started_at_utc=started_at_utc,
        finished_at_utc=finished_at_utc,
        duration_sec=round(duration_sec, 1),
        total_fetched=total_fetched,
        duplicates_removed=duplicates_removed,
        invalid_rejected=invalid_rejected,
        total_checked=total_checked,
        working_count=len(working_probes),
        over_400ms_count=len(over_400),
        published_count=len(published_slots),
        mean_latency_ms=mean_ms,
        median_latency_ms=med_ms,
        availability_pct=avail_pct,
        country_distribution=country_dist,
        protocol_distribution=proto_dist,
        latency_buckets=buckets,
        state_distribution=state_distribution,
        source_stats=source_stats,
        feed_counts=feed_counts,
        auto_leader_id=leader.node.server_id if leader else "",
        auto_leader_name=leader.display_name if leader else "",
        auto_leader_score=leader.score.total_score if leader else None,
        fallback_preserved=fallback_preserved,
        warnings=warnings,
    )


def write_status_and_report(
    repo_dir: str,
    cfg: AppConfig,
    metrics: RunMetrics,
    published_slots: list[QualifiedServer],
    adaptive_adjustments: list[str] | None = None,
):
    """Atomically write backward-compatible status.json and human-readable report.md."""
    selected_rows: list[dict[str, Any]] = []
    for item in published_slots:
        sp = item.speed
        pr = item.probe
        selected_rows.append({
            "name": item.display_name,
            "slot_key": item.slot_key,
            "server_id": item.node.server_id,
            "host": item.node.host,
            "resolved_ipv4": item.node.resolved_ipv4,
            "port": item.node.port,
            "protocol_type": item.node.protocol_type.value,
            "security": item.node.security,
            "type": item.node.transport,
            "sni": item.node.sni,
            "country_iso": item.node.country_iso,
            "entry_cc": item.node.entry_cc,
            "exit_cc": item.node.exit_cc,
            "state": item.state.value,
            "home_verified": item.home_verified,
            "lte_verified": item.lte_verified,
            "https_head_med_ms": pr.keepalive_med_ms,
            "https_head_min_ms": pr.keepalive_min_ms,
            "connect_ms": pr.connect_ms,
            "tls_ms": pr.tls_ms,
            "http_ms": pr.http_ms,
            "total_https_ms": pr.total_https_ms,
            "latency_category": pr.category.value,
            "success_rate_pct": pr.success_rate_pct,
            "latency_stddev_ms": pr.latency_stddev_ms,
            "disconnect_count": pr.disconnect_count,
            "download_mbps": sp.download_mbps if sp else None,
            "upload_mbps": sp.upload_mbps if sp else None,
            "jitter_ms": sp.jitter_ms if sp else None,
            "packet_loss_pct": sp.packet_loss_pct if sp else None,
            "throughput_stability_pct": sp.throughput_stability_pct if sp else None,
            "history_uptime_pct": item.history_uptime_pct,
            "score": item.score.to_dict(),
            "source": item.node.source,
        })

    status_payload: dict[str, Any] = {
        "schema_version": 2,
        "updated_at_utc": metrics.finished_at_utc,
        "max_https_head_ms": cfg.quality.max_latency_ms,
        "used_fallback": metrics.fallback_preserved,
        "limit": cfg.max_total_main_servers,
        "total_parsed": metrics.total_fetched,
        "stage1_working": metrics.working_count,
        "stage2_verified": metrics.working_count,
        "selected_count": metrics.published_count,
        "auto_server_name": cfg.auto_remark,
        "sources": metrics.source_stats,
        "metrics": metrics.to_dict(),
        "adaptive_concurrency_events": adaptive_adjustments or [],
        "selected": selected_rows,
    }

    status_path = os.path.join(repo_dir, "status.json")
    tmp_s = status_path + ".tmp"
    with open(tmp_s, "w", encoding="utf-8", newline="\n") as f:
        json.dump(status_payload, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp_s, status_path)

    # Human-readable Markdown telemetry report
    lines = [
        "# VPN Subscription Monitoring Report",
        "",
        f"- **Updated (UTC):** `{metrics.finished_at_utc}`",
        f"- **Probe Node:** `{metrics.probe_id}` (`network_type={metrics.network_type}`)",
        f"- **Run Duration:** `{metrics.duration_sec}s`",
        f"- **Auto Leader:** `{metrics.auto_leader_name or 'none'}` (score: `{metrics.auto_leader_score}`)",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Total fetched servers | {metrics.total_fetched} |",
        f"| Duplicates removed | {metrics.duplicates_removed} |",
        f"| Invalid / insecure rejected | {metrics.invalid_rejected} |",
        f"| Checked (Stage 2) | {metrics.total_checked} |",
        f"| Working (<= {int(cfg.quality.max_latency_ms)} ms) | {metrics.working_count} |",
        f"| Over {int(cfg.quality.max_latency_ms)} ms (excluded) | {metrics.over_400ms_count} |",
        f"| Published in main feed | {metrics.published_count} |",
        f"| Mean / Median latency | {metrics.mean_latency_ms} ms / {metrics.median_latency_ms} ms |",
        f"| Availability | {metrics.availability_pct}% |",
        f"| Fallback preserved | {metrics.fallback_preserved} |",
        "",
        "## Published Servers",
        "",
        "| Slot | Latency (ms) | Connect/TLS/HTTP | Download / Upload | Jitter | Score | State | Network |",
        "|---|---:|---|---:|---:|---:|---|---|",
    ]
    for r in selected_rows:
        dl = f"{r['download_mbps']} Mbps" if r["download_mbps"] is not None else "n/a"
        ul = f"{r['upload_mbps']} Mbps" if r["upload_mbps"] is not None else "n/a"
        jit = f"{r['jitter_ms']} ms" if r["jitter_ms"] is not None else "n/a"
        net_tag = ("home+lte" if (r["home_verified"] and r["lte_verified"]) else ("lte" if r["lte_verified"] else "home"))
        safe_name = str(r["name"]).replace("|", "\\|")
        lines.append(
            f"| {safe_name} | {r['https_head_med_ms']} ({r['latency_category']}) "
            f"| {r['connect_ms']}/{r['tls_ms']}/{r['http_ms']} "
            f"| {dl} / {ul} | {jit} | {r['score']['total_score']} | {r['state']} | {net_tag} |"
        )

    lines.extend([
        "",
        "## Feeds Published",
        "",
        "| Feed | Servers | URI | Base64 | Xray 26+ JSON | Legacy JSON |",
        "|---|---:|---|---|---|---|",
    ])
    for fname, cnt in metrics.feed_counts.items():
        lines.append(
            f"| `{fname}` | {cnt} | `feeds/{fname}.txt` | `feeds/{fname}_b64.txt` "
            f"| `feeds/{fname}_x26.json` | `feeds/{fname}_legacy.json` |"
        )

    if metrics.warnings:
        lines.extend(["", "## Warnings", ""])
        for w in metrics.warnings:
            lines.append(f"- {w}")

    report_path = os.path.join(repo_dir, "report.md")
    tmp_r = report_path + ".tmp"
    with open(tmp_r, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp_r, report_path)
