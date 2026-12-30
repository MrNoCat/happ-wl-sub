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
from .prober import compute_percentile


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
    private_servers_checked: int = 0,
    private_servers_working: int = 0,
    integrity_verified: bool = False,
) -> RunMetrics:
    """Compute all Stage-2 telemetry statistics strictly from real measurement records."""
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
    p95_ms = compute_percentile(latencies, 95.0)
    max_ms_val = round(max(latencies), 1) if latencies else None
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
    tier_dist: dict[str, int] = {}
    geo_verified_cnt = 0
    geo_mismatch_cnt = 0
    for item in published_slots:
        country_dist[item.node.country_iso] = country_dist.get(item.node.country_iso, 0) + 1
        proto_dist[item.node.protocol_type.value] = proto_dist.get(item.node.protocol_type.value, 0) + 1
        tier_dist[item.node.source_tier] = tier_dist.get(item.node.source_tier, 0) + 1
        if item.node.geo_verified:
            geo_verified_cnt += 1
        if item.node.geo_mismatch:
            geo_mismatch_cnt += 1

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
        p95_latency_ms=p95_ms,
        max_latency_ms=max_ms_val,
        availability_pct=avail_pct,
        country_distribution=country_dist,
        protocol_distribution=proto_dist,
        source_tier_distribution=tier_dist,
        latency_buckets=buckets,
        state_distribution=state_distribution,
        source_stats=source_stats,
        feed_counts=feed_counts,
        auto_leader_id=leader.node.server_id if leader else "",
        auto_leader_name=leader.display_name if leader else "",
        auto_leader_score=leader.score.total_score if leader else None,
        auto_leader_confidence=leader.score.confidence_level if leader else "low",
        geo_verified_count=geo_verified_cnt,
        geo_mismatch_count=geo_mismatch_cnt,
        private_servers_checked=private_servers_checked,
        private_servers_working=private_servers_working,
        fallback_preserved=fallback_preserved,
        integrity_verified=integrity_verified,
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
        av = item.availability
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
            "remark_cc": item.node.remark_cc,
            "geo_verified": item.node.geo_verified,
            "geo_mismatch": item.node.geo_mismatch,
            "state": item.state.value,
            "home_verified": item.home_verified,
            "lte_verified": item.lte_verified,
            # Repeat warm HTTPS HEAD distribution
            "https_head_med_ms": pr.keepalive_med_ms,
            "https_head_p95_ms": pr.keepalive_p95_ms,
            "https_head_max_ms": pr.keepalive_max_ms,
            "https_head_min_ms": pr.keepalive_min_ms,
            "repeat_ttfb_med_ms": pr.repeat_ttfb_med_ms,
            # Separated cold connection breakdown
            "connect_ms": pr.connect_ms,
            "tls_ms": pr.tls_ms,
            "ttfb_ms": pr.ttfb_ms,
            "http_ms": pr.http_ms,
            "total_https_ms": pr.total_https_ms,
            "latency_category": pr.category.value,
            "probes_attempted": pr.probes_attempted,
            "probes_passed": pr.probes_passed,
            "success_rate_pct": pr.success_rate_pct,
            "latency_stddev_ms": pr.latency_stddev_ms,
            "disconnect_count": pr.disconnect_count,
            "download_mbps": sp.download_mbps if sp else None,
            "upload_mbps": sp.upload_mbps if sp else None,
            "jitter_ms": sp.jitter_ms if sp else None,
            "packet_loss_pct": sp.packet_loss_pct if sp else None,
            "throughput_stability_pct": sp.throughput_stability_pct if sp else None,
            "history_uptime_pct": item.history_uptime_pct,
            "availability": av.to_dict(),
            "score": item.score.to_dict(),
            "source": item.node.source,
            "source_tier": item.node.source_tier,
        })

    status_payload: dict[str, Any] = {
        "schema_version": 3,
        "updated_at_utc": metrics.finished_at_utc,
        "max_https_head_ms": cfg.quality.max_latency_ms,
        "used_fallback": metrics.fallback_preserved,
        "integrity_verified": metrics.integrity_verified,
        "integrity_manifest": "manifest.json",
        "checksums_file": f"{cfg.feeds_dir}/checksums.sha256",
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
        f"- **Auto Leader:** `{metrics.auto_leader_name or 'none'}` (score: `{metrics.auto_leader_score}`, confidence: `{metrics.auto_leader_confidence}`)",
        f"- **Published Integrity:** `{'VERIFIED' if metrics.integrity_verified else 'UNVERIFIED'}` (`manifest.json`, `{cfg.feeds_dir}/checksums.sha256`)",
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
        f"| Mean / Median / P95 / Max repeat latency | {metrics.mean_latency_ms} / {metrics.median_latency_ms} / {metrics.p95_latency_ms} / {metrics.max_latency_ms} ms |",
        f"| Availability (current run) | {metrics.availability_pct}% |",
        f"| Geolocation verified / remark mismatches fixed | {metrics.geo_verified_count}/{metrics.published_count} verified, {metrics.geo_mismatch_count} mismatches corrected |",
        f"| Private / authorized VPS servers | {metrics.private_servers_working}/{metrics.private_servers_checked} working |",
        f"| Fallback preserved | {metrics.fallback_preserved} |",
        "",
        "## Published Servers (Separated Cold vs Repeat Breakdown)",
        "",
        "| Slot | Repeat P50/P95/Max (ms) | Cold TCP/TLS/TTFB/Total (ms) | DL / UL / Jitter | 24h / 7d / 30d Uptime (Disc%) | Score (Conf) | Geo | State |",
        "|---|---:|---|---:|---:|---:|---|---|",
    ]
    for r in selected_rows:
        dl = f"{r['download_mbps']}" if r["download_mbps"] is not None else "n/a"
        ul = f"{r['upload_mbps']}" if r["upload_mbps"] is not None else "n/a"
        jit = f"{r['jitter_ms']}ms" if r["jitter_ms"] is not None else "n/a"
        av = r["availability"]
        u24 = f"{av['uptime_24h_pct']}%" if av["uptime_24h_pct"] is not None else "n/a"
        u7 = f"{av['uptime_7d_pct']}%" if av["uptime_7d_pct"] is not None else "n/a"
        u30 = f"{av['uptime_30d_pct']}%" if av["uptime_30d_pct"] is not None else "n/a"
        disc = f"{av['disconnect_rate_pct']}%"
        sc = r["score"]
        cap_tag = "*" if sc.get("score_capped") else ""
        geo_tag = f"{r['country_iso']} ({'exit' if r['geo_verified'] else 'entry/est'}{', fixed' if r['geo_mismatch'] else ''})"
        safe_name = str(r["name"]).replace("|", "\\|")
        lines.append(
            f"| {safe_name} "
            f"| {r['https_head_med_ms']} / {r['https_head_p95_ms']} / {r['https_head_max_ms']} ({r['latency_category']}) "
            f"| {r['connect_ms']} / {r['tls_ms']} / {r['ttfb_ms']} / {r['total_https_ms']} "
            f"| {dl} / {ul} Mbps, {jit} "
            f"| {u24} / {u7} / {u30} ({disc}) "
            f"| {sc['total_score']}{cap_tag} ({sc['confidence_level']} {sc['confidence_score']}%) "
            f"| {geo_tag} | {r['state']} |"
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
