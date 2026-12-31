"""Reconciled real-data statistics aggregation and monitoring report generation (status.json + report.md)."""

from __future__ import annotations

import json
import os
import statistics
from typing import Any

from .compat import check_client_spec_compatibility
from .config import AppConfig
from .models import (
    LatencyCategory,
    ProbeResult,
    QualifiedServer,
    RunMetrics,
    classify_latency,
    probe_passes_sla,
)
from .prober import compute_percentile


def _fmt_obs_span(hours: float) -> str:
    if hours < 1.0:
        return f"{round(hours * 60)}m"
    if hours < 48.0:
        return f"{round(hours, 1)}h"
    return f"{round(hours / 24.0, 1)}d"


def compute_run_metrics(
    run_id: str,
    cfg: AppConfig,
    started_at_utc: str,
    finished_at_utc: str,
    duration_sec: float,
    raw_entries_processed: int,
    valid_parsed: int,
    duplicates_removed: int,
    unique_servers: int,
    invalid_rejected: int,
    rejection_reasons: dict[str, int],
    quarantine_skipped: int,
    seed_direct_to_stage2: int,
    stage1_screened: int,
    stage1_passed: int,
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
    rollback_performed: bool = False,
    xray_core_valid: bool = False,
) -> RunMetrics:
    """
    Compute all Stage-3 reconciled telemetry statistics with strict accounting invariants:
      - raw_entries_processed == valid_parsed + invalid_rejected
      - valid_parsed          == unique_servers + duplicates_removed
      - unique_servers        == stage1_screened + seed_direct_to_stage2 + quarantine_skipped
      - total_checked         == working_count + over_400ms_count + stage2_failed_count
      - strict <= max_ms SLA applies consistently to P50, P95, AND Max!
    """
    max_ms = cfg.quality.max_latency_ms
    max_cold_ms = cfg.quality.cold_max_ms
    total_checked = len(all_probes)
    working_probes: list[ProbeResult] = []
    over_400_probes: list[ProbeResult] = []
    failed_probes: list[ProbeResult] = []
    stage2_failure_reasons: dict[str, int] = {}

    for p in all_probes:
        if probe_passes_sla(p, max_ms=max_ms, max_cold_ms=max_cold_ms):
            working_probes.append(p)
        elif p.success and p.sla_latency_ms is not None and p.sla_latency_ms > max_ms:
            over_400_probes.append(p)
        else:
            failed_probes.append(p)
            reason = p.error_type or ("cold_over_limit" if p.success else "probe_failed")
            stage2_failure_reasons[reason] = stage2_failure_reasons.get(reason, 0) + 1

    # Latency distribution across SLA-passing working servers (using repeat median P50 + worst SLA)
    med_latencies = [float(p.effective_latency_ms) for p in working_probes if p.effective_latency_ms is not None]
    sla_latencies = [float(p.sla_latency_ms) for p in working_probes if p.sla_latency_ms is not None]
    mean_ms = round(sum(med_latencies) / len(med_latencies), 1) if med_latencies else None
    med_ms = round(statistics.median(med_latencies), 1) if med_latencies else None
    p95_ms = compute_percentile(sla_latencies, 95.0)
    max_ms_val = round(max(sla_latencies), 1) if sla_latencies else None
    avail_pct = round((len(working_probes) / total_checked) * 100.0, 2) if total_checked > 0 else 0.0

    buckets: dict[str, int] = {
        LatencyCategory.EXCELLENT.value: 0,
        LatencyCategory.GOOD.value: 0,
        LatencyCategory.ACCEPTABLE.value: 0,
        LatencyCategory.TOLERABLE.value: 0,
        LatencyCategory.EXCLUDED.value: 0,
    }
    for p in all_probes:
        cat = classify_latency(p.sla_latency_ms, max_ms=max_ms) if p.success else LatencyCategory.EXCLUDED
        buckets[cat.value] = buckets.get(cat.value, 0) + 1

    country_dist: dict[str, int] = {}
    proto_dist: dict[str, int] = {}
    tier_dist: dict[str, int] = {}
    auth_dist: dict[str, int] = {}
    geo_verified_cnt = 0
    geo_mismatch_cnt = 0
    happ_pass = happ_warn = happ_fail = 0
    incy_pass = incy_warn = incy_fail = 0
    syntax_pass = 0

    for item in published_slots:
        country_dist[item.node.country_iso] = country_dist.get(item.node.country_iso, 0) + 1
        proto_dist[item.node.protocol_type.value] = proto_dist.get(item.node.protocol_type.value, 0) + 1
        tier_dist[item.node.source_tier] = tier_dist.get(item.node.source_tier, 0) + 1
        auth_dist[item.node.server_authorization] = auth_dist.get(item.node.server_authorization, 0) + 1
        if item.node.geo_verified:
            geo_verified_cnt += 1
        if item.node.geo_mismatch:
            geo_mismatch_cnt += 1

        crep = check_client_spec_compatibility(item.node, item.display_name, profile_title=cfg.profile_title)
        if crep["syntax_valid"]:
            syntax_pass += 1
        if crep["happ_spec_status"] == "pass":
            happ_pass += 1
        elif crep["happ_spec_status"] == "warn":
            happ_warn += 1
        else:
            happ_fail += 1
        if crep["incy_spec_status"] == "pass":
            incy_pass += 1
        elif crep["incy_spec_status"] == "warn":
            incy_warn += 1
        else:
            incy_fail += 1

    compat_summary = {
        "syntax_valid_count": syntax_pass,
        "published_total": len(published_slots),
        "xray_core_test_passed": xray_core_valid,
        "happ_static_spec": {"pass": happ_pass, "warn": happ_warn, "fail": happ_fail},
        "incy_static_spec": {"pass": incy_pass, "warn": incy_warn, "fail": incy_fail},
        "client_runtime_verified": "unverified_on_device",
    }

    return RunMetrics(
        run_id=run_id,
        probe_id=cfg.probe_id,
        network_type=cfg.network_type,
        started_at_utc=started_at_utc,
        finished_at_utc=finished_at_utc,
        duration_sec=round(duration_sec, 1),
        total_fetched=raw_entries_processed,
        raw_entries_processed=raw_entries_processed,
        valid_parsed=valid_parsed,
        duplicates_removed=duplicates_removed,
        unique_servers=unique_servers,
        invalid_rejected=invalid_rejected,
        rejection_reasons=dict(sorted(rejection_reasons.items())),
        quarantine_skipped=quarantine_skipped,
        seed_direct_to_stage2=seed_direct_to_stage2,
        stage1_screened=stage1_screened,
        stage1_passed=stage1_passed,
        total_checked=total_checked,
        working_count=len(working_probes),
        over_400ms_count=len(over_400_probes),
        stage2_failed_count=len(failed_probes),
        stage2_failure_reasons=dict(sorted(stage2_failure_reasons.items())),
        published_count=len(published_slots),
        mean_latency_ms=mean_ms,
        median_latency_ms=med_ms,
        p95_latency_ms=p95_ms,
        max_latency_ms=max_ms_val,
        availability_pct=avail_pct,
        country_distribution=country_dist,
        protocol_distribution=proto_dist,
        source_tier_distribution=tier_dist,
        authorization_distribution=auth_dist,
        latency_buckets=buckets,
        state_distribution=state_distribution,
        source_stats=source_stats,
        feed_counts=feed_counts,
        compatibility_summary=compat_summary,
        auto_leader_id=leader.node.server_id if leader else "",
        auto_leader_name=leader.display_name if leader else "",
        auto_leader_score=leader.score.total_score if leader else None,
        auto_leader_confidence=leader.score.confidence_level if leader else "low",
        geo_verified_count=geo_verified_cnt,
        geo_mismatch_count=geo_mismatch_cnt,
        private_servers_checked=private_servers_checked,
        private_servers_working=private_servers_working,
        fallback_preserved=fallback_preserved,
        rollback_performed=rollback_performed,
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
    """Atomically write backward-compatible status.json and honest human-readable report.md."""
    selected_rows: list[dict[str, Any]] = []
    for item in published_slots:
        sp = item.speed
        pr = item.probe
        av = item.availability
        crep = check_client_spec_compatibility(item.node, item.display_name, profile_title=cfg.profile_title)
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
            "https_head_med_ms": pr.keepalive_med_ms,
            "https_head_p95_ms": pr.keepalive_p95_ms,
            "https_head_max_ms": pr.keepalive_max_ms,
            "https_head_min_ms": pr.keepalive_min_ms,
            "sla_latency_ms": pr.sla_latency_ms,
            "repeat_ttfb_med_ms": pr.repeat_ttfb_med_ms,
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
            "compatibility": crep,
            "source": item.node.source,
            "source_tier": item.node.source_tier,
            "server_authorization": item.node.server_authorization,
        })

    status_payload: dict[str, Any] = {
        "schema_version": 4,
        "updated_at_utc": metrics.finished_at_utc,
        "max_https_head_ms": cfg.quality.max_latency_ms,
        "sla_rule": "strict_all_repeat_p50_p95_max_le_400ms",
        "publish_mode": cfg.publish_mode,
        "authorized_sources_only": cfg.authorized_sources_only,
        "used_fallback": metrics.fallback_preserved,
        "rollback_performed": metrics.rollback_performed,
        "integrity_verified": metrics.integrity_verified,
        "integrity_manifest": "manifest.json",
        "checksums_file": f"{cfg.feeds_dir}/checksums.sha256",
        "limit": cfg.max_total_main_servers,
        "total_parsed": metrics.valid_parsed,
        "raw_entries_processed": metrics.raw_entries_processed,
        "stage1_working": metrics.stage1_passed,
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

    # Human-readable reconciled Markdown telemetry report
    csum = metrics.compatibility_summary
    lines = [
        "# VPN Subscription Monitoring Report",
        "",
        f"- **Updated (UTC):** `{metrics.finished_at_utc}`",
        f"- **Probe Node:** `{metrics.probe_id}` (`network_type={metrics.network_type}`, `publish_mode={cfg.publish_mode}`)",
        f"- **Strict Latency SLA:** `Repeat P50/P95/Max <= {int(cfg.quality.max_latency_ms)} ms AND Cold HTTPS HEAD <= {int(cfg.quality.cold_max_ms)} ms AND DL >= {cfg.quality.min_download_mbps} Mbps`",
        f"- **Client-Side Auto:** `sub_auto.json` (Happ 6.5 / Xray <=26.11) & `sub_auto_x26.json` (Xray 26.12+ / INCY) run Xray `burstObservatory` (`interval=10s`, `timeout=4s`) + `leastPing` directly on the user's network across all verified unique-IP servers (`{metrics.feed_counts.get('auto', 0)}` nodes).",
        f"- **Run Duration:** `{metrics.duration_sec}s`",
        f"- **Auto Leader:** `{metrics.auto_leader_name or 'none'}` (score: `{metrics.auto_leader_score}`, confidence: `{metrics.auto_leader_confidence}`)",
        f"- **Published Integrity:** `{'VERIFIED' if metrics.integrity_verified else 'UNVERIFIED'}` (`manifest.json`, `{cfg.feeds_dir}/checksums.sha256`)",
        f"- **Compatibility Status:** syntax `{csum.get('syntax_valid_count', 0)}/{csum.get('published_total', 0)}`, Xray `run -test`: `{csum.get('xray_core_test_passed')}`, Happ static spec: `{csum.get('happ_static_spec')}`, INCY static spec: `{csum.get('incy_static_spec')}`, device runtime: `{csum.get('client_runtime_verified')}`",
        "",
        "## Reconciled Funnel Accounting",
        "",
        "| Stage / Metric | Count | Accounting Equation / Notes |",
        "|---|---:|---|",
        f"| Raw entries processed | {metrics.raw_entries_processed} | `valid_parsed ({metrics.valid_parsed}) + rejected_configs ({metrics.invalid_rejected})` |",
        f"| Rejected configs | {metrics.invalid_rejected} | Breakdown by single primary reason below |",
        f"| Valid parsed configs | {metrics.valid_parsed} | `unique_servers ({metrics.unique_servers}) + duplicates_removed ({metrics.duplicates_removed})` |",
        f"| Duplicates removed | {metrics.duplicates_removed} | Canonical server_id & endpoint deduplication |",
        f"| Unique servers | {metrics.unique_servers} | `stage1_screened ({metrics.stage1_screened}) + seed_direct ({metrics.seed_direct_to_stage2}) + quarantine_skipped ({metrics.quarantine_skipped})` |",
        f"| Stage 1 screened / passed | {metrics.stage1_screened} / {metrics.stage1_passed} | Fast HTTPS HEAD screening |",
        f"| Stage 2 deep checked | {metrics.total_checked} | `working_sla ({metrics.working_count}) + over_400ms ({metrics.over_400ms_count}) + failed ({metrics.stage2_failed_count})` |",
        f"| Working (strict P50/P95/Max <= {int(cfg.quality.max_latency_ms)} ms) | {metrics.working_count} | Availability: `{metrics.availability_pct}%` |",
        f"| Over {int(cfg.quality.max_latency_ms)} ms SLA (excluded) | {metrics.over_400ms_count} | Excluded from Healthy, rating, and all feeds |",
        f"| Stage 2 hard failures / decoys | {metrics.stage2_failed_count} | `{metrics.stage2_failure_reasons}` |",
        f"| Published in `main` feed | {metrics.published_count} | No forced slot padding |",
        f"| Working Repeat P50 / P95(SLA) / Max(SLA) | {metrics.median_latency_ms} / {metrics.p95_latency_ms} / {metrics.max_latency_ms} ms | Mean P50: `{metrics.mean_latency_ms} ms` |",
        f"| Geolocation verified / remark mismatches fixed | {metrics.geo_verified_count}/{metrics.published_count} / {metrics.geo_mismatch_count} | Real tunnel exit GeoIP |",
        f"| Server authorization provenance | `{metrics.authorization_distribution}` | Private checked/working: `{metrics.private_servers_working}/{metrics.private_servers_checked}` |",
        f"| Fallback preserved / rollback performed | `{metrics.fallback_preserved}` / `{metrics.rollback_performed}` | Transactional staging + snapshot |",
        "",
    ]

    if metrics.rejection_reasons:
        lines.extend([
            "### Parser Rejection Breakdown (1 config = 1 reason)",
            "",
            "| Primary Reason | Configs Rejected |",
            "|---|---:|",
        ])
        for rname, rcnt in metrics.rejection_reasons.items():
            lines.append(f"| `{rname}` | {rcnt} |")
        lines.append("")

    lines.extend([
        "## Published Servers (Cold Happ-Equivalent Ping + Repeat Keep-Alive Breakdown)",
        "",
        "| Slot | Cold HTTPS HEAD (Happ ping: TCP/TLS/TTFB/Total ms) | Repeat P50/P95/Max (ms) | DL / UL / Jitter | Observed Uptime (n, span) | 24h / 7d / 30d Uptime | Score (Conf) | Auth | State |",
        "|---|---:|---:|---:|---|---|---|---|---|",
    ])
    for r in selected_rows:
        dl = f"{r['download_mbps']}" if r["download_mbps"] is not None else "n/a"
        ul = f"{r['upload_mbps']}" if r["upload_mbps"] is not None else "n/a"
        jit = f"{r['jitter_ms']}ms" if r["jitter_ms"] is not None else "n/a"
        av = r["availability"]
        obs_str = (
            f"{av['observed_uptime_pct']}% (n={av['observed_samples']}, {_fmt_obs_span(av['observation_hours'])}, disc={av['disconnect_rate_pct']}%)"
            if av["observed_uptime_pct"] is not None
            else "n/a"
        )
        u24 = f"{av['uptime_24h_pct']}%" if av["uptime_24h_pct"] is not None else "n/a (<24h)"
        u7 = f"{av['uptime_7d_pct']}%" if av["uptime_7d_pct"] is not None else "n/a (<7d)"
        u30 = f"{av['uptime_30d_pct']}%" if av["uptime_30d_pct"] is not None else "n/a (<30d)"
        sc = r["score"]
        cap_tag = "*" if sc.get("score_capped") else ""
        safe_name = str(r["name"]).replace("|", "\\|")
        lines.append(
            f"| {safe_name} "
            f"| **{r['total_https_ms']} ms** ({r['connect_ms']} / {r['tls_ms']} / {r['ttfb_ms']}) "
            f"| {r['https_head_med_ms']} / {r['https_head_p95_ms']} / {r['https_head_max_ms']} ({r['latency_category']}) "
            f"| {dl} / {ul} Mbps, {jit} "
            f"| {obs_str} "
            f"| {u24} / {u7} / {u30} "
            f"| {sc['total_score']}{cap_tag} ({sc['confidence_level']} {sc['confidence_score']}%) "
            f"| `{r['server_authorization']}` | {r['state']} |"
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
