"""
Main orchestration pipeline, configurable multi-stage scheduler, and CLI interface.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import signal
import socket
import sys
import time
import uuid

from .config import AppConfig
from .metrics import compute_run_metrics, write_status_and_report
from .models import NetworkType, QualifiedServer, QualityState, ServerNode, SpeedResult, probe_passes_sla
from .parsers import infer_country_iso
from .probe_agent import export_probe_report, ingest_probe_report
from .prober import (
    XrayProber,
    batch_lookup_entry_geoip,
    detect_xray_flat_schema,
    ensure_xray_binary,
)
from .proc_manager import ManagedXrayProcess
from .publisher import publish_all_feeds, verify_published_integrity
from .scoring import compute_score, organize_main_slots, select_auto_leader
from .security import (
    BLOCKED_ENTRY_ASNS,
    SSRF_BLOCK_DOMAINS,
    XRAY_SSRF_BLOCK_CIDRS,
    audit_public_files_for_leaks,
    extract_private_secrets,
    mask_secrets,
    resolve_safe_ipv4,
)
from .sources import SourceFetcher
from .speedtest import run_bounded_speedtest
from .state_db import StateDB


def _build_interface_proxy_config(bind_interface: str, port: int = 23997) -> dict:
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": "dl_in", "listen": "127.0.0.1", "port": port, "protocol": "http"}],
        "outbounds": [
            {"tag": "block", "protocol": "blackhole"},
            {
                "tag": "dl_out",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"interface": bind_interface}},
            },
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "ip": list(XRAY_SSRF_BLOCK_CIDRS), "outboundTag": "block"},
                {"type": "field", "domain": list(SSRF_BLOCK_DOMAINS), "outboundTag": "block"},
                {"type": "field", "inboundTag": ["dl_in"], "outboundTag": "dl_out"},
            ],
        },
    }


def _load_previous_seed_uris(repo_dir: str) -> list[str]:
    uris: list[str] = []
    sub_path = os.path.join(repo_dir, "sub.txt")
    if os.path.isfile(sub_path):
        try:
            with open(sub_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip()
                    if s and not s.startswith("#") and "://" in s:
                        uris.append(s)
        except Exception:
            pass
    return uris


def run_cycle(
    repo_dir: str,
    cfg: AppConfig,
    force_source_refresh: bool = False,
    export_probe_path: str | None = None,
    preserve_on_empty: bool = True,
    verbose: bool = True,
) -> dict:
    """
    Execute one complete verification, speedtest, state-transition, scoring,
    atomic multi-feed publishing, metrics reporting, and SQLite backup cycle.
    """
    socket.setdefaulttimeout(6.0)
    run_id = uuid.uuid4().hex[:12]
    started_dt = datetime.now(timezone.utc)
    started_iso = started_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    t_start = time.perf_counter()

    def _log(msg: str):
        if verbose:
            print(mask_secrets(msg), flush=True)

    xray_exe = ensure_xray_binary(cfg, repo_dir=repo_dir)
    flat_schema = detect_xray_flat_schema(xray_exe)
    db_path = cfg.state_db_path if os.path.isabs(cfg.state_db_path) else os.path.join(repo_dir, cfg.state_db_path)
    db = StateDB(db_path)

    dl_mx: ManagedXrayProcess | None = None
    proxy_url = None
    try:
        if db.recovered_from_corruption:
            _log("[WARN] SQLite state DB recovered from corruption via backup/clean init.")

        if cfg.bind_interface:
            dl_mx = ManagedXrayProcess(
                xray_exe,
                _build_interface_proxy_config(cfg.bind_interface, port=23997),
                ready_port=23997,
                capture_log=False,
            )
            dl_mx.__enter__()
            if dl_mx.started:
                proxy_url = "http://127.0.0.1:23997"

        _log(
            f"[RUN {run_id}] Xray={xray_exe} (flat={flat_schema}) "
            f"probe={cfg.probe_id} net={cfg.network_type} iface={cfg.bind_interface or 'default'}"
        )

        # 1. Fetch & parse sources with strictly reconciled funnel accounting
        seed_uris = [] if cfg.authorized_sources_only else _load_previous_seed_uris(repo_dir)
        fetcher = SourceFetcher(cfg, db=db, proxy_url=proxy_url)
        unique_nodes, source_stats, dup_removed, invalid_rejected = fetcher.collect_all(
            repo_dir=repo_dir,
            seed_uris=seed_uris,
            force_refresh=force_source_refresh,
        )
        cstats = getattr(fetcher, "last_collect_stats", None) or {}
        valid_parsed = int(cstats.get("valid_parsed", len(unique_nodes) + dup_removed))
        raw_entries_processed = int(cstats.get("raw_entries_processed", valid_parsed + invalid_rejected))
        rejection_reasons = dict(cstats.get("rejection_reasons", {}))
        _log(
            f"[SOURCES] raw={raw_entries_processed} valid={valid_parsed} rejected={invalid_rejected} "
            f"dups_removed={dup_removed} unique={len(unique_nodes)}"
        )

        # Persist discovered servers into SQLite and skip actively quarantined servers
        active_candidates: list[ServerNode] = []
        seed_nodes: list[ServerNode] = []
        quarantined_skipped = 0
        for node in unique_nodes:
            db.upsert_server(node)
            if node.source == "previous-live" or node.source_tier == "private":
                seed_nodes.append(node)
            elif db.is_in_quarantine(node.server_id):
                quarantined_skipped += 1
                continue
            else:
                active_candidates.append(node)
        if quarantined_skipped:
            _log(f"[FSM] Skipped {quarantined_skipped} quarantined servers still in cooldown.")

        # 2. Adaptive Stage-1 parallel HTTPS HEAD screening (2.2s cap filters out slow timeouts early)
        prober = XrayProber(xray_exe, cfg, flat_schema=flat_schema)
        _log(f"[STAGE1] Screening {len(active_candidates)} candidates (initial batch={prober.adaptive.current})...")
        stage1_winners = prober.screen_candidates(active_candidates, timeout=2.2, start_port=24000)
        _log(
            f"[STAGE1] Passed={len(stage1_winners)}/{len(active_candidates)} "
            f"(final batch={prober.adaptive.current}, adjustments={prober.adaptive.adjustments})"
        )

        # Merge previous-live + private seeds directly into Stage-2 sequential verification,
        # capping duplicate CDN/same-backend clones (same protocol + credential + SNI + port) at 3
        # so one CDN never wastes minutes of Stage-2 speedtests, while NEVER dropping distinct
        # REALITY servers that merely share a common masquerade SNI!
        stage2_map: dict[str, ServerNode] = {}
        for sn in seed_nodes:
            stage2_map[sn.server_id] = sn
        backend_counts: dict[tuple[str, str, str, int], int] = {}
        for wn, _ in stage1_winners:
            if len(stage2_map) >= 120:
                break
            cred = str(wn.params.get("uuid") or wn.params.get("auth") or wn.params.get("password") or "")
            bkey = (wn.protocol_family, cred, (wn.sni or wn.host).lower(), int(wn.port))
            if cred and wn.sni and backend_counts.get(bkey, 0) >= 3:
                continue
            if wn.server_id not in stage2_map:
                stage2_map[wn.server_id] = wn
                if cred and wn.sni:
                    backend_counts[bkey] = backend_counts.get(bkey, 0) + 1
        stage2_nodes = list(stage2_map.values())[:120]

        # Pre-resolve IPv4 & entry GeoIP/ASN for Stage-2 candidates
        resolved_ips: list[str] = []
        for n in stage2_nodes:
            ip = resolve_safe_ipv4(n.host, allow_cloudflare=cfg.allow_public_cloudflare_ips)
            if ip:
                n.resolved_ipv4 = ip
                resolved_ips.append(ip)
        entry_geo = batch_lookup_entry_geoip(resolved_ips, proxy_url=proxy_url)
        filtered_stage2: list[ServerNode] = []
        for n in stage2_nodes:
            if n.resolved_ipv4 and n.resolved_ipv4 in entry_geo:
                cc, asn = entry_geo[n.resolved_ipv4]
                n.entry_cc = cc
                n.entry_asn = asn
                if asn in BLOCKED_ENTRY_ASNS:
                    continue
            filtered_stage2.append(n)

        # 3. Stage-2 sequential full breakdown + bounded speedtest
        _log(f"[STAGE2] Sequential breakdown + bounded speedtest on {len(filtered_stage2)} candidates...")

        def _speed_cb(proxy_port: int, server_id: str, net_type: NetworkType) -> SpeedResult:
            return run_bounded_speedtest(proxy_port, server_id, net_type, cfg.quality)

        probe_results, speed_map = prober.verify_sequential(
            filtered_stage2,
            base_port=25000,
            detect_exit=True,
            speed_runner=_speed_cb if cfg.enable_speedtest else None,
        )

        # 4. Update SQLite 5-state FSM, compute weighted Auto scores (35/30/25/10) with confidence & 24h/7d/30d history
        node_by_id = {n.server_id: n for n in filtered_stage2}
        lte_verified_ids = db.get_lte_verified_server_ids()
        qualified: list[QualifiedServer] = []
        private_checked = 0
        private_working = 0

        for pr in probe_results:
            node = node_by_id.get(pr.server_id)
            if not node:
                continue
            if node.source_tier == "private":
                private_checked += 1
            new_state = db.record_probe(
                pr,
                max_ms=cfg.quality.max_latency_ms,
                recovery_required=cfg.quality.recovery_consecutive_ok,
                unavailable_fails=cfg.quality.unavailable_fail_threshold,
                quarantine_fails=cfg.quality.quarantine_fail_threshold,
                quarantine_cooldown_sec=cfg.schedule.quarantine_cooldown_sec,
                max_cold_ms=cfg.quality.cold_max_ms,
            )
            sp = speed_map.get(pr.server_id)
            if sp is not None:
                db.record_speed(sp)
            else:
                sp = db.get_latest_speed(pr.server_id)

            # Update factual country ISO strictly preferring verified exit_cc -> non-RU entry_cc -> remark
            resolved_iso = infer_country_iso(
                node.raw_remark,
                entry_cc=node.entry_cc,
                exit_cc=pr.exit_cc or node.exit_cc,
                allow_ru_exit=True,
            )
            if node.remark_cc and node.remark_cc not in ("EU", "") and resolved_iso != "EU" and node.remark_cc != resolved_iso:
                node.geo_mismatch = True
            node.country_iso = resolved_iso
            db.upsert_server(node)

            if not probe_passes_sla(pr, max_ms=cfg.quality.max_latency_ms, max_cold_ms=cfg.quality.cold_max_ms):
                continue
            if (
                sp is not None
                and sp.download_mbps is not None
                and sp.download_mbps < cfg.quality.min_download_mbps
            ):
                continue
            if node.source_tier == "private":
                private_working += 1
            if new_state not in (QualityState.HEALTHY, QualityState.DEGRADED):
                continue

            avail = db.get_availability_windows(pr.server_id, max_ms=cfg.quality.max_latency_ms)
            uptime_pct = (
                avail.observed_uptime_pct
                if avail.observed_uptime_pct is not None
                else db.get_rolling_uptime_pct(pr.server_id, max_ms=cfg.quality.max_latency_ms)
            )
            score = compute_score(
                effective_latency_ms=pr.effective_latency_ms,
                success_rate_pct=pr.success_rate_pct,
                latency_stddev_ms=pr.latency_stddev_ms,
                disconnect_count=pr.disconnect_count,
                download_mbps=sp.download_mbps if sp else None,
                upload_mbps=sp.upload_mbps if sp else None,
                packet_loss_pct=sp.packet_loss_pct if sp else 0.0,
                jitter_ms=sp.jitter_ms if sp else None,
                history_uptime_pct=uptime_pct,
                max_ms=cfg.quality.max_latency_ms,
                availability=avail,
                probes_passed=pr.probes_passed,
                tcp_connect_ms=pr.connect_ms,
                cold_total_ms=pr.total_https_ms,
                p95_latency_ms=pr.keepalive_p95_ms,
                max_latency_ms=pr.keepalive_max_ms,
            )
            if not score.sla_passed:
                continue
            row = db.get_server_row(pr.server_id) or {}
            is_home_v = bool(row.get("home_verified", 0))
            is_lte_v = bool(row.get("lte_verified", 0)) or (pr.server_id in lte_verified_ids)
            qualified.append(
                QualifiedServer(
                    node=node,
                    probe=pr,
                    speed=sp,
                    state=new_state,
                    score=score,
                    home_verified=is_home_v,
                    lte_verified=is_lte_v,
                    history_uptime_pct=uptime_pct,
                    availability=avail,
                )
            )

        # 5. Organize Section-1 structured slots (NO forced slot padding!) & select Auto leader
        finished_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        priv_path = cfg.private_sources_file if os.path.isabs(cfg.private_sources_file) else os.path.join(repo_dir, cfg.private_sources_file)
        private_secrets = extract_private_secrets(priv_path)

        # If publish_mode == "public_repo", isolate private servers into gitignored private_feeds/ ONLY
        public_qualified = [q for q in qualified if cfg.publish_mode != "public_repo" or q.node.source_tier != "private"]
        private_qualified = [q for q in qualified if q.node.source_tier == "private"]

        main_slots = organize_main_slots(
            public_qualified,
            country_slot_order=cfg.country_slot_order,
            max_total=cfg.max_total_main_servers,
        )
        prev_leader_id = db.get_meta("current_auto_leader_id", "")
        leader = select_auto_leader(
            main_slots,
            previous_leader_id=prev_leader_id,
            flap_margin=cfg.quality.auto_flap_margin,
        )
        if leader:
            db.set_meta("current_auto_leader_id", leader.node.server_id)

        # 6. Transactional verification, staging, integrity check, & rollback-capable publication
        pub_ok, feed_counts, warnings, fallback_preserved = publish_all_feeds(
            repo_dir=repo_dir,
            cfg=cfg,
            main_slots=main_slots,
            all_qualified=public_qualified,
            leader=leader,
            xray_exe=xray_exe,
            flat_xray_binary=flat_schema,
            preserve_on_empty=preserve_on_empty,
            run_id=run_id,
            updated_at_utc=finished_iso,
            private_secrets=private_secrets,
            allow_private_nodes=(cfg.publish_mode != "public_repo"),
        )
        rollback_performed = any(w.startswith("publish_commit_failed_rolled_back:") for w in warnings)

        # Publish private-inclusive bundle ONLY to gitignored private_feeds/ when private servers exist
        if cfg.publish_mode == "public_repo" and private_qualified:
            priv_out = cfg.private_feeds_dir if os.path.isabs(cfg.private_feeds_dir) else os.path.join(repo_dir, cfg.private_feeds_dir)
            priv_slots = organize_main_slots(qualified, country_slot_order=cfg.country_slot_order, max_total=cfg.max_total_main_servers)
            priv_leader = select_auto_leader(priv_slots, previous_leader_id=prev_leader_id, flap_margin=cfg.quality.auto_flap_margin)
            publish_all_feeds(
                repo_dir=priv_out,
                cfg=cfg,
                main_slots=priv_slots,
                all_qualified=qualified,
                leader=priv_leader,
                xray_exe=xray_exe,
                flat_xray_binary=flat_schema,
                preserve_on_empty=True,
                run_id=run_id,
                updated_at_utc=finished_iso,
                allow_private_nodes=True,
            )

        # Optional probe-agent export
        if export_probe_path:
            export_probe_report(
                probe_id=cfg.probe_id,
                network_type=NetworkType(cfg.network_type),
                probe_results=probe_results,
                speed_results=list(speed_map.values()),
                out_path=export_probe_path,
                hmac_secret=os.environ.get("VPN_SUB_AGENT_SECRET") or None,
            )

        # 7. Verify live integrity + zero-leak audit + reconciled telemetry & SQLite backup
        duration_sec = time.perf_counter() - t_start
        ok_int, int_errs = verify_published_integrity(repo_dir) if os.path.isfile(os.path.join(repo_dir, "manifest.json")) else (False, ["manifest.json missing"])
        integrity_verified = ok_int
        if not ok_int and pub_ok:
            warnings.extend(f"integrity:{e}" for e in int_errs)

        metrics = compute_run_metrics(
            run_id=run_id,
            cfg=cfg,
            started_at_utc=started_iso,
            finished_at_utc=finished_iso,
            duration_sec=duration_sec,
            raw_entries_processed=raw_entries_processed,
            valid_parsed=valid_parsed,
            duplicates_removed=dup_removed,
            unique_servers=len(unique_nodes),
            invalid_rejected=invalid_rejected,
            rejection_reasons=rejection_reasons,
            quarantine_skipped=quarantined_skipped,
            seed_direct_to_stage2=len(seed_nodes),
            stage1_screened=len(active_candidates),
            stage1_passed=len(stage1_winners),
            all_probes=probe_results,
            published_slots=main_slots if pub_ok else [],
            leader=leader if pub_ok else None,
            state_distribution=db.get_state_distribution(),
            source_stats=source_stats,
            feed_counts=feed_counts,
            fallback_preserved=fallback_preserved,
            warnings=warnings,
            private_servers_checked=private_checked,
            private_servers_working=private_working,
            integrity_verified=integrity_verified,
            rollback_performed=rollback_performed,
            xray_core_valid=bool(pub_ok and xray_exe),
        )
        write_status_and_report(
            repo_dir=repo_dir,
            cfg=cfg,
            metrics=metrics,
            published_slots=main_slots if pub_ok else [],
            adaptive_adjustments=prober.adaptive.adjustments,
        )

        # Full public-repo leak audit (metadata + ALL published feeds/sub files)
        leak_findings = audit_public_files_for_leaks(repo_dir, private_secrets)
        if leak_findings:
            warnings.extend(f"security_leak:{f}" for f in leak_findings)
            _log(f"[SECURITY WARN] Leak audit findings: {leak_findings}")

        db.set_meta("last_run_metrics_json", json.dumps(metrics.to_dict(), ensure_ascii=False))
        if pub_ok:
            db.set_meta("last_good_publish_ts", str(time.time()))
        db.prune_old_history(keep_days=35)
        db.create_verified_backup()

        _log(
            f"[DONE] published={pub_ok} integrity={integrity_verified} main={len(main_slots)} "
            f"working_sla={metrics.working_count}/{metrics.total_checked} over400={metrics.over_400ms_count} "
            f"med={metrics.median_latency_ms}ms p95={metrics.p95_latency_ms}ms max={metrics.max_latency_ms}ms "
            f"duration={metrics.duration_sec}s"
        )
        for item in main_slots:
            sp_s = f"dl={item.speed.download_mbps}Mbps jit={item.speed.jitter_ms}ms" if item.speed else "speed=n/a"
            _log(
                f"  - {item.display_name:26s} | rep={item.probe.keepalive_med_ms}/{item.probe.keepalive_p95_ms}/{item.probe.keepalive_max_ms}ms "
                f"| cold={item.probe.connect_ms}/{item.probe.tls_ms}/{item.probe.ttfb_ms}/{item.probe.total_https_ms}ms "
                f"| score={item.score.total_score:5.1f}({item.score.confidence_level}) | {sp_s} | {item.state.value}"
            )
        return metrics.to_dict()
    finally:
        db.close()
        if dl_mx is not None:
            dl_mx.__exit__(None, None, None)


def run_daemon(repo_dir: str, cfg: AppConfig):
    """Continuous scheduler loop for Russian VPS / Docker / systemd deployments."""
    stop_flag = {"stop": False}

    def _sig_handler(_signum, _frame):
        stop_flag["stop"] = True

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    interval = max(300, int(cfg.schedule.availability_check_sec))
    print(f"[DAEMON] Starting scheduler loop (interval={interval}s, probe={cfg.probe_id}, net={cfg.network_type})", flush=True)
    while not stop_flag["stop"]:
        try:
            run_cycle(repo_dir=repo_dir, cfg=cfg, force_source_refresh=False, preserve_on_empty=True, verbose=True)
        except Exception as e:
            print(mask_secrets(f"[DAEMON ERROR] {type(e).__name__}: {e}"), flush=True)
        slept = 0
        while slept < interval and not stop_flag["stop"]:
            time.sleep(min(5, interval - slept))
            slept += 5


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vpn_sub", description="VPN Subscription Monitoring & Publishing Platform for Happ and Incy")
    parser.add_argument("--repo-dir", default=".", help="Project root directory")
    parser.add_argument("--config", default=None, help="Path to config/settings.json")
    sub = parser.add_subparsers(dest="command")

    p_run = sub.add_parser("run", help="Run a single verification & publish cycle")
    p_run.add_argument("--interface", default=None, help="Physical OS interface (e.g. Ethernet) to bypass VPN TUN")
    p_run.add_argument("--xray", default=None, help="Explicit path to xray binary")
    p_run.add_argument("--max-ms", type=float, default=None, help="Maximum HTTPS HEAD latency in ms (default 400)")
    p_run.add_argument("--network-type", choices=["home", "lte"], default=None, help="Probe network type (home or lte)")
    p_run.add_argument("--probe-id", default=None, help="Probe node identifier")
    p_run.add_argument("--force-refresh", action="store_true", help="Bypass source HTTP cache TTL")
    p_run.add_argument("--no-speedtest", action="store_true", help="Skip bounded speed tests")
    p_run.add_argument("--authorized-only", action="store_true", help="Use ONLY owner-authorized private/provider sources (skip community lists)")
    p_run.add_argument("--publish-mode", choices=["public_repo", "private_endpoint"], default=None, help="Privacy isolation mode")
    p_run.add_argument("--export-probe", default=None, help="Export signed probe JSON report for central ingestion")

    p_daemon = sub.add_parser("daemon", help="Run continuous configurable scheduler loop (VPS/Docker)")
    p_daemon.add_argument("--interface", default=None)
    p_daemon.add_argument("--network-type", choices=["home", "lte"], default=None)

    p_serve = sub.add_parser("serve", help="Run lightweight HTTP subscription server with Happ/Incy headers")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8080)

    p_ingest = sub.add_parser("ingest-probe", help="Ingest a remote probe-agent report (e.g. from LTE device)")
    p_ingest.add_argument("report_path", help="Path to probe report JSON file")

    sub.add_parser("verify-integrity", help="Verify SHA-256 integrity of all published subscription files")

    args = parser.parse_args(argv)
    repo_dir = os.path.abspath(args.repo_dir)
    cfg = AppConfig.load(path=args.config, repo_dir=repo_dir)

    cmd = args.command or "run"
    if cmd == "run":
        if getattr(args, "interface", None):
            cfg.bind_interface = args.interface
        if getattr(args, "xray", None):
            cfg.xray_path = args.xray
        if getattr(args, "max_ms", None) is not None:
            cfg.quality.max_latency_ms = float(args.max_ms)
        if getattr(args, "network_type", None):
            cfg.network_type = args.network_type
        if getattr(args, "probe_id", None):
            cfg.probe_id = args.probe_id
        if getattr(args, "no_speedtest", False):
            cfg.enable_speedtest = False
        if getattr(args, "authorized_only", False):
            cfg.authorized_sources_only = True
        if getattr(args, "publish_mode", None):
            cfg.publish_mode = args.publish_mode
        run_cycle(
            repo_dir=repo_dir,
            cfg=cfg,
            force_source_refresh=getattr(args, "force_refresh", False),
            export_probe_path=getattr(args, "export_probe", None),
        )
        return 0

    if cmd == "daemon":
        if getattr(args, "interface", None):
            cfg.bind_interface = args.interface
        if getattr(args, "network_type", None):
            cfg.network_type = args.network_type
        run_daemon(repo_dir=repo_dir, cfg=cfg)
        return 0

    if cmd == "serve":
        from .http_server import create_subscription_server
        srv = create_subscription_server(repo_dir, cfg, host=args.host, port=args.port)
        print(f"[HTTP] Serving subscriptions on http://{args.host}:{args.port} (root={repo_dir})", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    if cmd == "ingest-probe":
        db_path = cfg.state_db_path if os.path.isabs(cfg.state_db_path) else os.path.join(repo_dir, cfg.state_db_path)
        db = StateDB(db_path)
        try:
            p_cnt, s_cnt = ingest_probe_report(
                db,
                args.report_path,
                hmac_secret=os.environ.get("VPN_SUB_AGENT_SECRET") or None,
                max_ms=cfg.quality.max_latency_ms,
                recovery_required=cfg.quality.recovery_consecutive_ok,
            )
            db.create_verified_backup()
            print(f"[INGEST] Imported {p_cnt} probe records and {s_cnt} speed records.", flush=True)
        finally:
            db.close()
        return 0

    if cmd == "verify-integrity":
        ok_int, errs = verify_published_integrity(repo_dir)
        priv_path = cfg.private_sources_file
        if not os.path.isabs(priv_path):
            priv_path = os.path.join(repo_dir, priv_path)
        leaks = audit_public_files_for_leaks(repo_dir, extract_private_secrets(priv_path))
        if ok_int and not leaks:
            print("[INTEGRITY] OK: all published files match manifest.json & feeds/checksums.sha256; 0 secret leaks.", flush=True)
            return 0
        for e in errs:
            print(f"[INTEGRITY ERROR] {e}", flush=True)
        for lk in leaks:
            print(f"[LEAK ERROR] {lk}", flush=True)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
