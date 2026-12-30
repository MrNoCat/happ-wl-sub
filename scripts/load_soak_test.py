#!/usr/bin/env python3
"""
Prolonged load & soak test for happ-wl-sub v2.2 (default 120 seconds continuous execution).

Exercises the complete production hot path continuously under concurrent load:
  - Parallel URI parsing & deduplication (ThreadPoolExecutor)
  - SQLite WAL upserts, probe/speed inserts, 24h/7d/30d window queries, & periodic backups
  - Strict SLA evaluation, scoring, & transactional 32-file staging/commit/integrity verification
  - Live HTTP subscription server handling concurrent GET/HEAD/ETag requests
  - Periodic real Xray-core child process spawn/ready/teardown cycles via ManagedXrayProcess

Samples OS RSS (WorkingSetSize), Private Commit RAM, tracemalloc Python heap, OS Handle/FD count,
thread count, SQLite WAL file size, and active managed Xray count every 10 seconds to detect any
sustained memory, handle, thread, or WAL growth after warmup.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import gc
import json
import os
import sys
import tempfile
import threading
import time
import tracemalloc
import urllib.request

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from vpn_sub.config import AppConfig
from vpn_sub.http_server import create_subscription_server
from vpn_sub.models import NetworkType, ProbeResult, QualifiedServer, SpeedResult
from vpn_sub.parsers import deduplicate_nodes, parse_proxy_uri
from vpn_sub.proc_manager import (
    ManagedXrayProcess,
    active_managed_count,
    get_process_handle_count,
    get_process_memory_mb,
)
from vpn_sub.publisher import publish_all_feeds, verify_published_integrity
from vpn_sub.scoring import compute_score, organize_main_slots, select_auto_leader
from vpn_sub.state_db import StateDB


VALID_PBK = "i3F_hP7yc9VpcUC2Vn1oAqLyW3hZayGdTybl-VnWdz0"
VALID_UUID = "01859903-3904-4787-8390-31b47dc2d7b9"
XRAY_EXE = os.path.join(REPO_DIR, "xray_bin", "xray.exe")


def run_soak(duration_sec: int = 120, sample_interval_sec: int = 10) -> dict:
    cfg = AppConfig()
    uris = [
        f"vless://{VALID_UUID}@95.85.226.{10 + i}:443?encryption=none&security=reality&type=tcp"
        f"&flow=xtls-rprx-vision&sni=yandex.ru&fp=chrome&pbk={VALID_PBK}&sid=02827ef8#%F0%9F%87%B3%F0%9F%87%B1%20NL{i}"
        for i in range(100)
    ]
    countries = ["NL", "DE", "EE", "CH", "SE", "PL", "FI"]

    with tempfile.TemporaryDirectory() as td:
        db_path = os.path.join(td, "soak.db")
        db = StateDB(db_path)
        srv = create_subscription_server(td, cfg, host="127.0.0.1", port=0)
        http_port = srv.server_address[1]
        http_thread = threading.Thread(target=srv.serve_forever, daemon=True)
        http_thread.start()

        tracemalloc.start()
        samples: list[dict] = []
        iterations = 0
        xray_cycles = 0
        http_requests = 0
        integrity_failures = 0

        t_start = time.monotonic()
        next_sample_at = t_start

        try:
            while (time.monotonic() - t_start) < duration_sec:
                iterations += 1
                with ThreadPoolExecutor(max_workers=8) as ex:
                    parsed = [n for n in ex.map(parse_proxy_uri, uris) if n is not None]
                uniq, _ = deduplicate_nodes(parsed)

                qualified: list[QualifiedServer] = []
                for idx, node in enumerate(uniq[:14]):
                    node.resolved_ipv4 = node.host
                    node.country_iso = countries[idx % len(countries)]
                    node.exit_cc = node.country_iso
                    node.geo_verified = True
                    db.upsert_server(node)
                    pr = ProbeResult(
                        server_id=node.server_id,
                        probe_id="soak",
                        network_type=NetworkType.HOME,
                        timestamp_utc="2026-12-30T19:00:00Z",
                        success=True,
                        connect_ms=22.0,
                        tls_ms=65.0,
                        ttfb_ms=14.0,
                        http_ms=16.0,
                        total_https_ms=103.0,
                        keepalive_med_ms=55.0 + idx,
                        keepalive_p95_ms=65.0 + idx,
                        keepalive_max_ms=70.0 + idx,
                        keepalive_min_ms=50.0 + idx,
                        repeat_ttfb_med_ms=53.0 + idx,
                        probes_attempted=5,
                        probes_passed=5,
                        success_rate_pct=100.0,
                        latency_stddev_ms=2.0,
                    )
                    st = db.record_probe(pr)
                    sp = SpeedResult(
                        server_id=node.server_id,
                        network_type=NetworkType.HOME,
                        timestamp_utc="2026-12-30T19:00:00Z",
                        download_mbps=14.0,
                        upload_mbps=5.5,
                        packet_loss_pct=0.0,
                        jitter_ms=2.2,
                    )
                    db.record_speed(sp)
                    av = db.get_availability_windows(node.server_id)
                    sc = compute_score(
                        pr.keepalive_med_ms, 100.0, 2.0, 0, 14.0, 5.5, 0.0, 2.2,
                        av.observed_uptime_pct or 100.0, availability=av, probes_passed=5,
                        tcp_connect_ms=22.0, cold_total_ms=103.0,
                        p95_latency_ms=pr.keepalive_p95_ms, max_latency_ms=pr.keepalive_max_ms,
                    )
                    qualified.append(QualifiedServer(node, pr, sp, st, sc, availability=av))

                slots = organize_main_slots(qualified)
                leader = select_auto_leader(slots)
                ok_pub, _, _, _ = publish_all_feeds(
                    td, cfg, slots, qualified, leader, xray_exe=None,
                    run_id=f"soak_{iterations}", updated_at_utc="2026-12-30T19:00:00Z",
                )
                if not ok_pub or not verify_published_integrity(td)[0]:
                    integrity_failures += 1

                # Hit local HTTP server concurrently
                def _http_get(path: str) -> int:
                    with urllib.request.urlopen(f"http://127.0.0.1:{http_port}{path}", timeout=3) as r:
                        r.read()
                        return r.status

                with ThreadPoolExecutor(max_workers=4) as hexec:
                    codes = list(hexec.map(_http_get, ["/sub.txt", "/sub_auto_x26.json", "/manifest.json", "/healthz"]))
                    http_requests += len(codes)

                # Every 10 iterations: run SQLite backup + real Xray spawn/teardown cycle
                if iterations % 10 == 0:
                    db.create_verified_backup()
                    db.conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
                    if os.path.isfile(XRAY_EXE):
                        mini_cfg = {
                            "log": {"loglevel": "none"},
                            "inbounds": [{"tag": "in0", "listen": "127.0.0.1", "port": 25996, "protocol": "http"}],
                            "outbounds": [{"tag": "out0", "protocol": "freedom"}],
                        }
                        with ManagedXrayProcess(XRAY_EXE, mini_cfg, ready_port=25996) as mx:
                            if mx.started:
                                xray_cycles += 1

                now_m = time.monotonic()
                if now_m >= next_sample_at:
                    gc.collect()
                    rss_mb, priv_mb = get_process_memory_mb()
                    cur_tr, peak_tr = tracemalloc.get_traced_memory()
                    wal_path = db_path + "-wal"
                    wal_kb = round(os.path.getsize(wal_path) / 1024.0, 1) if os.path.isfile(wal_path) else 0.0
                    row = {
                        "t_sec": round(now_m - t_start, 1),
                        "iterations": iterations,
                        "xray_cycles": xray_cycles,
                        "http_requests": http_requests,
                        "rss_mb": rss_mb,
                        "private_mb": priv_mb,
                        "py_heap_kb": round(cur_tr / 1024.0, 1),
                        "py_peak_kb": round(peak_tr / 1024.0, 1),
                        "handles": get_process_handle_count(),
                        "threads": threading.active_count(),
                        "wal_kb": wal_kb,
                        "active_xray": active_managed_count(),
                    }
                    samples.append(row)
                    print(
                        f"[SOAK t={row['t_sec']:5.1f}s] iters={iterations:4d} xray={xray_cycles:3d} http={http_requests:5d} "
                        f"rss={row['rss_mb']}MB priv={row['private_mb']}MB py_heap={row['py_heap_kb']}KB "
                        f"handles={row['handles']} threads={row['threads']} wal={row['wal_kb']}KB active_xray={row['active_xray']}",
                        flush=True,
                    )
                    next_sample_at = now_m + sample_interval_sec
        finally:
            srv.shutdown()
            srv.server_close()
            db.close()
            tracemalloc.stop()

        # Post-warmup delta (compare t>=20s warmup sample vs final sample)
        warmup = samples[2] if len(samples) >= 3 else samples[0]
        final = samples[-1]
        summary = {
            "duration_sec": round(time.monotonic() - t_start, 1),
            "iterations": iterations,
            "xray_cycles": xray_cycles,
            "http_requests": http_requests,
            "integrity_failures": integrity_failures,
            "warmup_sample": warmup,
            "final_sample": final,
            "post_warmup_rss_delta_mb": round((final["rss_mb"] or 0) - (warmup["rss_mb"] or 0), 2),
            "post_warmup_private_delta_mb": round((final["private_mb"] or 0) - (warmup["private_mb"] or 0), 2),
            "post_warmup_py_heap_delta_kb": round(final["py_heap_kb"] - warmup["py_heap_kb"], 1),
            "post_warmup_handles_delta": (final["handles"] - warmup["handles"]) if (final["handles"] is not None and warmup["handles"] is not None) else None,
            "active_xray_after": active_managed_count(),
            "samples": samples,
        }
        return summary


def main() -> int:
    ap = argparse.ArgumentParser(description="Prolonged load/soak test for happ-wl-sub")
    ap.add_argument("--duration", type=int, default=120, help="Soak duration in seconds (default 120)")
    ap.add_argument("--interval", type=int, default=10, help="Sampling interval in seconds (default 10)")
    args = ap.parse_args()
    res = run_soak(duration_sec=args.duration, sample_interval_sec=args.interval)
    print("\nSOAK_SUMMARY:", json.dumps({k: v for k, v in res.items() if k != "samples"}, indent=2), flush=True)
    ok = (
        res["integrity_failures"] == 0
        and res["active_xray_after"] == 0
        and abs(res["post_warmup_rss_delta_mb"]) < 25.0
        and (res["post_warmup_handles_delta"] is None or res["post_warmup_handles_delta"] <= 20)
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
