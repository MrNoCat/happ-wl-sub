"""Stage 2 platform reliability & stress/leak audit tests:
  - Zero hanging/orphan Xray child processes (including under exception)
  - Crash & Windows reboot stale-PID lock recovery
  - Offline network outage preservation of last known good subscription & integrity
  - GitHub push failure isolation
  - Multi-iteration (20x) stress test + RAM (tracemalloc), OS handle/FD, and thread leak audit
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import gc
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from unittest.mock import patch

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from scripts.auto_update_local import acquire_lock, release_lock
from vpn_sub.config import AppConfig
from vpn_sub.models import NetworkType, ProbeResult, ProtocolType, QualifiedServer, QualityState, ServerNode, SpeedResult
from vpn_sub.parsers import deduplicate_nodes, parse_proxy_uri
from vpn_sub.pipeline import run_cycle
from vpn_sub.proc_manager import ManagedXrayProcess, active_managed_count, get_process_handle_count, is_pid_alive
from vpn_sub.publisher import publish_all_feeds, verify_published_integrity, write_integrity_manifest
from vpn_sub.scoring import compute_score, organize_main_slots, select_auto_leader
from vpn_sub.state_db import StateDB


XRAY_EXE = os.path.join(REPO_DIR, "xray_bin", "xray.exe")
VALID_PBK = "i3F_hP7yc9VpcUC2Vn1oAqLyW3hZayGdTybl-VnWdz0"
VALID_UUID = "01859903-3904-4787-8390-31b47dc2d7b9"


class TestReliabilityAndStress(unittest.TestCase):
    @unittest.skipUnless(os.path.isfile(XRAY_EXE), "Local xray.exe not present")
    def test_managed_xray_process_zero_orphans_normal_and_exception(self):
        cfg = {
            "log": {"loglevel": "none"},
            "inbounds": [{"tag": "in0", "listen": "127.0.0.1", "port": 25991, "protocol": "http"}],
            "outbounds": [{"tag": "out0", "protocol": "freedom"}],
        }
        # 1. Normal context exit
        with ManagedXrayProcess(XRAY_EXE, cfg, ready_port=25991, capture_log=True) as mx:
            self.assertTrue(mx.started)
            pid1 = mx.proc.pid
            cfg1, log1 = mx.cfg_path, mx.log_path
            self.assertTrue(is_pid_alive(pid1))
        self.assertFalse(is_pid_alive(pid1))
        self.assertFalse(os.path.exists(cfg1))
        self.assertFalse(os.path.exists(log1))
        self.assertEqual(active_managed_count(), 0)

        # 2. Abrupt Python exception inside `with` block MUST still kill child & clean temp files!
        pid2 = 0
        cfg2 = ""
        with self.assertRaises(RuntimeError):
            with ManagedXrayProcess(XRAY_EXE, cfg, ready_port=25991, capture_log=False) as mx2:
                self.assertTrue(mx2.started)
                pid2 = mx2.proc.pid
                cfg2 = mx2.cfg_path
                raise RuntimeError("Simulated worker crash")
        self.assertFalse(is_pid_alive(pid2))
        self.assertFalse(os.path.exists(cfg2))
        self.assertEqual(active_managed_count(), 0)

    def test_lockfile_crash_reboot_recovery_and_live_pid_exclusion(self):
        with tempfile.TemporaryDirectory() as td:
            lp = os.path.join(td, "test.lock")
            # Simulate crashed Python or Windows reboot: lock holds a dead PID with fresh timestamp
            with open(lp, "w", encoding="utf-8") as f:
                json.dump({"pid": 999999, "ts": time.time()}, f)
            self.assertFalse(is_pid_alive(999999))
            self.assertTrue(acquire_lock(lock_path=lp, stale_sec=1200))

            # Now lock holds OUR live PID -> concurrent invocation MUST be rejected!
            self.assertFalse(acquire_lock(lock_path=lp, stale_sec=1200))
            release_lock(lock_path=lp)
            self.assertFalse(os.path.exists(lp))

    @unittest.skipUnless(os.path.isfile(XRAY_EXE), "Local xray.exe not present")
    def test_offline_network_outage_preserves_last_good_subscription_and_integrity(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            cfg.xray_path = XRAY_EXE
            # Seed last known good subscription + manifest
            node = ServerNode(
                server_id="good_srv", protocol_type=ProtocolType.VLESS_XTLS, protocol_family="vless",
                host="95.85.226.142", resolved_ipv4="95.85.226.142", port=443,
                transport="tcp", security="reality", sni="yandex.ru", raw_remark="NL",
                source="seed", country_iso="NL",
                params={"uuid": VALID_UUID, "flow": "xtls-rprx-vision", "fp": "chrome", "pbk": VALID_PBK, "sid": "02827ef8", "spx": "", "alpn": [], "path": "", "host_hdr": "", "serviceName": "", "mode": ""},
            )
            pr = ProbeResult(
                server_id="good_srv", probe_id="p1", network_type=NetworkType.HOME,
                timestamp_utc="2026-12-30T17:00:00Z", success=True,
                keepalive_med_ms=65.0, keepalive_p95_ms=75.0, keepalive_max_ms=78.0,
                probes_attempted=5, probes_passed=5, success_rate_pct=100.0,
            )
            sc = compute_score(65.0, 100.0, 2.0, 0, 10.0, 5.0, 0.0, 2.0, 100.0, probes_passed=5, tcp_connect_ms=25.0, cold_total_ms=190.0)
            q = QualifiedServer(node=node, probe=pr, speed=None, state=QualityState.HEALTHY, score=sc, display_name="🇳🇱 Netherlands | XTLS")
            ok, counts, _, _ = publish_all_feeds(td, cfg, [q], [q], q, xray_exe=None)
            self.assertTrue(ok)
            write_integrity_manifest(td, cfg, counts, "seed_run", "2026-12-30T17:00:00Z")
            with open(os.path.join(td, "sub.txt"), "r", encoding="utf-8") as f:
                last_good_sub = f.read()

            # Simulate total internet outage: sources fetch returns 0 nodes (offline)
            with patch("vpn_sub.pipeline.SourceFetcher.collect_all", return_value=([], {"offline": 0}, 0, 0)):
                result = run_cycle(td, cfg, preserve_on_empty=True, verbose=False)

            self.assertTrue(result["fallback_preserved"])
            self.assertTrue(result["integrity_verified"])
            with open(os.path.join(td, "sub.txt"), "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), last_good_sub)
            ok_int, errs_int = verify_published_integrity(td)
            self.assertTrue(ok_int, f"Preserved integrity broken: {errs_int}")
            self.assertEqual(active_managed_count(), 0)

    def test_github_push_failure_isolation_in_git_repo(self):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init"], cwd=td, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=td, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=td, capture_output=True, check=True)
            with open(os.path.join(td, "sub.txt"), "w", encoding="utf-8") as f:
                f.write("#profile-title: test\n")
            subprocess.run(["git", "add", "sub.txt"], cwd=td, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=td, capture_output=True, check=True)
            subprocess.run(["git", "remote", "add", "origin", os.path.join(td, "nonexistent_remote.git")], cwd=td, capture_output=True, check=True)

            # Simulated GitHub outage: push fails cleanly, working file intact!
            push = subprocess.run(["git", "push", "origin", "HEAD"], cwd=td, capture_output=True, text=True, timeout=15)
            self.assertNotEqual(push.returncode, 0)
            with open(os.path.join(td, "sub.txt"), "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "#profile-title: test\n")

    def test_stress_and_memory_handle_leak_audit_20_iterations(self):
        """
        Multi-iteration (20x) stress audit verifying:
          - Stable RAM footprint under tracemalloc (no unbounded heap growth)
          - Stable OS handle/FD count (no leaked SQLite/file/socket/process handles)
          - Clean ThreadPoolExecutor parallel task termination (zero leaked threads)
        """
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            db = StateDB(os.path.join(td, "stress.db"))
            sample_uris = [
                f"vless://{VALID_UUID}@95.85.226.{10 + i}:443?encryption=none&security=reality&type=tcp"
                f"&flow=xtls-rprx-vision&sni=yandex.ru&fp=chrome&pbk={VALID_PBK}&sid=02827ef8#%F0%9F%87%B3%F0%9F%87%B1%20NL{i}"
                for i in range(60)
            ]

            def _run_one_iteration(iter_idx: int):
                with ThreadPoolExecutor(max_workers=8) as ex:
                    parsed = [n for n in ex.map(parse_proxy_uri, sample_uris) if n is not None]
                uniq, _ = deduplicate_nodes(parsed)
                qualified = []
                for idx, node in enumerate(uniq[:15]):
                    node.resolved_ipv4 = node.host
                    node.exit_cc = "NL" if idx % 2 == 0 else "DE"
                    node.country_iso = node.exit_cc
                    node.geo_verified = True
                    db.upsert_server(node)
                    pr = ProbeResult(
                        server_id=node.server_id, probe_id="stress", network_type=NetworkType.HOME,
                        timestamp_utc="2026-12-30T18:00:00Z", success=True,
                        connect_ms=22.0, tls_ms=65.0, ttfb_ms=15.0, http_ms=18.0, total_https_ms=105.0,
                        keepalive_med_ms=60.0 + idx, keepalive_p95_ms=70.0 + idx, keepalive_max_ms=75.0 + idx,
                        keepalive_min_ms=55.0 + idx, repeat_ttfb_med_ms=58.0 + idx,
                        probes_attempted=5, probes_passed=5, success_rate_pct=100.0, latency_stddev_ms=2.1,
                    )
                    st = db.record_probe(pr)
                    sp = SpeedResult(
                        server_id=node.server_id, network_type=NetworkType.HOME,
                        timestamp_utc="2026-12-30T18:00:00Z",
                        download_mbps=12.0, upload_mbps=5.0, packet_loss_pct=0.0, jitter_ms=2.2,
                    )
                    db.record_speed(sp)
                    av = db.get_availability_windows(node.server_id)
                    sc = compute_score(
                        pr.keepalive_med_ms, 100.0, 2.1, 0, 12.0, 5.0, 0.0, 2.2,
                        av.uptime_24h_pct or 100.0, availability=av, probes_passed=5,
                        tcp_connect_ms=22.0, cold_total_ms=105.0,
                    )
                    qualified.append(QualifiedServer(node=node, probe=pr, speed=sp, state=st, score=sc, availability=av))
                slots = organize_main_slots(qualified)
                leader = select_auto_leader(slots)
                ok, counts, _, _ = publish_all_feeds(td, cfg, slots, qualified, leader, xray_exe=None)
                assert ok
                write_integrity_manifest(td, cfg, counts, f"stress_{iter_idx}", "2026-12-30T18:00:00Z")
                ok_i, errs_i = verify_published_integrity(td)
                assert ok_i, f"Integrity failed on iter {iter_idx}: {errs_i}"
                if iter_idx % 5 == 0:
                    db.create_verified_backup()

            # Warmup 2 iterations to settle caches & allocator pools
            _run_one_iteration(0)
            _run_one_iteration(1)
            gc.collect()

            base_handles = get_process_handle_count()
            self.assertIsNotNone(base_handles, "get_process_handle_count() must work on 64-bit Windows/Linux")
            base_threads = threading.active_count()
            tracemalloc.start()
            snap_before = tracemalloc.take_snapshot()

            for i in range(2, 22):
                _run_one_iteration(i)

            # Also run 3 real ManagedXrayProcess spawn/teardown cycles if xray.exe is present
            if os.path.isfile(XRAY_EXE):
                mini_cfg = {
                    "log": {"loglevel": "none"},
                    "inbounds": [{"tag": "in0", "listen": "127.0.0.1", "port": 25992, "protocol": "http"}],
                    "outbounds": [{"tag": "out0", "protocol": "freedom"}],
                }
                for _ in range(3):
                    with ManagedXrayProcess(XRAY_EXE, mini_cfg, ready_port=25992, capture_log=False) as mx:
                        self.assertTrue(mx.started)

            gc.collect()
            snap_after = tracemalloc.take_snapshot()
            tracemalloc.stop()
            after_handles = get_process_handle_count()
            after_threads = threading.active_count()
            db.close()

            mem_delta_kb = sum(stat.size_diff for stat in snap_after.compare_to(snap_before, "lineno")) / 1024.0
            handle_delta = (after_handles - base_handles) if (after_handles is not None and base_handles is not None) else 0

            # Strict leak bounds after 20 full pipeline iterations + 3 real Xray process lifecycles
            self.assertLess(mem_delta_kb, 4096.0, f"Possible memory leak: +{mem_delta_kb:.1f} KB over 20 iterations")
            self.assertLessEqual(handle_delta, 15, f"Possible handle/FD leak: +{handle_delta} handles ({base_handles} -> {after_handles})")
            self.assertLessEqual(after_threads, base_threads, f"Leaked threads: {base_threads} -> {after_threads}")
            self.assertEqual(active_managed_count(), 0)


if __name__ == "__main__":
    unittest.main()
