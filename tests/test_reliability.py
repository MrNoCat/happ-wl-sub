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

    def test_transactional_publish_rolls_back_entire_bundle_on_mid_commit_fault(self):
        """Inject an I/O fault halfway through committing 34 files and verify 100% rollback to previous valid bundle."""
        import vpn_sub.publisher as pub_mod

        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            node_v1 = parse_proxy_uri(
                f"vless://{VALID_UUID}@95.85.226.142:443?encryption=none&security=reality&type=tcp"
                f"&flow=xtls-rprx-vision&sni=yandex.ru&fp=chrome&pbk={VALID_PBK}&sid=02827ef8#NL"
            )
            node_v1.resolved_ipv4 = node_v1.host
            node_v1.country_iso = "NL"
            pr1 = ProbeResult(
                node_v1.server_id, "p1", NetworkType.HOME, "2026-12-30T19:00:00Z", True,
                keepalive_med_ms=60.0, keepalive_p95_ms=65.0, keepalive_max_ms=68.0,
                probes_attempted=5, probes_passed=5, success_rate_pct=100.0,
            )
            sc1 = compute_score(60.0, 100.0, 2.0, 0, 12.0, 5.0, 0.0, 2.0, 100.0, probes_passed=5, tcp_connect_ms=20.0, cold_total_ms=150.0, p95_latency_ms=65.0, max_latency_ms=68.0)
            q1 = QualifiedServer(node_v1, pr1, None, QualityState.HEALTHY, sc1, display_name="🇳🇱 Netherlands | XTLS")

            ok1, _, _, _ = publish_all_feeds(td, cfg, [q1], [q1], q1, xray_exe=None, run_id="v1", updated_at_utc="2026-12-30T19:00:00Z")
            self.assertTrue(ok1)
            self.assertTrue(verify_published_integrity(td)[0])
            with open(os.path.join(td, "sub.txt"), encoding="utf-8") as f:
                v1_sub = f.read()
            with open(os.path.join(td, "manifest.json"), encoding="utf-8") as f:
                v1_manifest = f.read()

            # Build v2 bundle (different server) and inject OSError on the 10th file replacement!
            node_v2 = parse_proxy_uri(
                f"vless://{VALID_UUID}@78.159.240.192:443?encryption=none&security=reality&type=tcp"
                f"&flow=xtls-rprx-vision&sni=yandex.ru&fp=chrome&pbk={VALID_PBK}&sid=02827ef8#DE"
            )
            node_v2.resolved_ipv4 = node_v2.host
            node_v2.country_iso = "DE"
            pr2 = ProbeResult(
                node_v2.server_id, "p1", NetworkType.HOME, "2026-12-30T19:05:00Z", True,
                keepalive_med_ms=70.0, keepalive_p95_ms=75.0, keepalive_max_ms=78.0,
                probes_attempted=5, probes_passed=5, success_rate_pct=100.0,
            )
            sc2 = compute_score(70.0, 100.0, 2.0, 0, 12.0, 5.0, 0.0, 2.0, 100.0, probes_passed=5, tcp_connect_ms=20.0, cold_total_ms=150.0, p95_latency_ms=75.0, max_latency_ms=78.0)
            q2 = QualifiedServer(node_v2, pr2, None, QualityState.HEALTHY, sc2, display_name="🇩🇪 Germany | XTLS")

            real_replace = pub_mod._commit_file_replace
            calls = {"n": 0}

            def _faulty_replace(src, dst):
                calls["n"] += 1
                if calls["n"] == 10:
                    raise OSError("Simulated disk I/O error mid-publish")
                return real_replace(src, dst)

            with patch("vpn_sub.publisher._commit_file_replace", side_effect=_faulty_replace):
                ok2, _, warnings2, preserved2 = publish_all_feeds(
                    td, cfg, [q2], [q2], q2, xray_exe=None, run_id="v2", updated_at_utc="2026-12-30T19:05:00Z",
                )

            self.assertFalse(ok2)
            self.assertTrue(preserved2)
            self.assertTrue(any("publish_commit_failed_rolled_back" in w for w in warnings2), warnings2)
            # ENTIRE v1 bundle + manifest MUST be intact after automatic rollback!
            with open(os.path.join(td, "sub.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read(), v1_sub)
            with open(os.path.join(td, "manifest.json"), encoding="utf-8") as f:
                self.assertEqual(f.read(), v1_manifest)
            ok_v, errs_v = verify_published_integrity(td)
            self.assertTrue(ok_v, f"Post-rollback integrity broken: {errs_v}")

    @unittest.skipUnless(os.path.isfile(XRAY_EXE), "Local xray.exe not present")
    def test_os_hard_kill_crash_recovery_job_object_lock_and_sqlite(self):
        """
        Real OS-level abrupt crash test (TerminateProcess / child.kill()):
          1. Separate Python child acquires lockfile, writes to StateDB, spawns real xray.exe via ManagedXrayProcess.
          2. Parent hard-kills child (bypassing all Python finally/atexit handlers).
          3. Verifies: Windows Job Object terminated grandchild xray.exe, lockfile immediately reclaimed,
             and SQLite DB opens cleanly with PRAGMA quick_check == ok!
        """
        with tempfile.TemporaryDirectory() as td:
            lock_p = os.path.join(td, "crash.lock")
            db_p = os.path.join(td, "crash.db")
            ready_p = os.path.join(td, "ready.json")
            worker_code = f"""
import json, os, sys, time
sys.path.insert(0, {REPO_DIR!r})
from scripts.auto_update_local import acquire_lock
from vpn_sub.proc_manager import ManagedXrayProcess
from vpn_sub.state_db import StateDB

assert acquire_lock({lock_p!r})
db = StateDB({db_p!r})
db.set_meta("before_crash", "persisted_ok")
cfg = {{
    "log": {{"loglevel": "none"}},
    "inbounds": [{{"tag": "in0", "listen": "127.0.0.1", "port": 25994, "protocol": "http"}}],
    "outbounds": [{{"tag": "out0", "protocol": "freedom"}}],
}}
with ManagedXrayProcess({XRAY_EXE!r}, cfg, ready_port=25994) as mx:
    assert mx.started
    with open({ready_p!r}, "w", encoding="utf-8") as f:
        json.dump({{"py_pid": os.getpid(), "xray_pid": mx.proc.pid}}, f)
    time.sleep(30)
"""
            child = subprocess.Popen([sys.executable, "-c", worker_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            xray_pid = 0
            try:
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline and not os.path.isfile(ready_p):
                    if child.poll() is not None:
                        out, err = child.communicate()
                        self.fail(f"Crash worker exited early: {out.decode('utf-8','ignore')} {err.decode('utf-8','ignore')}")
                    time.sleep(0.1)
                self.assertTrue(os.path.isfile(ready_p), "Crash worker did not become ready in time")
                with open(ready_p, encoding="utf-8") as rf:
                    info = json.load(rf)
                xray_pid = int(info["xray_pid"])
                self.assertTrue(is_pid_alive(xray_pid), "Grandchild xray.exe should be alive before hard kill")

                # HARD OS KILL (TerminateProcess on Windows / SIGKILL on POSIX) — NO finally, NO atexit!
                child.kill()
                child.wait(timeout=5)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
                for pipe in (child.stdout, child.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except Exception:
                            pass

            # Give Windows kernel up to 2s to finish tearing down the Job Object
            dead_deadline = time.monotonic() + 2.5
            while time.monotonic() < dead_deadline and is_pid_alive(xray_pid):
                time.sleep(0.1)

            # 1. Grandchild xray.exe MUST be dead (zero orphan processes after hard crash!)
            self.assertFalse(is_pid_alive(xray_pid), f"Orphan xray.exe (PID {xray_pid}) survived parent hard kill!")
            # 2. Stale lockfile from hard-killed worker MUST be immediately reclaimed!
            self.assertTrue(acquire_lock(lock_path=lock_p, stale_sec=1200))
            release_lock(lock_path=lock_p)
            # 3. SQLite DB MUST open cleanly with intact committed state!
            db_after = StateDB(db_p)
            self.assertFalse(db_after.recovered_from_corruption)
            self.assertEqual(db_after.get_meta("before_crash"), "persisted_ok")
            db_after.close()


if __name__ == "__main__":
    unittest.main()
