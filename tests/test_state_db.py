"""Unit tests for SQLite durability, corruption recovery, 5-state quality FSM, hysteresis, and home vs LTE isolation."""

import os
import tempfile
import unittest

from vpn_sub.models import NetworkType, ProbeResult, ProtocolType, QualityState, ServerNode
from vpn_sub.state_db import StateDB


def _make_node(sid: str = "srv1") -> ServerNode:
    return ServerNode(
        server_id=sid, protocol_type=ProtocolType.VLESS_XTLS, protocol_family="vless",
        host="95.85.226.142", resolved_ipv4="95.85.226.142", port=443,
        transport="tcp", security="reality", sni="yandex.ru",
        raw_remark="NL", source="test", country_iso="NL",
    )


def _make_probe(sid: str, ok: bool, ms: float | None = 80.0, net: NetworkType = NetworkType.HOME, passed: int = 3, disconnects: int = 0) -> ProbeResult:
    return ProbeResult(
        server_id=sid, probe_id="ru-test", network_type=net,
        timestamp_utc="2026-12-30T15:00:00Z", success=ok, dns_ok=True,
        connect_ms=20.0, tls_ms=40.0, http_ms=20.0, total_https_ms=80.0,
        keepalive_med_ms=ms, keepalive_min_ms=ms,
        probes_attempted=3, probes_passed=passed if ok else 0,
        success_rate_pct=100.0 if (ok and passed == 3) else (66.7 if ok else 0.0),
        disconnect_count=disconnects,
    )


class TestStateDBAndFSM(unittest.TestCase):
    def test_five_state_transitions_and_recovery_hysteresis(self):
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(os.path.join(td, "state.db"))
            node = _make_node("s1")
            db.upsert_server(node)
            self.assertEqual(db.get_server_row("s1")["state"], QualityState.PENDING.value)

            # Multi-probe pass admits Pending -> Healthy
            st = db.record_probe(_make_probe("s1", True, ms=85.0, passed=3))
            self.assertEqual(st, QualityState.HEALTHY)

            # 1st failure -> Degraded
            st = db.record_probe(_make_probe("s1", False, ms=None))
            self.assertEqual(st, QualityState.DEGRADED)

            # Single success MUST NOT immediately restore Healthy (hysteresis requires 2 consecutive!)
            st = db.record_probe(_make_probe("s1", True, ms=80.0, passed=3))
            self.assertEqual(st, QualityState.DEGRADED)

            # 2nd consecutive success restores Healthy
            st = db.record_probe(_make_probe("s1", True, ms=78.0, passed=3))
            self.assertEqual(st, QualityState.HEALTHY)

            # 2 consecutive failures -> Unavailable; 4 -> Quarantine
            db.record_probe(_make_probe("s1", False, ms=None))
            st = db.record_probe(_make_probe("s1", False, ms=None))
            self.assertEqual(st, QualityState.UNAVAILABLE)
            db.record_probe(_make_probe("s1", False, ms=None))
            st = db.record_probe(_make_probe("s1", False, ms=None))
            self.assertEqual(st, QualityState.QUARANTINE)
            self.assertTrue(db.is_in_quarantine("s1"))

            # Latency > 400 ms counts as failure even if HTTP 204 succeeded
            node2 = _make_node("s_slow")
            db.upsert_server(node2)
            st_slow = db.record_probe(_make_probe("s_slow", True, ms=415.0, passed=3), max_ms=400.0)
            self.assertEqual(st_slow, QualityState.UNAVAILABLE)
            db.close()

    def test_home_network_never_marks_server_as_lte_verified(self):
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(os.path.join(td, "state.db"))
            db.upsert_server(_make_node("s_home"))
            db.record_probe(_make_probe("s_home", True, ms=75.0, net=NetworkType.HOME))
            row = db.get_server_row("s_home")
            self.assertEqual(row["home_verified"], 1)
            self.assertEqual(row["lte_verified"], 0)
            self.assertNotIn("s_home", db.get_lte_verified_server_ids())

            # Real LTE probe DOES mark lte_verified=1
            db.record_probe(_make_probe("s_home", True, ms=120.0, net=NetworkType.LTE))
            self.assertIn("s_home", db.get_lte_verified_server_ids())
            db.close()

    def test_sqlite_corruption_recovery_from_verified_backup(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "state.db")
            db = StateDB(db_path)
            db.upsert_server(_make_node("s_backup"))
            db.set_meta("current_auto_leader_id", "s_backup")
            self.assertTrue(db.create_verified_backup())
            db.close()

            # Deliberately corrupt the primary SQLite database file
            with open(db_path, "wb") as f:
                f.write(b"CORRUPTED_BINARY_GARBAGE" * 200)

            db2 = StateDB(db_path)
            self.assertTrue(db2.recovered_from_corruption)
            self.assertEqual(db2.get_meta("current_auto_leader_id"), "s_backup")
            self.assertIsNotNone(db2.get_server_row("s_backup"))
            db2.close()

    def test_multithreaded_source_cache_access_is_thread_safe(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(os.path.join(td, "state.db"))
            def _worker(i: int):
                url = f"https://example.net/src_{i}.txt"
                db.put_cached_source(url, f"content-{i}", etag=f"e-{i}")
                got = db.get_cached_source(url)
                return got["content"] if got else ""
            with ThreadPoolExecutor(max_workers=6) as ex:
                results = list(ex.map(_worker, range(12)))
            self.assertEqual(results, [f"content-{i}" for i in range(12)])
            db.close()


if __name__ == "__main__":
    unittest.main()
