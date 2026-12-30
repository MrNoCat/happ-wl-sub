"""Stage 2 tests: separated cold/repeat metrics, P50/P95/Max, missing-data score caps, confidence rating, 24h/7d/30d history, DB migration, and geolocation verification."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import time
import unittest

from vpn_sub.models import AvailabilityWindows, NetworkType, ProbeResult, ProtocolType, ServerNode
from vpn_sub.parsers import extract_remark_country_iso, infer_country_iso, parse_proxy_uri
from vpn_sub.prober import compute_percentile, measure_https_head_detailed
from vpn_sub.scoring import compute_score
from vpn_sub.state_db import StateDB


VALID_PBK = "i3F_hP7yc9VpcUC2Vn1oAqLyW3hZayGdTybl-VnWdz0"
VALID_UUID = "01859903-3904-4787-8390-31b47dc2d7b9"


class _FakeTLSSocket:
    """Deterministic TLS socket stub simulating realistic TTFB + response timings."""

    def __init__(self, delays_sec: list[float], fail_on_idx: set[int] | None = None):
        self._delays = list(delays_sec)
        self._fail_on = fail_on_idx or set()
        self._req_idx = -1
        self._buf = b""
        self.closed = False

    def sendall(self, _data: bytes):
        self._req_idx += 1
        if self._req_idx in self._fail_on:
            self._buf = b""
            return
        delay = self._delays[min(self._req_idx, len(self._delays) - 1)]
        time.sleep(delay)
        self._buf = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"

    def recv(self, n: int) -> bytes:
        if not self._buf:
            return b""
        chunk, self._buf = self._buf[:n], self._buf[n:]
        return chunk

    def close(self):
        self.closed = True


class TestAccuracyAndHistory(unittest.TestCase):
    def test_percentile_p50_p95_max_calculation(self):
        self.assertIsNone(compute_percentile([], 50.0))
        self.assertEqual(compute_percentile([42.0], 95.0), 42.0)
        vals = [60.0, 65.0, 70.0, 75.0, 120.0]
        self.assertEqual(compute_percentile(vals, 50.0), 70.0)
        # k = 4 * 0.95 = 3.8 -> 75 + 0.8 * (120 - 75) = 111.0
        self.assertEqual(compute_percentile(vals, 95.0), 111.0)
        self.assertEqual(max(vals), 120.0)

    def test_separated_cold_vs_repeat_breakdown_and_ttfb(self):
        from unittest.mock import patch

        # 1st request = cold (~40ms), next 5 requests = repeat (~10..30ms)
        fake_sock = _FakeTLSSocket([0.04, 0.01, 0.015, 0.02, 0.025, 0.03])

        with patch("vpn_sub.prober._open_proxy_tls_tunnel", return_value=(fake_sock, 1.0, 85.0)):
            pr = measure_https_head_detailed(
                proxy_port=25000,
                server_id="srv_sep",
                probe_id="ru-test",
                network_type=NetworkType.HOME,
                sequential_probes=5,
                direct_tcp_ms=34.5,
            )

        self.assertTrue(pr.success)
        # Direct TCP RTT preserved instead of 1.0ms localhost CONNECT!
        self.assertEqual(pr.connect_ms, 34.5)
        self.assertEqual(pr.tls_ms, 85.0)
        self.assertIsNotNone(pr.ttfb_ms)
        self.assertIsNotNone(pr.http_ms)
        self.assertGreaterEqual(pr.http_ms, pr.ttfb_ms)
        self.assertIsNotNone(pr.total_https_ms)
        # Repeat statistics computed across all 5 sequential requests
        self.assertEqual(pr.probes_attempted, 5)
        self.assertEqual(pr.probes_passed, 5)
        self.assertEqual(pr.success_rate_pct, 100.0)
        self.assertIsNotNone(pr.keepalive_med_ms)
        self.assertIsNotNone(pr.keepalive_p95_ms)
        self.assertIsNotNone(pr.keepalive_max_ms)
        self.assertIsNotNone(pr.repeat_ttfb_med_ms)
        self.assertLessEqual(pr.keepalive_min_ms, pr.keepalive_med_ms)
        self.assertLessEqual(pr.keepalive_med_ms, pr.keepalive_p95_ms)
        self.assertLessEqual(pr.keepalive_p95_ms, pr.keepalive_max_ms)
        self.assertTrue(fake_sock.closed)

    def test_missing_measurements_strictly_cap_score_and_lower_confidence(self):
        # 1. Missing download speed -> speed_score=0, total capped <= 65.0, not high confidence
        sc_no_speed = compute_score(
            effective_latency_ms=40.0, success_rate_pct=100.0, latency_stddev_ms=2.0,
            disconnect_count=0, download_mbps=None, upload_mbps=None,
            packet_loss_pct=0.0, jitter_ms=2.0, history_uptime_pct=100.0,
            probes_passed=5, tcp_connect_ms=20.0, cold_total_ms=150.0,
        )
        self.assertEqual(sc_no_speed.speed_score, 0.0)
        self.assertLessEqual(sc_no_speed.total_score, 65.0)
        self.assertTrue(sc_no_speed.score_capped)
        self.assertIn("download_mbps", sc_no_speed.missing_metrics)
        self.assertNotEqual(sc_no_speed.confidence_level, "high")

        # 2. Missing jitter/stddev -> capped <= 60.0
        sc_no_jit = compute_score(
            effective_latency_ms=40.0, success_rate_pct=100.0, latency_stddev_ms=None,
            disconnect_count=0, download_mbps=15.0, upload_mbps=6.0,
            packet_loss_pct=0.0, jitter_ms=None, history_uptime_pct=100.0,
            probes_passed=5, tcp_connect_ms=20.0, cold_total_ms=150.0,
        )
        self.assertLessEqual(sc_no_jit.total_score, 60.0)
        self.assertTrue(sc_no_jit.score_capped)
        self.assertIn("jitter_stddev", sc_no_jit.missing_metrics)

        # 3. Insufficient repeat probes (<3) -> capped <= 60.0
        sc_few_probes = compute_score(
            effective_latency_ms=40.0, success_rate_pct=100.0, latency_stddev_ms=2.0,
            disconnect_count=0, download_mbps=15.0, upload_mbps=6.0,
            packet_loss_pct=0.0, jitter_ms=2.0, history_uptime_pct=100.0,
            probes_passed=2, tcp_connect_ms=20.0, cold_total_ms=150.0,
        )
        self.assertLessEqual(sc_few_probes.total_score, 60.0)
        self.assertTrue(sc_few_probes.score_capped)
        self.assertIn("insufficient_probes", sc_few_probes.missing_metrics)

        # 4. Complete measurements + real >=24h multi-day history -> high confidence, uncapped!
        full_avail = AvailabilityWindows(
            uptime_24h_pct=100.0, samples_24h=12,
            uptime_7d_pct=98.0, samples_7d=48,
            uptime_30d_pct=97.0, samples_30d=120,
            observed_uptime_pct=97.0, observed_samples=120,
            observation_hours=750.0, first_seen_utc="2026-11-29T00:00:00Z",
            disconnect_rate_pct=0.0, total_disconnects_7d=0,
        )
        sc_full = compute_score(
            effective_latency_ms=55.0, success_rate_pct=100.0, latency_stddev_ms=2.5,
            disconnect_count=0, download_mbps=14.0, upload_mbps=6.0,
            packet_loss_pct=0.0, jitter_ms=2.5, history_uptime_pct=99.0,
            availability=full_avail, probes_passed=5, tcp_connect_ms=22.0, cold_total_ms=180.0,
            p95_latency_ms=60.0, max_latency_ms=62.0,
        )
        self.assertFalse(sc_full.score_capped)
        self.assertTrue(sc_full.sla_passed)
        self.assertEqual(sc_full.confidence_level, "high")
        self.assertGreaterEqual(sc_full.confidence_score, 80.0)
        self.assertGreater(sc_full.total_score, 85.0)
        # Verify exact mathematical weighted sum invariant:
        expected_sum = round(
            0.35 * sc_full.latency_score
            + 0.30 * sc_full.stability_score
            + 0.25 * sc_full.speed_score
            + 0.10 * sc_full.history_score,
            2,
        )
        self.assertEqual(sc_full.uncapped_score, expected_sum)
        self.assertEqual(sc_full.total_score, expected_sum)

        # 5. Sub-24h observation span (<24h) MUST NOT report 'high' confidence or >50 history_score
        short_avail = AvailabilityWindows(
            uptime_24h_pct=None, samples_24h=5,
            uptime_7d_pct=None, samples_7d=5,
            uptime_30d_pct=None, samples_30d=5,
            observed_uptime_pct=100.0, observed_samples=5,
            observation_hours=2.5, first_seen_utc="2026-12-30T15:30:00Z",
        )
        sc_short = compute_score(
            effective_latency_ms=55.0, success_rate_pct=100.0, latency_stddev_ms=2.5,
            disconnect_count=0, download_mbps=14.0, upload_mbps=6.0,
            packet_loss_pct=0.0, jitter_ms=2.5, history_uptime_pct=100.0,
            availability=short_avail, probes_passed=5, tcp_connect_ms=22.0, cold_total_ms=180.0,
            p95_latency_ms=60.0, max_latency_ms=62.0,
        )
        self.assertNotEqual(sc_short.confidence_level, "high")
        self.assertLessEqual(sc_short.history_score, 50.0)
        self.assertIn("observation_under_24h", sc_short.missing_metrics)

    def test_24h_7d_30d_availability_windows_and_disconnect_penalty(self):
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(os.path.join(td, "state.db"))
            node = ServerNode(
                server_id="srv_hist", protocol_type=ProtocolType.VLESS_XTLS, protocol_family="vless",
                host="95.85.226.142", resolved_ipv4="95.85.226.142", port=443,
                transport="tcp", security="reality", sni="yandex.ru", raw_remark="NL", source="test", country_iso="NL",
            )
            db.upsert_server(node)
            now = 2_000_000_000.0

            # Insert exact historical rows:
            # - 2 rows within 24h: 2 ok (100% 24h uptime), 0 disconnects
            # - 2 rows at 3 days ago: 1 ok, 1 fail (with 2 disconnects out of 5 probes) -> 7d: 3/4 = 75%, disc = 2/20 = 10%
            # - 2 rows at 20 days ago: 1 ok, 1 fail -> 30d: 4/6 = 66.67%
            # - 1 row at 40 days ago (outside 30d window, ignored!)
            rows = [
                (now - 3600, 1, 70.0, 0, 5),
                (now - 7200, 1, 75.0, 0, 5),
                (now - 3 * 86400, 1, 80.0, 0, 5),
                (now - 3 * 86400 - 100, 0, None, 2, 5),
                (now - 20 * 86400, 1, 85.0, 0, 5),
                (now - 20 * 86400 - 100, 0, None, 1, 5),
                (now - 40 * 86400, 0, None, 3, 5),
            ]
            for ts, ok, med, disc, att in rows:
                db.conn.execute(
                    """
                    INSERT INTO probe_history(
                        server_id, probe_id, network_type, timestamp_utc, checked_ts,
                        success, dns_ok, keepalive_med_ms, probes_attempted, success_rate_pct, disconnect_count
                    ) VALUES (?, 'p1', 'home', '2026-12-30T00:00:00Z', ?, ?, 1, ?, ?, ?, ?)
                    """,
                    ("srv_hist", ts, ok, med, att, 100.0 if ok else 0.0, disc),
                )
            db.conn.commit()

            av = db.get_availability_windows("srv_hist", max_ms=400.0, now_ts=now)
            # First row is 40 days ago (960h >= 720h) -> ALL 24h / 7d / 30d windows are matured!
            self.assertGreaterEqual(av.observation_hours, 720.0)
            self.assertEqual(av.samples_24h, 2)
            self.assertEqual(av.uptime_24h_pct, 100.0)
            self.assertEqual(av.samples_7d, 4)
            self.assertEqual(av.uptime_7d_pct, 75.0)
            self.assertEqual(av.samples_30d, 6)
            self.assertAlmostEqual(av.uptime_30d_pct, 66.67, places=2)
            self.assertAlmostEqual(av.observed_uptime_pct, 66.67, places=2)
            self.assertEqual(av.observed_samples, 6)
            self.assertEqual(av.total_disconnects_7d, 2)
            self.assertEqual(av.disconnect_rate_pct, 10.0)

            # High 7d disconnect frequency must lower stability & total score
            clean_av = AvailabilityWindows(100.0, 12, 100.0, 48, 100.0, 120, 100.0, 120, 750.0, "", disconnect_rate_pct=0.0, total_disconnects_7d=0)
            flaky_av = AvailabilityWindows(100.0, 12, 100.0, 48, 100.0, 120, 100.0, 120, 750.0, "", disconnect_rate_pct=25.0, total_disconnects_7d=30)
            sc_clean = compute_score(80.0, 100.0, 3.0, 0, 10.0, 5.0, 0.0, 3.0, 100.0, availability=clean_av, probes_passed=5, tcp_connect_ms=25.0, cold_total_ms=200.0)
            sc_flaky = compute_score(80.0, 100.0, 3.0, 0, 10.0, 5.0, 0.0, 3.0, 100.0, availability=flaky_av, probes_passed=5, tcp_connect_ms=25.0, cold_total_ms=200.0)
            self.assertGreater(sc_clean.stability_score, sc_flaky.stability_score)
            self.assertGreater(sc_clean.total_score, sc_flaky.total_score)

            # Sub-24h observation span MUST leave 24h / 7d / 30d as None (NEVER fake 100% 30-day uptime!)
            node_new = ServerNode(
                server_id="srv_new", protocol_type=ProtocolType.VLESS_XTLS, protocol_family="vless",
                host="95.85.226.143", resolved_ipv4="95.85.226.143", port=443,
                transport="tcp", security="reality", sni="yandex.ru", raw_remark="NL", source="test", country_iso="NL",
            )
            db.upsert_server(node_new)
            for offset_sec in (1800, 900, 60):
                db.conn.execute(
                    """
                    INSERT INTO probe_history(
                        server_id, probe_id, network_type, timestamp_utc, checked_ts,
                        success, dns_ok, keepalive_med_ms, keepalive_p95_ms, keepalive_max_ms,
                        probes_attempted, success_rate_pct, disconnect_count
                    ) VALUES ('srv_new', 'p1', 'home', '2026-12-30T18:00:00Z', ?, 1, 1, 70.0, 75.0, 78.0, 5, 100.0, 0)
                    """,
                    (now - offset_sec,),
                )
            db.conn.commit()
            av_new = db.get_availability_windows("srv_new", max_ms=400.0, now_ts=now)
            self.assertAlmostEqual(av_new.observation_hours, 0.5, places=1)
            self.assertEqual(av_new.observed_samples, 3)
            self.assertEqual(av_new.observed_uptime_pct, 100.0)
            self.assertIsNone(av_new.uptime_24h_pct)
            self.assertIsNone(av_new.uptime_7d_pct)
            self.assertIsNone(av_new.uptime_30d_pct)
            db.close()

    def test_strict_400ms_sla_consistency_rejects_p95_491_max_570_everywhere(self):
        """Regression test for the Stage 2 contradiction: P50=117.9ms with P95=491.3ms / Max=569.8ms MUST fail SLA everywhere."""
        from vpn_sub.config import AppConfig
        from vpn_sub.metrics import compute_run_metrics
        from vpn_sub.models import LatencyCategory, QualifiedServer, QualityState, probe_passes_sla
        from vpn_sub.publisher import publish_all_feeds

        with tempfile.TemporaryDirectory() as td:
            db = StateDB(os.path.join(td, "sla.db"))
            node = parse_proxy_uri(
                f"vless://{VALID_UUID}@95.85.226.142:443?encryption=none&security=reality&type=tcp"
                f"&flow=xtls-rprx-vision&sni=yandex.ru&fp=chrome&pbk={VALID_PBK}&sid=02827ef8#DE"
            )
            node.resolved_ipv4 = node.host
            node.country_iso = "DE"
            db.upsert_server(node)

            spiky_pr = ProbeResult(
                server_id=node.server_id, probe_id="ru-test", network_type=NetworkType.HOME,
                timestamp_utc="2026-12-30T19:00:00Z", success=True,
                connect_ms=74.2, tls_ms=226.1, ttfb_ms=92.1, http_ms=92.1, total_https_ms=319.1,
                keepalive_med_ms=117.9, keepalive_p95_ms=491.3, keepalive_max_ms=569.8, keepalive_min_ms=90.0,
                probes_attempted=5, probes_passed=5, success_rate_pct=100.0, latency_stddev_ms=190.0,
            )

            # 1. Canonical SLA gate & category
            self.assertFalse(probe_passes_sla(spiky_pr, max_ms=400.0))
            self.assertEqual(spiky_pr.sla_latency_ms, 569.8)
            self.assertEqual(spiky_pr.category, LatencyCategory.EXCLUDED)

            # 2. FSM MUST NEVER mark Healthy!
            new_state = db.record_probe(spiky_pr, max_ms=400.0)
            self.assertNotEqual(new_state, QualityState.HEALTHY)
            self.assertEqual(new_state, QualityState.UNAVAILABLE)

            # 3. Scoring MUST return sla_passed=False, latency_score=0, total_score=0
            sc = compute_score(
                spiky_pr.keepalive_med_ms, 100.0, 190.0, 0, 7.8, None, 0.0, 46.0, 100.0,
                max_ms=400.0, probes_passed=5, tcp_connect_ms=74.2, cold_total_ms=319.1,
                p95_latency_ms=spiky_pr.keepalive_p95_ms, max_latency_ms=spiky_pr.keepalive_max_ms,
            )
            self.assertFalse(sc.sla_passed)
            self.assertEqual(sc.latency_score, 0.0)
            self.assertEqual(sc.total_score, 0.0)

            # 4. Publisher MUST reject it completely!
            cfg = AppConfig()
            q_bad = QualifiedServer(node=node, probe=spiky_pr, speed=None, state=QualityState.HEALTHY, score=sc, display_name="🇩🇪 Germany | XTLS")
            ok_pub, _, warnings, _ = publish_all_feeds(td, cfg, [q_bad], [q_bad], q_bad, xray_exe=None)
            self.assertFalse(ok_pub)
            self.assertTrue(any("569.8ms > 400.0ms" in w for w in warnings), warnings)

            # 5. Metrics MUST classify it under over_400ms_count (NOT working_count!)
            m = compute_run_metrics(
                run_id="r1", cfg=cfg, started_at_utc="2026-12-30T19:00:00Z", finished_at_utc="2026-12-30T19:01:00Z",
                duration_sec=10.0, raw_entries_processed=10, valid_parsed=6, duplicates_removed=2,
                unique_servers=4, invalid_rejected=4, rejection_reasons={"malformed_uri_or_params": 4},
                quarantine_skipped=1, seed_direct_to_stage2=1, stage1_screened=2, stage1_passed=1,
                all_probes=[spiky_pr], published_slots=[], leader=None, state_distribution={},
                source_stats={}, feed_counts={}, fallback_preserved=False, warnings=[],
            )
            self.assertEqual(m.working_count, 0)
            self.assertEqual(m.over_400ms_count, 1)
            self.assertEqual(m.stage2_failed_count, 0)
            # Reconciled funnel accounting invariants!
            self.assertEqual(m.raw_entries_processed, m.valid_parsed + m.invalid_rejected)
            self.assertEqual(sum(m.rejection_reasons.values()), m.invalid_rejected)
            self.assertEqual(m.valid_parsed, m.unique_servers + m.duplicates_removed)
            self.assertEqual(m.unique_servers, m.stage1_screened + m.seed_direct_to_stage2 + m.quarantine_skipped)
            self.assertEqual(m.total_checked, m.working_count + m.over_400ms_count + m.stage2_failed_count)
            db.close()

    def test_stage1_sqlite_schema_auto_migrates_without_losing_data(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "legacy.db")
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE servers (
                    server_id TEXT PRIMARY KEY, protocol_type TEXT NOT NULL, protocol_family TEXT NOT NULL,
                    host TEXT NOT NULL, resolved_ipv4 TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL,
                    transport TEXT NOT NULL, security TEXT NOT NULL, sni TEXT NOT NULL DEFAULT '',
                    country_iso TEXT NOT NULL DEFAULT 'EU', entry_cc TEXT NOT NULL DEFAULT '',
                    exit_cc TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',
                    source_tier TEXT NOT NULL DEFAULT 'public', raw_remark TEXT NOT NULL DEFAULT '',
                    params_json TEXT NOT NULL DEFAULT '{}', state TEXT NOT NULL DEFAULT 'Pending',
                    consecutive_ok INTEGER NOT NULL DEFAULT 0, consecutive_fail INTEGER NOT NULL DEFAULT 0,
                    quarantine_until_ts REAL NOT NULL DEFAULT 0, last_checked_ts REAL NOT NULL DEFAULT 0,
                    last_speed_ts REAL NOT NULL DEFAULT 0, last_score REAL NOT NULL DEFAULT 0,
                    home_verified INTEGER NOT NULL DEFAULT 0, lte_verified INTEGER NOT NULL DEFAULT 0,
                    updated_ts REAL NOT NULL DEFAULT 0
                );
                CREATE TABLE probe_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, server_id TEXT NOT NULL, probe_id TEXT NOT NULL,
                    network_type TEXT NOT NULL, timestamp_utc TEXT NOT NULL, checked_ts REAL NOT NULL,
                    success INTEGER NOT NULL, dns_ok INTEGER NOT NULL, connect_ms REAL, tls_ms REAL,
                    http_ms REAL, total_https_ms REAL, keepalive_med_ms REAL, keepalive_min_ms REAL,
                    success_rate_pct REAL NOT NULL, latency_stddev_ms REAL, disconnect_count INTEGER NOT NULL DEFAULT 0,
                    http_status INTEGER, error_type TEXT NOT NULL DEFAULT '', error_detail TEXT NOT NULL DEFAULT ''
                );
                INSERT INTO servers(server_id, protocol_type, protocol_family, host, port, transport, security)
                VALUES ('old_srv', 'vless_xtls', 'vless', '95.85.226.142', 443, 'tcp', 'reality');
                INSERT INTO probe_history(server_id, probe_id, network_type, timestamp_utc, checked_ts, success, dns_ok, keepalive_med_ms, success_rate_pct)
                VALUES ('old_srv', 'p0', 'home', '2026-12-30T10:00:00Z', 1999999000.0, 1, 1, 88.0, 100.0);
                """
            )
            conn.commit()
            conn.close()

            db = StateDB(db_path)
            cols = {str(r[1]) for r in db.conn.execute("PRAGMA table_info(probe_history);").fetchall()}
            for needed in ("ttfb_ms", "keepalive_p95_ms", "keepalive_max_ms", "repeat_ttfb_med_ms", "probes_attempted"):
                self.assertIn(needed, cols)

            # New Stage-2 probe inserts cleanly alongside preserved Stage-1 row
            pr = ProbeResult(
                server_id="old_srv", probe_id="p1", network_type=NetworkType.HOME,
                timestamp_utc="2026-12-30T18:00:00Z", success=True,
                connect_ms=25.0, tls_ms=60.0, ttfb_ms=15.0, http_ms=18.0, total_https_ms=103.0,
                keepalive_med_ms=72.0, keepalive_p95_ms=85.0, keepalive_max_ms=89.0, keepalive_min_ms=68.0,
                repeat_ttfb_med_ms=69.0, probes_attempted=5, probes_passed=5, success_rate_pct=100.0,
            )
            db.record_probe(pr)
            cnt = db.conn.execute("SELECT COUNT(*) FROM probe_history WHERE server_id = 'old_srv'").fetchone()[0]
            self.assertEqual(cnt, 2)
            db.close()

    def test_geolocation_prefers_real_exit_and_entry_over_fake_remark(self):
        fake_us_uri = (
            f"vless://{VALID_UUID}@95.85.226.142:443?encryption=none&security=reality&type=tcp"
            f"&sni=yandex.ru&fp=chrome&pbk={VALID_PBK}&sid=02827ef8#%F0%9F%87%BA%F0%9F%87%B8%20USA%20Fast"
        )
        node = parse_proxy_uri(fake_us_uri)
        self.assertIsNotNone(node)
        self.assertEqual(node.remark_cc, "US")
        self.assertEqual(extract_remark_country_iso("🇺🇸 USA Fast"), "US")

        # Real exit GeoIP = DE strictly overrides fake US flag!
        self.assertEqual(infer_country_iso(node.raw_remark, entry_cc="RU", exit_cc="DE"), "DE")
        # Non-RU entry IP GeoIP = NL overrides fake US flag when exit_cc unavailable!
        self.assertEqual(infer_country_iso(node.raw_remark, entry_cc="NL", exit_cc=""), "NL")
        # RU relay entry with no exit_cc falls back to remark rather than falsely labelling RU
        self.assertEqual(infer_country_iso(node.raw_remark, entry_cc="RU", exit_cc=""), "US")

    def test_decoy_gstatic_only_server_rejected_in_stage2(self):
        from unittest.mock import MagicMock, patch
        from vpn_sub.config import AppConfig
        from vpn_sub.prober import XrayProber

        node = parse_proxy_uri(
            f"vless://{VALID_UUID}@95.85.226.142:443?encryption=none&security=reality&type=tcp"
            f"&flow=xtls-rprx-vision&sni=yandex.ru&fp=chrome&pbk={VALID_PBK}&sid=02827ef8#NL"
        )
        fake_pr = ProbeResult(
            server_id=node.server_id, probe_id="p1", network_type=NetworkType.HOME,
            timestamp_utc="2026-12-30T18:00:00Z", success=True,
            connect_ms=40.0, tls_ms=120.0, ttfb_ms=55.0, http_ms=55.0, total_https_ms=180.0,
            keepalive_med_ms=60.0, keepalive_p95_ms=62.0, keepalive_max_ms=63.0,
            probes_attempted=5, probes_passed=5, success_rate_pct=100.0,
        )
        mock_mx = MagicMock()
        mock_mx.__enter__.return_value = mock_mx
        mock_mx.started = True

        prober = XrayProber("xray.exe", AppConfig())
        with (
            patch("vpn_sub.prober.ManagedXrayProcess", return_value=mock_mx),
            patch("vpn_sub.prober.measure_direct_tcp_rtt", return_value=40.0),
            patch("vpn_sub.prober.measure_https_head_detailed", return_value=fake_pr),
            patch("vpn_sub.prober.detect_exit_country", return_value=("", False)),
            patch("vpn_sub.prober.verify_real_internet_target", return_value=False),
        ):
            results, speeds = prober.verify_sequential([node], base_port=25900, detect_exit=True, speed_runner=lambda *_: None)

        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].success)
        self.assertEqual(results[0].error_type, "decoy_gstatic_only")
        self.assertEqual(speeds, {})


if __name__ == "__main__":
    unittest.main()
