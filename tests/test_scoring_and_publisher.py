"""Unit tests for latency categorization, 35/30/25/10 Auto scoring, anti-flap, layout, and atomic fallback publishing."""

import json
import os
import tempfile
import unittest
import urllib.parse

from vpn_sub.config import AppConfig
from vpn_sub.models import (
    LatencyCategory,
    NetworkType,
    ProbeResult,
    ProtocolType,
    QualifiedServer,
    QualityState,
    ServerNode,
    SpeedResult,
    classify_latency,
)
from vpn_sub.publisher import publish_all_feeds
from vpn_sub.scoring import compute_score, organize_main_slots, select_auto_leader


VALID_PBK = "i3F_hP7yc9VpcUC2Vn1oAqLyW3hZayGdTybl-VnWdz0"
VALID_UUID = "01859903-3904-4787-8390-31b47dc2d7b9"


def _make_q(
    sid: str,
    cc: str,
    proto: ProtocolType,
    ms: float,
    dl_mbps: float = 20.0,
    uptime: float = 100.0,
    lte_verified: bool = False,
    state: QualityState = QualityState.HEALTHY,
    jitter: float = 4.0,
) -> QualifiedServer:
    fam = (
        "hysteria2"
        if proto == ProtocolType.HYSTERIA2
        else ("shadowsocks" if proto == ProtocolType.SHADOWSOCKS else ("trojan" if proto == ProtocolType.TROJAN_TLS else "vless"))
    )
    trans = "hysteria" if fam == "hysteria2" else ("xhttp" if proto == ProtocolType.VLESS_XHTTP_TLS else "tcp")
    sec = (
        "none"
        if fam == "shadowsocks"
        else ("tls" if proto in (ProtocolType.HYSTERIA2, ProtocolType.TROJAN_TLS, ProtocolType.VLESS_XHTTP_TLS, ProtocolType.VLESS_WS_TLS) else "reality")
    )
    if fam == "hysteria2":
        params = {"auth": "pass123", "obfs": "", "obfs_password": "", "alpn": ["h3"]}
    elif fam == "shadowsocks":
        params = {"method": "aes-256-gcm", "password": "ssPassword123"}
    elif fam == "trojan":
        params = {"password": "trPassword123", "fp": "chrome", "alpn": [], "path": "", "host_hdr": "", "serviceName": ""}
    else:
        params = {
            "uuid": VALID_UUID,
            "flow": "xtls-rprx-vision" if proto == ProtocolType.VLESS_XTLS else "",
            "fp": "chrome",
            "pbk": VALID_PBK if sec == "reality" else "",
            "sid": "02827ef8" if sec == "reality" else "",
            "spx": "",
            "alpn": [],
            "path": "/api" if trans == "xhttp" else "",
            "host_hdr": "api.example.net" if trans == "xhttp" else "",
            "serviceName": "",
            "mode": "auto" if trans == "xhttp" else "",
        }
    import zlib
    oct4 = 10 + (zlib.crc32(sid.encode("utf-8")) % 220)
    node = ServerNode(
        server_id=sid, protocol_type=proto, protocol_family=fam,
        host=f"95.85.226.{oct4}",
        resolved_ipv4=f"95.85.226.{oct4}",
        port=443, transport=trans, security=sec, sni="yandex.ru",
        raw_remark=cc, source="test", country_iso=cc, params=params,
    )
    pr = ProbeResult(
        server_id=sid, probe_id="p1", network_type=NetworkType.LTE if lte_verified else NetworkType.HOME,
        timestamp_utc="2026-12-30T15:00:00Z", success=True,
        connect_ms=20.0, tls_ms=30.0, http_ms=ms, total_https_ms=ms + 50.0,
        keepalive_med_ms=ms, keepalive_min_ms=ms - 2.0,
        probes_attempted=3, probes_passed=3, success_rate_pct=100.0,
        latency_stddev_ms=jitter, disconnect_count=0,
    )
    sp = SpeedResult(
        server_id=sid, network_type=pr.network_type, timestamp_utc=pr.timestamp_utc,
        download_mbps=dl_mbps, upload_mbps=dl_mbps * 0.4, packet_loss_pct=0.0, jitter_ms=jitter,
    )
    sc = compute_score(ms, 100.0, jitter, 0, dl_mbps, dl_mbps * 0.4, 0.0, jitter, uptime)
    return QualifiedServer(
        node=node, probe=pr, speed=sp, state=state, score=sc,
        home_verified=not lte_verified, lte_verified=lte_verified, history_uptime_pct=uptime,
    )


class TestScoringAndPublisher(unittest.TestCase):
    def test_latency_categories_exact_boundaries(self):
        self.assertEqual(classify_latency(0.0), LatencyCategory.EXCELLENT)
        self.assertEqual(classify_latency(100.0), LatencyCategory.EXCELLENT)
        self.assertEqual(classify_latency(100.1), LatencyCategory.GOOD)
        self.assertEqual(classify_latency(200.0), LatencyCategory.GOOD)
        self.assertEqual(classify_latency(201.0), LatencyCategory.ACCEPTABLE)
        self.assertEqual(classify_latency(300.0), LatencyCategory.ACCEPTABLE)
        self.assertEqual(classify_latency(301.0), LatencyCategory.TOLERABLE)
        self.assertEqual(classify_latency(400.0), LatencyCategory.TOLERABLE)
        self.assertEqual(classify_latency(400.1), LatencyCategory.EXCLUDED)
        self.assertEqual(classify_latency(None), LatencyCategory.EXCLUDED)

    def test_weighted_auto_score_does_not_pick_raw_min_ping_if_unstable_and_slow(self):
        fast_but_bad = compute_score(
            effective_latency_ms=50.0, success_rate_pct=66.7, latency_stddev_ms=80.0,
            disconnect_count=2, download_mbps=1.0, upload_mbps=0.5,
            packet_loss_pct=30.0, jitter_ms=90.0, history_uptime_pct=40.0,
        )
        balanced_good = compute_score(
            effective_latency_ms=95.0, success_rate_pct=100.0, latency_stddev_ms=3.0,
            disconnect_count=0, download_mbps=25.0, upload_mbps=10.0,
            packet_loss_pct=0.0, jitter_ms=4.0, history_uptime_pct=99.0,
        )
        self.assertGreater(balanced_good.total_score, fast_but_bad.total_score)
        # Unmeasured speedtest must never outrank a proven fast server at equal latency
        no_speed = compute_score(60.0, 100.0, 2.0, 0, None, None, 0.0, 2.0, 100.0)
        measured_fast = compute_score(60.0, 100.0, 2.0, 0, 8.5, None, 0.0, 2.0, 100.0)
        self.assertGreater(measured_fast.total_score, no_speed.total_score)

    def test_auto_leader_anti_flap_hysteresis(self):
        incumbent = _make_q("inc", "NL", ProtocolType.VLESS_XTLS, ms=120.0, dl_mbps=6.0)
        slight_challenger = _make_q("chal1", "DE", ProtocolType.VLESS_XTLS, ms=110.0, dl_mbps=6.5)
        strong_challenger = _make_q("chal2", "PL", ProtocolType.VLESS_XTLS, ms=35.0, dl_mbps=10.0)

        picked1 = select_auto_leader([incumbent, slight_challenger], previous_leader_id="inc", flap_margin=5.0)
        self.assertEqual(picked1.node.server_id, "inc")  # Anti-flap holds incumbent!

        picked2 = select_auto_leader([incumbent, strong_challenger], previous_leader_id="inc", flap_margin=5.0)
        self.assertEqual(picked2.node.server_id, "chal2")  # Significant improvement switches cleanly!

    def test_auto_leader_prefers_healthy_vless_over_shadowsocks_and_throttled_nodes(self):
        ss_fast = _make_q("ss_1", "DE", ProtocolType.SHADOWSOCKS, ms=75.0, dl_mbps=6.0)
        vless_good = _make_q("vl_1", "NL", ProtocolType.VLESS_XTLS, ms=110.0, dl_mbps=5.0)
        vless_throttled = _make_q("vl_slow", "FI", ProtocolType.VLESS_REALITY, ms=80.0, dl_mbps=0.04)

        picked = select_auto_leader([ss_fast, vless_good, vless_throttled])
        self.assertEqual(picked.node.server_id, "vl_1")

        # On a shared IP, faster XTLS MUST win over slower throttled VLESS gRPC!
        shared_grpc = _make_q("nl_grpc", "NL", ProtocolType.VLESS_REALITY, ms=145.0, dl_mbps=0.04)
        shared_xtls = _make_q("nl_xtls", "NL", ProtocolType.VLESS_XTLS, ms=85.0, dl_mbps=6.0)
        shared_grpc.node.resolved_ipv4 = "82.41.188.64"
        shared_xtls.node.resolved_ipv4 = "82.41.188.64"
        slots = organize_main_slots([shared_grpc, shared_xtls])
        self.assertEqual(len(slots), 1)
        self.assertEqual(slots[0].node.server_id, "nl_xtls")
        self.assertEqual(slots[0].display_name, "🇳🇱 Netherlands | XTLS")

    def test_structured_slots_and_strict_lte_isolation(self):
        items = [
            _make_q("nl_v", "NL", ProtocolType.VLESS_REALITY, ms=70.0),
            _make_q("nl_x", "NL", ProtocolType.VLESS_XTLS, ms=72.0),
            _make_q("de_x", "DE", ProtocolType.VLESS_XTLS, ms=85.0),
            _make_q("ru_h", "RU", ProtocolType.HYSTERIA2, ms=45.0),
            _make_q("lte_1", "FR", ProtocolType.VLESS_XHTTP_TLS, ms=110.0, lte_verified=True),
            _make_q("lte_2", "FR", ProtocolType.VLESS_XHTTP_TLS, ms=115.0, lte_verified=True),
        ]
        slots = organize_main_slots(items)
        names = [s.display_name for s in slots]
        self.assertIn("🇳🇱 Netherlands | VLESS", names)
        self.assertIn("🇳🇱 Netherlands | XTLS", names)
        self.assertIn("🇩🇪 Germany | XTLS", names)
        self.assertIn("🇷🇺 Russia | Hysteria2", names)
        self.assertIn("🇪🇺 LTE | Резерв #1", names)
        # Never creates fake non-existent Estonia/Switzerland slots!
        self.assertFalse(any("Estonia" in n or "Switzerland" in n for n in names))

    def test_no_forced_five_slot_padding_and_degraded_never_in_stable(self):
        # 6 identical-country Shadowsocks servers -> MUST NOT pad with #2..#5! Only 1 slot emitted!
        same_country = [_make_q(f"de_{i}", "DE", ProtocolType.SHADOWSOCKS, ms=70.0 + i) for i in range(6)]
        slots = organize_main_slots(same_country)
        self.assertEqual(len(slots), 1)
        self.assertEqual(slots[0].display_name, "🇩🇪 Germany | Shadowsocks")

        # Degraded server MUST NEVER appear in `stable` feed (even with low latency & 0 disconnects!)
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            degraded_nl = _make_q("nl_deg", "NL", ProtocolType.VLESS_XTLS, ms=65.0, state=QualityState.DEGRADED, jitter=3.0)
            healthy_de = _make_q("de_ok", "DE", ProtocolType.VLESS_XTLS, ms=80.0, state=QualityState.HEALTHY, jitter=5.0)
            slots2 = organize_main_slots([degraded_nl, healthy_de])
            ok, counts, _, _ = publish_all_feeds(td, cfg, slots2, [degraded_nl, healthy_de], healthy_de, xray_exe=None)
            self.assertTrue(ok)
            self.assertEqual(counts["main"], 2)
            self.assertEqual(counts["stable"], 1)
            with open(os.path.join(td, "feeds", "stable.txt"), encoding="utf-8") as sf:
                stable_txt = urllib.parse.unquote(sf.read())
            self.assertIn("Germany", stable_txt)
            self.assertNotIn("Netherlands", stable_txt)

    def test_atomic_publisher_creates_all_7_feeds_and_preserves_last_good_on_empty(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            items = [
                _make_q("nl_x", "NL", ProtocolType.VLESS_XTLS, ms=70.0),
                _make_q("de_slow", "DE", ProtocolType.VLESS_XTLS, ms=450.0),  # MUST be rejected (>400ms!)
                _make_q("ru_hy2", "RU", ProtocolType.HYSTERIA2, ms=90.0),
            ]
            slots = organize_main_slots(items)
            ok, counts, warnings, preserved = publish_all_feeds(td, cfg, slots, items, slots[0], xray_exe=None)
            self.assertTrue(ok)
            self.assertFalse(preserved)
            # >400ms server must be rejected!
            self.assertEqual(counts["main"], 2)
            self.assertEqual(counts["fast"], 2)
            self.assertEqual(counts["hysteria2"], 1)
            self.assertEqual(counts["lte"], 0)  # No LTE-probed servers -> honestly 0!

            # All 7 feeds x 4 formats + 4 root backward-compatible files must exist and have valid JSON
            for feed in ("main", "fast", "stable", "vless", "hysteria2", "lte", "auto"):
                for ext in (".txt", "_b64.txt", "_x26.json", "_legacy.json"):
                    p = os.path.join(td, "feeds", f"{feed}{ext}")
                    self.assertTrue(os.path.isfile(p), f"Missing feed file: {p}")
                    if ext.endswith(".json"):
                        with open(p, encoding="utf-8") as jf:
                            json.loads(jf.read())

            with open(os.path.join(td, "sub.txt"), encoding="utf-8") as sf:
                orig_sub = sf.read()
            decoded_sub = urllib.parse.unquote(orig_sub)
            # sub.txt MUST NOT emit a misleading hardcoded single-server Auto clone URI;
            # instead it uses Happ's client-side lowestdelay auto-select while JSON feeds carry burstObservatory Auto!
            self.assertNotIn("🇪🇺 Auto — Самый быстрый ⚡", decoded_sub)
            self.assertIn("#subscription-autoconnect-type: lowestdelay", orig_sub)
            self.assertNotIn("de_slow", orig_sub)

            with open(os.path.join(td, "sub_auto_x26.json"), encoding="utf-8") as jf:
                j_x26 = json.load(jf)
            self.assertEqual(j_x26[0]["remarks"], "🇪🇺 Auto — Самый быстрый ⚡")
            self.assertEqual(j_x26[0]["burstObservatory"]["pingConfig"]["interval"], "10s")
            self.assertEqual(j_x26[0]["burstObservatory"]["pingConfig"]["timeout"], "4s")
            self.assertEqual(j_x26[0]["routing"]["balancers"][0]["strategy"]["type"], "leastPing")

            # On empty update failure -> MUST preserve last known good sub.txt!
            ok2, _, _, preserved2 = publish_all_feeds(td, cfg, [], [], None, xray_exe=None, preserve_on_empty=True)
            self.assertFalse(ok2)
            self.assertTrue(preserved2)
            with open(os.path.join(td, "sub.txt"), encoding="utf-8") as sf2:
                self.assertEqual(sf2.read(), orig_sub)

    def test_client_side_auto_json_includes_all_diverse_verified_ips_and_passes_xray_test(self):
        repo_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        xray_exe = os.path.join(repo_dir, "xray_bin", "xray.exe")
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            # 4 verified servers across 4 distinct /24 subnets + 5 redundant clones in 18.239.83.0/24:
            # Auto MUST prioritize every distinct /24 first and cap redundant /24 clones at 2!
            s1 = _make_q("nl_1", "NL", ProtocolType.VLESS_XTLS, ms=75.0, dl_mbps=8.0)
            s2 = _make_q("nl_2", "NL", ProtocolType.VLESS_XTLS, ms=85.0, dl_mbps=7.0)
            s3 = _make_q("de_1", "DE", ProtocolType.VLESS_REALITY, ms=90.0, dl_mbps=6.0)
            s4 = _make_q("de_2", "DE", ProtocolType.VLESS_REALITY, ms=95.0, dl_mbps=5.5)
            s1.node.resolved_ipv4 = s1.node.host = "18.239.83.10"
            s2.node.resolved_ipv4 = s2.node.host = "45.43.206.10"
            s3.node.resolved_ipv4 = s3.node.host = "5.45.103.10"
            s4.node.resolved_ipv4 = s4.node.host = "173.232.201.10"
            clones = []
            for idx in range(5):
                c = _make_q(f"cf_clone_{idx}", "NL", ProtocolType.VLESS_XTLS, ms=76.0 + idx, dl_mbps=8.0)
                c.node.resolved_ipv4 = c.node.host = f"18.239.83.{20 + idx}"
                clones.append(c)
            all_q = [s1, s2, s3, s4] + clones
            slots = organize_main_slots(all_q)
            self.assertEqual(len(slots), 2)

            ok, counts, warnings, _ = publish_all_feeds(
                td, cfg, slots, all_q, slots[0],
                xray_exe=xray_exe if os.path.isfile(xray_exe) else None,
                flat_xray_binary=True,
            )
            self.assertTrue(ok, f"publish_all_feeds failed: {warnings}")
            self.assertEqual(counts["main"], 2)
            # 4 distinct /24 subnets + 1 backup IP from 18.239.83.0/24 = 5 (never 9!)
            self.assertEqual(counts["auto"], 5)

            for fname in ("sub_auto_x26.json", "sub_auto.json"):
                with open(os.path.join(td, fname), encoding="utf-8") as jf:
                    arr = json.load(jf)
                auto_entry = arr[0]
                self.assertEqual(auto_entry["remarks"], cfg.auto_remark)
                proxy_obs = [ob for ob in auto_entry["outbounds"] if str(ob.get("tag", "")).startswith("proxy-")]
                self.assertEqual(len(proxy_obs), 5, f"{fname} must prioritize distinct /24 subnets and cap clones at 2!")
                self.assertEqual(auto_entry["burstObservatory"]["subjectSelector"], ["proxy-"])
                self.assertEqual(auto_entry["burstObservatory"]["pingConfig"]["timeout"], "4s")
                self.assertEqual(auto_entry["burstObservatory"]["pingConfig"]["interval"], "10s")
                self.assertEqual(auto_entry["routing"]["balancers"][0]["strategy"]["type"], "leastPing")
                self.assertEqual(auto_entry["stats"], {})

            # Plain-text feeds/auto.txt must list all 5 diverse pool servers (not 1 hardcoded clone)
            with open(os.path.join(td, "feeds", "auto.txt"), encoding="utf-8") as af:
                auto_lines = [l.strip() for l in af if l.strip() and not l.startswith("#")]
            self.assertEqual(len(auto_lines), 5)

    def test_slow_cold_handshake_and_throttled_download_rejected_from_publication(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()  # cold_max_ms=1000.0, min_download_mbps=0.5
            good_eu = _make_q("de_ok", "DE", ProtocolType.VLESS_XTLS, ms=80.0, dl_mbps=5.0)
            good_eu.probe.total_https_ms = 340.0

            slow_cold_us = _make_q("us_cold", "US", ProtocolType.VLESS_REALITY, ms=155.0, dl_mbps=1.5)
            slow_cold_us.probe.total_https_ms = 2480.7  # Showed n/a in Happ!

            throttled_nl = _make_q("nl_slow", "NL", ProtocolType.VLESS_XTLS, ms=73.8, dl_mbps=0.14)
            throttled_nl.probe.total_https_ms = 642.3  # Showed 1955ms in Happ!

            slots = organize_main_slots([good_eu, slow_cold_us, throttled_nl])
            ok, counts, warnings, _ = publish_all_feeds(
                td, cfg, slots, [good_eu, slow_cold_us, throttled_nl], good_eu, xray_exe=None,
            )
            self.assertTrue(ok)
            self.assertEqual(counts["main"], 1)
            self.assertEqual(counts["auto"], 1)
            self.assertTrue(any("2480.7ms > 1000.0ms" in w for w in warnings), warnings)
            self.assertTrue(any("0.14 Mbps < 0.5 Mbps" in w for w in warnings), warnings)

            # Scoring must also rank faster cold handshake higher at identical repeat latency
            sc_fast_cold = compute_score(120.0, 100.0, 2.0, 0, 5.0, 2.0, 0.0, 2.0, 100.0, cold_total_ms=320.0)
            sc_slow_cold = compute_score(120.0, 100.0, 2.0, 0, 5.0, 2.0, 0.0, 2.0, 100.0, cold_total_ms=850.0)
            self.assertGreater(sc_fast_cold.total_score, sc_slow_cold.total_score)


if __name__ == "__main__":
    unittest.main()
