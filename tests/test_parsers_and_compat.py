"""Unit & real Xray -test compatibility tests across all 7 protocols for Happ and Incy."""

import base64
import os
import unittest

from vpn_sub.compat import check_client_spec_compatibility, check_node_compatibility, validate_xray_json_configs
from vpn_sub.config import AppConfig
from vpn_sub.models import NetworkType, ProbeResult, ProtocolType, QualifiedServer, QualityState, ScoreBreakdown
from vpn_sub.parsers import build_clean_uri, build_xray_outbound, deduplicate_nodes, parse_proxy_uri
from vpn_sub.publisher import build_auto_failover_json, build_single_node_json


REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
XRAY_EXE = os.path.join(REPO_DIR, "xray_bin", "xray.exe")
VALID_PBK = "i3F_hP7yc9VpcUC2Vn1oAqLyW3hZayGdTybl-VnWdz0"
VALID_UUID = "01859903-3904-4787-8390-31b47dc2d7b9"


SAMPLE_URIS = [
    (ProtocolType.VLESS_REALITY, f"vless://{VALID_UUID}@95.85.226.142:443?encryption=none&security=reality&type=tcp&sni=yandex.ru&fp=chrome&pbk={VALID_PBK}&sid=02827ef8#%F0%9F%87%B3%F0%9F%87%B1%20NL"),
    (ProtocolType.VLESS_XTLS, f"vless://{VALID_UUID}@78.159.240.192:443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&sni=yandex.ru&fp=firefox&pbk={VALID_PBK}&sid=02827ef8#%F0%9F%87%A9%F0%9F%87%AA%20DE"),
    (ProtocolType.VLESS_WS_TLS, f"vless://{VALID_UUID}@185.32.6.198:443?encryption=none&security=tls&type=ws&sni=ws.example.net&host=ws.example.net&path=/ws&fp=chrome#%F0%9F%87%A8%F0%9F%87%AD%20CH"),
    (ProtocolType.VLESS_XHTTP_TLS, f"vless://{VALID_UUID}@3.164.159.128:443?encryption=none&security=tls&type=xhttp&sni=api.example.net&host=api.example.net&path=/api/v3&mode=auto&alpn=h3&fp=chrome#%F0%9F%87%AB%F0%9F%87%B7%20FR"),
    (ProtocolType.HYSTERIA2, "hysteria2://myStrongAuthPass@91.107.191.188:443?sni=hy2.example.net#%F0%9F%87%B7%F0%9F%87%BA%20Russia"),
    (ProtocolType.TROJAN_TLS, "trojan://myTrojanSecret@177.202.94.4:443?security=tls&type=tcp&sni=tr.example.net&fp=chrome#%F0%9F%87%AC%F0%9F%87%A7%20UK"),
    (ProtocolType.SHADOWSOCKS, "ss://" + base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:mySsSecret").decode() + "@201.24.205.47:8388#%F0%9F%87%A8%F0%9F%87%A6%20CA"),
]


class TestParsersAndCompat(unittest.TestCase):
    def test_all_7_protocols_parse_and_roundtrip_cleanly(self):
        for expected_proto, uri in SAMPLE_URIS:
            node = parse_proxy_uri(uri, source="test", source_tier="public")
            self.assertIsNotNone(node, f"Failed to parse {expected_proto}: {uri}")
            self.assertEqual(node.protocol_type, expected_proto)
            clean_uri = build_clean_uri(node, "🇳🇱 Netherlands | VLESS")
            reparsed = parse_proxy_uri(clean_uri, source="test")
            self.assertIsNotNone(reparsed, f"Failed roundtrip for {expected_proto}: {clean_uri}")
            self.assertEqual(reparsed.protocol_type, expected_proto)
            ok, issues = check_node_compatibility(node, "🇳🇱 Netherlands | VLESS")
            self.assertTrue(ok, f"Compat failed for {expected_proto}: {issues}")

    def test_rejects_allow_insecure_and_malformed_inputs(self):
        bad_uris = [
            f"vless://{VALID_UUID}@95.85.226.142:443?security=tls&type=ws&allowInsecure=1&sni=a.example.net#Bad",
            "hysteria2://pass@95.85.226.142:443?insecure=1&sni=a.example.net#Bad",
            "trojan://pass@95.85.226.142:443?security=tls&allowInsecure=true&sni=a.example.net#Bad",
            f"vless://{VALID_UUID}@95.85.226.142:443?security=tls&type=ws&alpn=[\"h2\"]&sni=a.example.net#Bad",
            f"vless://{VALID_UUID}@127.0.0.1:443?security=reality&type=tcp&pbk={VALID_PBK}&sni=yandex.ru#SSRF",
            "ss://" + base64.urlsafe_b64encode(b"rc4-md5:weak").decode() + "@95.85.226.142:8388#WeakCipher",
            "ss://" + base64.urlsafe_b64encode(b"2022-blake3-chacha20-poly1305:testkey12345678901234567890=").decode() + "@52.209.66.43:443#IncompatibleSS2022",
            f"vless://{VALID_UUID}@95.85.226.142:443?security=reality&type=tcp&pbk=too_short&sni=yandex.ru#BadPBK",
        ]
        for uri in bad_uris:
            self.assertIsNone(parse_proxy_uri(uri), f"Should have rejected insecure/malformed URI: {uri}")

    def test_deduplication_prefers_private_over_whitelist_over_public(self):
        uri = SAMPLE_URIS[0][1]
        n_pub = parse_proxy_uri(uri, source="pub", source_tier="public")
        n_wl = parse_proxy_uri(uri, source="wl", source_tier="whitelist")
        n_priv = parse_proxy_uri(uri, source="priv", source_tier="private")
        unique, removed = deduplicate_nodes([n_pub, n_wl, n_priv])
        self.assertEqual(len(unique), 1)
        self.assertEqual(removed, 2)
        self.assertEqual(unique[0].source_tier, "private")

    def test_dual_xray_json_schemas_flat_and_legacy(self):
        for _, uri in SAMPLE_URIS:
            node = parse_proxy_uri(uri)
            ob_flat = build_xray_outbound(node, "proxy", flat_schema=True)
            ob_leg = build_xray_outbound(node, "proxy", flat_schema=False)
            if node.protocol_family == "vless":
                self.assertIn("address", ob_flat["settings"])
                self.assertIn("vnext", ob_leg["settings"])
            elif node.protocol_family in ("trojan", "shadowsocks"):
                self.assertIn("address", ob_flat["settings"])
                self.assertIn("servers", ob_leg["settings"])
            elif node.protocol_family == "hysteria2":
                self.assertEqual(ob_flat["protocol"], "hysteria")
                self.assertEqual(ob_flat["settings"]["version"], 2)

    @unittest.skipUnless(os.path.isfile(XRAY_EXE), "Local xray.exe not present")
    def test_real_xray_26_validates_all_7_protocols_and_auto_failover(self):
        cfg = AppConfig()
        items = []
        for idx, (_, uri) in enumerate(SAMPLE_URIS, 1):
            node = parse_proxy_uri(uri)
            node.resolved_ipv4 = node.host
            pr = ProbeResult(
                server_id=node.server_id, probe_id="test", network_type=NetworkType.HOME,
                timestamp_utc="2026-12-30T00:00:00Z", success=True, keepalive_med_ms=70.0 + idx,
                probes_attempted=3, probes_passed=3, success_rate_pct=100.0,
            )
            items.append(
                QualifiedServer(
                    node=node, probe=pr, speed=None, state=QualityState.HEALTHY,
                    score=ScoreBreakdown(80, 95, 70, 90, 83.0),
                    display_name=f"🇳🇱 Netherlands | Test{idx}",
                )
            )
        configs = [build_auto_failover_json(items, items[0], cfg, flat_schema=True)]
        configs.extend(build_single_node_json(it, flat_schema=True) for it in items)
        # Auto config MUST include INCY-required `stats: {}` and `block` outbound
        self.assertIn("stats", configs[0])
        self.assertTrue(any(ob.get("tag") == "block" for ob in configs[0]["outbounds"]))
        ok, errs = validate_xray_json_configs(XRAY_EXE, configs)
        self.assertTrue(ok, f"Xray 26.12 run -test failed: {errs}")

    def test_separated_syntax_vs_client_spec_compat_never_claims_device_verification(self):
        for _, uri in SAMPLE_URIS:
            node = parse_proxy_uri(uri)
            rep = check_client_spec_compatibility(node, "🇳🇱 Netherlands | Test", profile_title="m3owmeres ⚡Антизаглушка")
            self.assertTrue(rep["syntax_valid"])
            self.assertIn(rep["happ_spec_status"], ("pass", "warn"))
            self.assertIn(rep["incy_spec_status"], ("pass", "warn"))
            self.assertEqual(rep["client_runtime_verified"], "unverified_on_device")


if __name__ == "__main__":
    unittest.main()
