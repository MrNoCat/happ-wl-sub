"""Stage 2 security audit tests: SSRF redirect blocking, CRLF injection rejection, leak auditing, SHA-256 tamper detection, and licensed source policy."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from vpn_sub.config import AppConfig
from vpn_sub.models import NetworkType, ProbeResult, ProtocolType, QualifiedServer, QualityState, ScoreBreakdown, ServerNode
from vpn_sub.parsers import parse_proxy_uri
from vpn_sub.publisher import publish_all_feeds, verify_published_integrity, write_integrity_manifest
from vpn_sub.security import (
    SafeRedirectHandler,
    audit_public_files_for_leaks,
    extract_private_secrets,
    validate_source_url,
)


REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VALID_PBK = "i3F_hP7yc9VpcUC2Vn1oAqLyW3hZayGdTybl-VnWdz0"
VALID_UUID = "01859903-3904-4787-8390-31b47dc2d7b9"


class TestSecurityAuditStage2(unittest.TestCase):
    def test_safe_redirect_handler_blocks_ssrf_and_http_downgrade(self):
        targets = [
            "http://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1:8443/internal",
            "https://10.0.0.1/secret",
            "https://localhost/admin",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://raw.githubusercontent.com/downgrade",
        ]

        class RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                idx = int(self.path.strip("/") or "0")
                self.send_response(302)
                self.send_header("Location", targets[idx])
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        opener = urllib.request.build_opener(SafeRedirectHandler())
        try:
            for idx, bad_target in enumerate(targets):
                with self.assertRaises(urllib.error.URLError, msg=f"Redirect to {bad_target} MUST be blocked!") as ctx:
                    opener.open(f"http://127.0.0.1:{port}/{idx}", timeout=3)
                self.assertIn("Blocked unsafe redirect", str(ctx.exception))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_crlf_and_header_injection_rejected_across_all_protocols(self):
        malicious_uris = [
            f"vless://{VALID_UUID}@95.85.226.142:443?encryption=none&security=tls&type=ws&sni=a.example.net&path=%2Fws%0d%0aX-Injected%3A%201#Bad",
            f"vless://{VALID_UUID}@95.85.226.142:443?encryption=none&security=tls&type=ws&sni=a.example.net%0d%0aEvil:1&path=/ws#Bad",
            f"vless://{VALID_UUID}@95.85.226.142:443?encryption=none&security=reality&type=tcp&sni=yandex.ru&pbk={VALID_PBK}&spx=%2F%0aInjected#Bad",
            "hysteria2://authpass@95.85.226.142:443?sni=hy2.example.net%0d%0aBad#Bad",
            "hysteria2://authpass@95.85.226.142:443?sni=hy2.example.net&obfs=salamander&obfs-password=pw%0d%0aBad#Bad",
            "trojan://pass123@95.85.226.142:443?security=tls&type=ws&sni=tr.example.net&path=%2F%0d%0aEvil#Bad",
            "ss://" + base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:bad\r\npass").decode() + "@95.85.226.142:8388#Bad",
        ]
        for uri in malicious_uris:
            self.assertIsNone(parse_proxy_uri(uri), f"CRLF injection URI MUST be rejected: {uri}")

    def test_audit_public_files_for_leaks_detects_secrets_and_tokens(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "config"), exist_ok=True)
            priv_file = os.path.join(td, "config", "private_sources.local.json")
            priv_uuid = "deadbeef-1234-5678-90ab-cdef12345678"
            with open(priv_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "subscription_urls": ["https://my-private-vps.example.net/sub/topSecretSubToken99"],
                        "direct_uris": [f"vless://{priv_uuid}@95.85.226.142:443?security=reality#Mine"],
                    },
                    f,
                )

            secrets = extract_private_secrets(priv_file)
            self.assertIn(priv_uuid, secrets)

            # Clean metadata files -> 0 findings
            with open(os.path.join(td, "status.json"), "w", encoding="utf-8") as f:
                json.dump({"status": "clean", "selected": [{"host": "95.85.226.142"}]}, f)
            with open(os.path.join(td, "report.md"), "w", encoding="utf-8") as f:
                f.write("# Report\nAll clean.\n")
            self.assertEqual(audit_public_files_for_leaks(td, secrets), [])

            # Inject leaks -> ALL detected!
            with open(os.path.join(td, "status.json"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"leaked_uuid": priv_uuid, "pat": "ghp_1234567890abcdefghijklmnop"}))
            with open(os.path.join(td, "report.md"), "w", encoding="utf-8") as f:
                f.write("oops vless://rawsecret@95.85.226.142:443#raw\n")

            findings = audit_public_files_for_leaks(td, secrets)
            self.assertTrue(any("private_secret_leak_in:status.json" == x for x in findings), findings)
            self.assertTrue(any("token_leak_in:status.json" == x for x in findings), findings)
            self.assertTrue(any("raw_proxy_uri_in_metadata:report.md" == x for x in findings), findings)

    def test_published_integrity_manifest_and_one_byte_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = AppConfig()
            node = ServerNode(
                server_id="s_int", protocol_type=ProtocolType.VLESS_XTLS, protocol_family="vless",
                host="95.85.226.142", resolved_ipv4="95.85.226.142", port=443,
                transport="tcp", security="reality", sni="yandex.ru", raw_remark="NL",
                source="test", country_iso="NL",
                params={"uuid": VALID_UUID, "flow": "xtls-rprx-vision", "fp": "chrome", "pbk": VALID_PBK, "sid": "02827ef8", "spx": "", "alpn": [], "path": "", "host_hdr": "", "serviceName": "", "mode": ""},
            )
            pr = ProbeResult(
                server_id="s_int", probe_id="p1", network_type=NetworkType.HOME,
                timestamp_utc="2026-12-30T18:00:00Z", success=True,
                keepalive_med_ms=65.0, keepalive_p95_ms=75.0, keepalive_max_ms=78.0,
                probes_attempted=5, probes_passed=5, success_rate_pct=100.0,
            )
            q = QualifiedServer(
                node=node, probe=pr, speed=None, state=QualityState.HEALTHY,
                score=ScoreBreakdown(83, 95, 0, 100, 65.0, 55.0, "medium", ["download_mbps"], True),
                display_name="🇳🇱 Netherlands | XTLS",
            )
            ok, counts, _, _ = publish_all_feeds(td, cfg, [q], [q], q, xray_exe=None)
            self.assertTrue(ok)
            _, _, file_cnt = write_integrity_manifest(td, cfg, counts, "run_int_1", "2026-12-30T18:00:00Z")
            self.assertEqual(file_cnt, 32)  # 4 root files + 7 feeds * 4 formats

            ok_v, errs_v = verify_published_integrity(td)
            self.assertTrue(ok_v, f"Unexpected integrity errors: {errs_v}")

            # 1-byte tamper in sub.txt MUST be caught immediately!
            sub_p = os.path.join(td, "sub.txt")
            with open(sub_p, "rb") as rf:
                orig = rf.read()
            with open(sub_p, "wb") as wf:
                wf.write(orig + b" ")
            ok_tamper, errs_tamper = verify_published_integrity(td)
            self.assertFalse(ok_tamper)
            self.assertTrue(any("sha256_mismatch:sub.txt" in e for e in errs_tamper), errs_tamper)

            # Restore sub.txt, delete a feed file -> missing_file caught!
            with open(sub_p, "wb") as wf:
                wf.write(orig)
            os.remove(os.path.join(td, "feeds", "fast.txt"))
            ok_miss, errs_miss = verify_published_integrity(td)
            self.assertFalse(ok_miss)
            self.assertTrue(any("missing_file:feeds/fast.txt" in e for e in errs_miss), errs_miss)

    def test_sources_txt_only_contains_audited_licensed_https_sources(self):
        sources_path = os.path.join(REPO_DIR, "sources.txt")
        self.assertTrue(os.path.isfile(sources_path))
        audited_prefixes = (
            "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/",
            "https://raw.githubusercontent.com/pie-with-jam/PulseProxy/",
            "https://raw.githubusercontent.com/barry-far/V2ray-Config/",
            "https://raw.githubusercontent.com/Danialsamadi/v2go/",
        )
        urls = []
        with open(sources_path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                url = s.split("|", 1)[1].strip() if "|" in s else s
                ok, reason = validate_source_url(url)
                self.assertTrue(ok, f"Source URL failed security validation ({reason}): {url}")
                self.assertTrue(
                    url.startswith(audited_prefixes),
                    f"Unaudited / non-GPL-3.0 source found in sources.txt: {url}",
                )
                urls.append(url)
        self.assertGreaterEqual(len(urls), 2)


if __name__ == "__main__":
    unittest.main()
