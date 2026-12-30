"""Integration tests: HTTP subscription server (Happ/Incy headers, ETag, traversal block),
adaptive concurrency, HMAC probe-agent export/ingest (home vs LTE), and source HTTP cache."""

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from vpn_sub.config import AppConfig
from vpn_sub.http_server import create_subscription_server
from vpn_sub.models import NetworkType, ProbeResult, ProtocolType, ServerNode, SpeedResult
from vpn_sub.probe_agent import export_probe_report, ingest_probe_report
from vpn_sub.prober import AdaptiveConcurrency
from vpn_sub.state_db import StateDB


class TestIntegration(unittest.TestCase):
    def test_adaptive_concurrency_scales_down_on_saturation_and_up_on_clean(self):
        ac = AdaptiveConcurrency(initial=30, minimum=10, maximum=45)
        ac.record_batch(batch_len=30, working_len=0, elapsed_sec=7.5, timeout_sec=3.8, had_bisect=False)
        self.assertLess(ac.current, 30)
        low_val = ac.current
        ac.record_batch(batch_len=low_val, working_len=4, elapsed_sec=3.2, timeout_sec=3.8, had_bisect=False)
        self.assertGreater(ac.current, low_val)

    def test_probe_agent_hmac_export_and_lte_ingestion(self):
        with tempfile.TemporaryDirectory() as td:
            db = StateDB(os.path.join(td, "state.db"))
            node = ServerNode(
                server_id="srv_lte_1", protocol_type=ProtocolType.VLESS_XHTTP_TLS, protocol_family="vless",
                host="3.164.159.128", resolved_ipv4="3.164.159.128", port=443,
                transport="xhttp", security="tls", sni="api.example.net", raw_remark="FR", source="test", country_iso="FR",
            )
            db.upsert_server(node)

            pr = ProbeResult(
                server_id="srv_lte_1", probe_id="ru-mts-lte", network_type=NetworkType.LTE,
                timestamp_utc="2026-12-30T16:00:00Z", success=True, keepalive_med_ms=112.5,
                probes_attempted=3, probes_passed=3, success_rate_pct=100.0,
            )
            sp = SpeedResult(
                server_id="srv_lte_1", network_type=NetworkType.LTE, timestamp_utc="2026-12-30T16:00:00Z",
                download_mbps=18.4, upload_mbps=6.2, jitter_ms=5.1, packet_loss_pct=0.0,
            )
            rep_path = os.path.join(td, "lte.probe.json")
            export_probe_report("ru-mts-lte", NetworkType.LTE, [pr], [sp], rep_path, hmac_secret="top-secret")

            # Tampered / wrong HMAC secret MUST be rejected!
            with self.assertRaises(ValueError):
                ingest_probe_report(db, rep_path, hmac_secret="wrong-secret")

            # Valid HMAC secret ingests cleanly and marks lte_verified=1 (leaving home_verified=0!)
            p_cnt, s_cnt = ingest_probe_report(db, rep_path, hmac_secret="top-secret")
            self.assertEqual((p_cnt, s_cnt), (1, 1))
            row = db.get_server_row("srv_lte_1")
            self.assertEqual(row["lte_verified"], 1)
            self.assertEqual(row["home_verified"], 0)
            self.assertIn("srv_lte_1", db.get_lte_verified_server_ids())
            db.close()

    def test_http_subscription_server_headers_etag_and_path_traversal_block(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "feeds"), exist_ok=True)
            with open(os.path.join(td, "sub.txt"), "w", encoding="utf-8") as f:
                f.write("#profile-title: test\nvless://example\n")
            with open(os.path.join(td, "feeds", "fast.txt"), "w", encoding="utf-8") as f:
                f.write("#profile-title: fast\n")
            with open(os.path.join(td, "manifest.json"), "w", encoding="utf-8") as f:
                f.write('{"schema_version":2}\n')
            with open(os.path.join(td, "feeds", "checksums.sha256"), "w", encoding="utf-8") as f:
                f.write("abc  sub.txt\n")
            with open(os.path.join(td, "secret.env"), "w", encoding="utf-8") as f:
                f.write("SECRET=DO_NOT_SERVE\n")

            cfg = AppConfig()
            srv = create_subscription_server(td, cfg, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Health endpoint
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(json.loads(r.read().decode())["status"], "ok")

                # 2. Root sub.txt returns Happ/Incy headers + ETag
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/sub.txt", timeout=3) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("ping-type"), "proxy-head")
                    self.assertTrue((r.headers.get("Profile-Title") or "").startswith("base64:"))
                    etag = r.headers.get("ETag")
                    self.assertTrue(bool(etag))

                # 3. ETag returns 304 Not Modified
                req304 = urllib.request.Request(f"http://127.0.0.1:{port}/sub.txt", headers={"If-None-Match": etag})
                with self.assertRaises(urllib.error.HTTPError) as ctx304:
                    urllib.request.urlopen(req304, timeout=3)
                self.assertEqual(ctx304.exception.code, 304)

                # 3.5. Integrity manifest & checksums served over HTTP
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/manifest.json", timeout=3) as rm:
                    self.assertEqual(rm.status, 200)
                    self.assertEqual(json.loads(rm.read().decode())["schema_version"], 2)
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/feeds/checksums.sha256", timeout=3) as rc:
                    self.assertEqual(rc.status, 200)
                    self.assertIn("sub.txt", rc.read().decode())

                # 4. Path traversal & non-allowlisted secret files MUST return 404
                for forbidden in ("/secret.env", "/../secret.env", "/config/private_sources.local.json", "/state.db"):
                    with self.assertRaises(urllib.error.HTTPError) as ctx404:
                        urllib.request.urlopen(f"http://127.0.0.1:{port}{forbidden}", timeout=3)
                    self.assertEqual(ctx404.exception.code, 404)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
