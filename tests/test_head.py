import base64
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from scripts import automation, benchmark, profiles, publish, quality

URI = "vless://11111111-2222-4333-8444-555555555555@8.8.8.8:443?security=tls&sni=vpn.example.org&fp=qq#Test"
URL = "https://www.gstatic.com/generate_204"


class HeadTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "sources.txt").write_text(URI)
        self.now = datetime(2026, 1, 1, tzinfo=UTC)
        self.policy = quality.Policy()

    def sample(self, cold=320, warm=120):
        return quality.Sample([cold] * 3, [warm] * 3, [], [])

    def test_strict_on_each_attempt(self):
        def ok(s):
            return quality.evaluate_head(s, 3)["qualified"]

        self.assertTrue(ok(self.sample(399.999, 399.999)))
        for v in (400, 401, None, 0, float("nan"), float("inf")):
            for field in ("cold", "warm"):
                s = self.sample()
                getattr(s, field)[1] = v
                self.assertFalse(ok(s))
        self.assertFalse(ok(quality.Sample([80], [75], [], [])))

    def test_head_protocol_204_and_same_socket(self):
        def request(code, disconnect=False):
            conn = MagicMock()
            sock = conn.sock
            response = conn.getresponse.return_value.__enter__.return_value
            response.status = code
            response.read.return_value = b""
            if disconnect:
                response.read.side_effect = lambda _: setattr(conn, "sock", None)
            result = benchmark.head_pair(conn)
            self.assertIs(conn.sock, sock)
            self.assertEqual(len(result), 2)
            self.assertEqual(conn.request.call_count, 2)
            for call in conn.request.call_args_list:
                self.assertEqual(call.args, ("HEAD", "/generate_204"))
                self.assertEqual(call.kwargs["headers"]["Host"], "www.gstatic.com")

        request(204)
        for code in (200, 302, 407, 502):
            with self.assertRaises(benchmark.BadResponse):
                request(code)
        with self.assertRaises(benchmark.BadResponse):
            request(204, True)

    def test_auto_defaults_to_head_for_approved_list(self):
        self.assertEqual(automation.plan(self.root, "auto", {}), "head")
        self.assertEqual(automation.plan(self.root, "head", {}), "head")
        with self.assertRaises(ValueError):
            automation.plan(self.root, "full", {})

    def test_publication_auto_and_retention(self):
        nodes = profiles.inventory(
            URI + "\n" + URI.replace(":443?", ":8443?").replace("#Test", "#Spare")
        )

        def run(a, b):
            return publish.finish(
                self.root,
                nodes,
                dict(zip(nodes, [a, b])),
                self.policy,
                URL,
                self.now,
                False,
                lambda _: None,
            )

        self.assertEqual(run(self.sample(), self.sample(400)), 0)
        files = publish.read(self.root)
        report = publish.inspect_bundle(files)
        self.assertEqual(report["selected_count"], 1)
        self.assertEqual(report["selected"][0]["mode"], "head")
        self.assertIn(b"#ping-type: proxy-head\n", files["sub.txt"])
        self.assertIn(b"#check-url-via-proxy: " + URL.encode() + b"\n", files["sub.txt"])
        rows = [s for s in files["sub.txt"].splitlines() if s.startswith(b"vless://")]
        self.assertEqual(len(rows), 2)
        self.assertIn(b"Auto", rows[0])
        self.assertEqual(base64.b64decode(files["sub_base64.txt"]).splitlines(), rows)
        for name in profiles.FORMATS[2:]:
            auto, _ = json.loads(files[name])
            self.assertEqual(len(auto["outbounds"]), 1)
            self.assertEqual(auto["burstObservatory"]["pingConfig"]["destination"], URL)
            self.assertEqual(auto["routing"]["balancers"][0]["strategy"]["type"], "leastPing")
        self.now += timedelta(hours=2)
        self.assertEqual(run(self.sample(None, None), self.sample(401)), 2)
        saved = publish.read(self.root)
        self.assertTrue(publish.inspect_bundle(saved)["stale"])
        for f in profiles.FORMATS:
            self.assertEqual(files[f], saved[f])
        self.assertEqual(run(self.sample(), self.sample(310, 90)), 0)
        files = publish.read(self.root)
        self.assertIn(b"#Spare", files["sub.txt"])
        self.assertEqual(len(json.loads(files["sub_auto_x26.json"])[0]["outbounds"]), 2)
        self.assertEqual(publish.inspect_bundle(files)["selected"][0]["name"], "Spare")

    def test_head_ignores_transfer_but_never_measures_speed(self):
        node = profiles.parse(URI)
        from contextlib import nullcontext

        with (
            patch.object(benchmark.xray, "running", return_value=nullcontext()),
            patch.object(benchmark.Probe, "tunnel", return_value=nullcontext(Mock())),
            patch.object(benchmark, "head_pair", return_value=(220, 90)) as head,
            patch.object(benchmark.Probe, "speed") as speed,
        ):
            benchmark.measure({node.key: node}, None, self.policy, URL)
        speed.assert_not_called()
        self.assertEqual(head.call_count, 3)
