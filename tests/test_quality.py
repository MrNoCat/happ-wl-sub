import json
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

URI = "vless://11111111-2222-4333-8444-555555555555@vpn.example.org:443?security=tls&sni=vpn.example.org&type=tcp&encryption=none"


class Regression(unittest.TestCase):
    def test_no_implicit_sources(self):
        from scripts.profiles import inventory

        with self.assertRaises(ValueError):
            inventory("https://example.org/unreviewed-list")

    def test_invalid_identity_is_not_benchmarked(self):
        from scripts.profiles import parse

        with self.assertRaises(ValueError):
            parse(URI.replace(URI[8:44], "bad-user-name"))

    def test_legacy_is_not_a_verified_publication(self):
        source = Path("status.json")
        raw = json.loads(source.read_bytes()) if source.exists() else {}
        if "stage2_verified" in raw:
            self.assertTrue(raw.get("stale"))
            self.assertIsNone(raw.get("last_success_utc"))


class Quality(unittest.TestCase):
    def setUp(self):
        from scripts.quality import Policy, Sample

        self.policy = Policy()
        self.good = Sample([120.0] * 8, [80.0] * 8, [70.0] * 3, [20.0] * 3)

    def evaluate(self, sample, prior=()):
        from scripts.quality import evaluate

        return evaluate(sample, self.policy, prior)

    def test_strict_even_if_only_candidate(self):
        self.assertTrue(self.evaluate(self.good)["qualified"])
        for change in (
            {"warm": [251.0] * 8},
            {"warm": [80, 120] * 4},
            {"down": [29.999] * 3},
            {"up": [9.999] * 3},
            {"down": [30, 120, 30]},
            {"warm": [80]},
            {"up": [20]},
            {"cold": [None] + [120] * 7},
            {"down": [70, None, 70]},
        ):
            with self.subTest(change=change):
                self.assertFalse(self.evaluate(replace(self.good, **change))["qualified"])

    def test_thresholds_inclusive_and_reconnects(self):
        row = self.evaluate(replace(self.good, down=[30] * 3, up=[10] * 3, warm=[250] * 8))
        self.assertTrue(row["qualified"])
        self.assertEqual(row["reconnect_success"], 1)
        self.assertFalse(row["priority"])
        self.assertTrue(self.evaluate(self.good)["priority"])

    def test_normalized_score_uses_documented_weights(self):
        s = replace(self.good, warm=[100] * 8, down=[45] * 3, up=[15] * 3)
        # 17.5 down + 5 up + 20 latency + 20 stability + 10 history
        self.assertEqual(self.evaluate(s)["score"], 72.5)
        self.assertEqual(self.evaluate(replace(s, down=[9000] * 3, up=[3000] * 3))["score"], 95)

    def test_history_influences_score_and_counts_failures(self):
        good = self.evaluate(self.good)
        bad = self.evaluate(replace(self.good, cold=[None] * 8, warm=[None] * 8, down=[], up=[]))
        old = self.evaluate(self.good, [bad])
        self.assertLess(old["score"], good["score"])
        self.assertLessEqual(good["score"], 100)
        self.assertEqual(old["availability"], 0.5)
        self.assertFalse(old["qualified"])
        self.assertTrue(self.evaluate(self.good, [bad] + [good] * 48)["qualified"])

    def test_ranking_protects_near_ties_and_drops_bad_incumbent(self):
        from scripts.quality import rank

        rows = {
            k: {"qualified": True, "score": v, "priority": True}
            for k, v in zip("abc", [80, 82, 60])
        }
        self.assertEqual(rank(rows, ["a"], self.policy), ["a", "b", "c"])
        rows["a"]["qualified"] = False
        self.assertEqual(rank(rows, ["a"], self.policy), ["b", "c"])
        self.assertEqual(rank({"a": rows["a"]}, [], self.policy), [])

    def test_invalid_limits_rejected(self):
        for args in (
            {"min_up": float("nan")},
            {"min_down": 0},
            {"samples": 1},
            {"rounds": 1},
            {"min_success": 1.1},
            {"limit": -1},
            {"quick": True},
        ):
            with self.assertRaises(ValueError):
                replace(self.policy, **args)


class Profiles(unittest.TestCase):
    def test_reject_origin_with_query_credentials_or_local_address(self):
        from scripts.profiles import origin_url

        for value in (
            "https://u:p@probe.example.org",
            "https://probe.example.org?token=x",
            "https://127.0.0.1",
            "http://probe.example.org",
            "https://probe.example.org/path",
            "https://probe.example.org:",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                origin_url(value)

    def test_invalid_fingerprint_does_not_pass(self):
        from scripts.profiles import parse

        with self.assertRaises(ValueError):
            parse(URI + "&fp=unsafe")

    def test_forbidden_options_and_bad_uri(self):
        from scripts.profiles import parse

        for line in (
            URI + "&allowInsecure=1",
            URI + "&type=tcp",
            URI + "&flow=bad",
            URI.replace("443", "0"),
            URI + "#name%0Aheader",
            URI.replace("security=tls", "security=reality"),
            "https://feed.example.org",
        ):
            with self.subTest(line=line), self.assertRaises(ValueError):
                parse(line)

    def test_dedup_before_probes_and_no_private_addresses(self):
        from scripts.profiles import inventory

        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("8.8.8.8", 443))]):
            pool = inventory(
                URI + "#A\n" + URI.replace("vpn.example.org:", "node.example.org:") + "#B"
            )
        self.assertEqual(len(pool), 1)
        with self.assertRaises(ValueError):
            inventory(URI.replace("vpn.example.org:", "127.0.0.1:"))

    def test_roundtrip(self):
        import base64

        from scripts.profiles import parse, render, validate

        a = parse(URI + "#%D0%A2%D0%B5%D1%81%D1%82")
        b = parse(URI.replace(":443?", ":8443?") + "#Тест")
        files = render([a, b], "https://probe.example.org")
        text = files["sub.txt"]
        self.assertEqual(text.count(b"vless://"), 2)
        self.assertEqual(base64.b64decode(files["sub_base64.txt"]), text.split(b"\n", 1)[1])
        for key in ["sub_auto.json", "sub_auto_x26.json"]:
            auto, x, y = json.loads(files[key])
            self.assertEqual(x["remarks"], "Тест")
            self.assertNotEqual(x["remarks"], y["remarks"])
            self.assertEqual(len(auto["outbounds"]), 2)
            self.assertEqual(auto["routing"]["balancers"][0]["fallbackTag"], "proxy-1")
            self.assertEqual(
                auto["burstObservatory"]["pingConfig"]["destination"],
                "https://probe.example.org/health",
            )
        validate(files, "https://probe.example.org")
        for key in files:
            with self.assertRaises(ValueError):
                validate({**files, key: b"[]"}, "https://probe.example.org")
        with self.assertRaises(ValueError):
            render([], "https://probe.example.org")
