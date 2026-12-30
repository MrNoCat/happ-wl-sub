import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scripts import profiles, publish
from scripts.quality import Policy, Sample

ORIGIN = "https://probe.example.org"
URI = "vless://11111111-2222-4333-8444-555555555555@vpn.example.org:443?security=tls&sni=vpn.example.org#Test"


class Automation(unittest.TestCase):
    def test_auto_cycle_replaces_failed_incumbent_only_with_measured_spare(self):
        from argparse import Namespace
        from contextlib import nullcontext, redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        from scripts import build_sub

        first = self.n
        second = profiles.parse(URI.replace(":443?", ":8443?").replace("#Test", "#Spare"))
        pool = {first.key: first, second.key: second}
        good = Sample([120] * 8, [80] * 8, [70] * 3, [20] * 3)
        slow = Sample([120] * 8, [80] * 8, [7] * 3, [2] * 3)
        failed = Sample([None] * 3, [None] * 3, [], [])
        ok = Sample([120] * 3, [80] * 3, [], [])
        cycles = [
            {first.key: good, second.key: slow},
            {first.key: failed, second.key: ok},
            {first.key: slow, second.key: good},
        ]
        args = Namespace(
            root=self.root,
            mode="auto",
            config=Path("quality.toml"),
            origin=ORIGIN,
            sources=self.file,
        )
        with (
            patch.object(build_sub, "inventory", return_value=pool),
            patch.object(build_sub.xray, "cores", side_effect=lambda *_: nullcontext({True: None})),
            patch.object(build_sub.xray, "verify", return_value=None),
            patch.object(build_sub.benchmark, "measure", side_effect=cycles),
            redirect_stdout(StringIO()),
        ):
            self.assertEqual(build_sub.run(args), 0)
            self.assertIn(b"#Test", publish.read(self.root)["sub.txt"])
            self.assertEqual(build_sub.run(args), 0)
            files = publish.read(self.root)
            self.assertEqual(publish.inspect_bundle(files)["selected_count"], 1)
            self.assertIn(b"#Spare", files["sub.txt"])
            self.assertNotIn(b"#Test", files["sub.txt"])

    def setUp(self):
        from scripts import automation

        self.auto = automation
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "sources.txt"
        self.file.write_text("# authorized profiles\n")
        self.p = Policy()
        self.n = profiles.parse(URI)
        self.nodes = {self.n.key: self.n}
        self.start = datetime(2026, 1, 1, tzinfo=UTC)

    def publish(self):
        s = Sample([120] * 8, [80] * 8, [70] * 3, [20] * 3)
        publish.finish(
            self.root,
            self.nodes,
            {self.n.key: s},
            self.p,
            ORIGIN,
            self.start,
            False,
            lambda _: None,
        )

    def mode(self, hours=1):
        return self.auto.cycle_mode(
            self.root, self.nodes, self.p, ORIGIN, self.start + timedelta(hours=hours)
        )

    def test_schedule_without_servers_checks_files_not_public_nodes(self):
        self.assertEqual(self.auto.plan(self.root, "auto", {}), "inspect")
        with self.assertRaises(ValueError):
            self.auto.plan(self.root, "full", {})

    def test_summary_only_reports_latest_sample_without_access_data(self):
        self.publish()
        history = json.loads((self.root / ".state/history.json").read_bytes())
        history["nodes"]["old"] = [{"at": "2025-01-01T00:00:00Z"}]
        lines = list(self.auto.diagnostics(history))
        self.assertEqual(len(lines), 1)
        self.assertIn("8/8", lines[0])
        self.assertIn("70.0", lines[0])
        self.assertNotIn(self.n.uid, lines[0])
        self.assertNotIn(self.n.host, lines[0])

    def test_explicitly_configured_inventory_runs(self):
        self.file.write_text(URI)
        self.assertEqual(self.auto.plan(self.root, "auto", {}), "auto")
        self.assertEqual(self.auto.plan(self.root, "auto", {"PROBE_ORIGIN": ORIGIN}), "auto")
        self.assertEqual(
            self.auto.plan(
                self.root, "auto", {"PROBE_ORIGIN": ORIGIN, "ENABLE_PUBLIC_SUBSCRIPTIONS": "false"}
            ),
            "inspect",
        )

    def test_protect_private_data_and_flag_partial_configuration(self):
        with self.assertRaises(ValueError):
            self.auto.plan(self.root, "auto", {"PUBLIC_VLESS": URI, "PROBE_ORIGIN": ORIGIN})
        with self.assertRaises(ValueError):
            self.auto.plan(
                self.root, "auto", {"ENABLE_PUBLIC_SUBSCRIPTIONS": "true", "PROBE_ORIGIN": ORIGIN}
            )
        mode = self.auto.plan(
            self.root,
            "auto",
            {"ENABLE_PUBLIC_SUBSCRIPTIONS": "true", "PUBLIC_VLESS": URI, "PROBE_ORIGIN": ORIGIN},
        )
        self.assertEqual(mode, "auto")

    def test_first_cycle_and_expired_or_degraded_release_need_fresh_throughput(self):
        self.assertEqual(self.mode(), "full")
        self.publish()
        self.assertEqual(self.mode(2), "quick")
        self.assertEqual(self.mode(6), "full")
        self.assertEqual(self.mode(13), "full")
        s = Sample([None] * 3, [None] * 3, [], [])
        publish.finish(
            self.root, self.nodes, {self.n.key: s}, self.p, ORIGIN, self.start, True, lambda _: None
        )
        self.assertEqual(self.mode(2), "full")

    def test_renaming_a_node_triggers_full(self):
        self.publish()
        renamed = profiles.parse(URI.replace("#Test", "#Updated"))
        self.nodes = {renamed.key: renamed}
        self.assertEqual(self.mode(), "full")

    def test_slow_published_nodes_trigger_early_remeasurement(self):
        self.publish()
        s = Sample([500] * 3, [310] * 3, [], [])
        publish.finish(
            self.root, self.nodes, {self.n.key: s}, self.p, ORIGIN, self.start, True, lambda _: None
        )
        self.assertEqual(self.mode(2), "full")

    def test_changed_inventory_and_corrupt_files_never_get_a_quick_pass(self):
        self.publish()
        current = self.nodes
        second = profiles.parse(URI.replace(":443?", ":8443?"))
        self.nodes = {second.key: second}
        self.assertEqual(self.mode(), "full")
        self.nodes = current
        (self.root / "sub_auto.json").write_bytes(b"[]")
        self.assertEqual(self.mode(), "full")
        with self.assertRaises(ValueError):
            self.auto.inspect(self.root, lambda _: None, self.start)

    def test_inspection_is_read_only(self):
        self.publish()
        before = publish.read(self.root)
        report = self.auto.inspect(self.root, lambda _: None, self.start + timedelta(hours=13))
        self.assertEqual(publish.read(self.root), before)
        self.assertTrue(report["stale"])
        self.assertEqual(report["selected_count"], 1)

    def test_preexisting_snapshot_cannot_be_promoted(self):
        historical = publish.read(Path.cwd())
        if not historical or json.loads(historical["status.json"]).get("schema_version") == 2:
            return
        for key, data in historical.items():
            (self.root / key).write_bytes(data)
        report = self.auto.inspect(self.root, lambda _: None, self.start)
        self.assertTrue(report["stale"])
        self.assertIsNone(report["last_success_utc"])
        (self.root / "sub.txt").write_bytes(b"partial")
        with self.assertRaises(ValueError):
            self.auto.inspect(self.root, lambda _: None, self.start)
