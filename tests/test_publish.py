import json
import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from scripts.profiles import FORMATS, parse
from scripts.quality import Policy, Sample

ORIGIN = "https://probe.example.org"


class Publication(unittest.TestCase):
    def setUp(self):
        from scripts import publish

        self.pub = publish
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = datetime(2026, 1, 1, tzinfo=UTC)
        self.p = Policy()
        self.a = parse(
            "vless://11111111-2222-4333-8444-555555555555@8.8.8.8:443?security=tls&sni=vpn.example.org#Berlin"
        )
        self.b = parse(self.a.uri.replace(":443?", ":8443?") + "#Paris")
        self.good = Sample([120] * 8, [80] * 8, [70] * 3, [20] * 3)
        self.bad = Sample([120] * 8, [80] * 8, [5] * 3, [20] * 3)

    def update(self, pairs, quick=False, verify=lambda files: None):
        return self.pub.finish(
            self.root,
            {n.key: n for n, s in pairs},
            {n.key: s for n, s in pairs},
            self.p,
            ORIGIN,
            self.now,
            quick,
            verify,
        )

    def bundle(self):
        return {
            f: (self.root / f).read_bytes()
            for f in (*FORMATS, "status.json")
            if (self.root / f).exists()
        }

    def status(self):
        return json.loads(self.bundle()["status.json"])

    def test_initial_empty_and_no_fill(self):
        self.assertEqual(self.update([(self.a, self.bad)]), 2)
        self.assertFalse(self.bundle())
        self.update([(self.a, self.bad), (self.b, self.good)])
        self.assertEqual(self.status()["selected_count"], 1)
        self.assertNotIn(b"#Berlin", self.bundle()["sub.txt"])

    def test_quick_does_not_report_success_for_dead_subscription_with_unpublished_spare(self):
        self.update([(self.a, self.good)])
        offline = Sample([None] * 3, [None] * 3, [], [])
        online = Sample([150] * 3, [100] * 3, [], [])
        self.assertEqual(self.update([(self.a, offline), (self.b, online)], True), 2)
        self.assertEqual(self.status()["verification_state"], "degraded")

    def test_retention_and_staleness(self):
        self.update([(self.a, self.good)])
        before = self.bundle()
        self.now += timedelta(hours=13)
        self.assertEqual(self.update([(self.a, self.bad)]), 2)
        for f in FORMATS:
            self.assertEqual(self.bundle()[f], before[f])
        self.assertTrue(self.status()["stale"])
        self.assertEqual(self.status()["last_success_utc"], "2026-01-01T00:00:00Z")
        self.assertEqual(self.status()["no_match"]["qualified_count"], 0)
        self.assertEqual(self.status()["no_match"]["reachable_count"], 1)

    def test_legacy_rejection_changes_summary_only_once(self):
        self.update([(self.a, self.good)])
        before = self.bundle()
        legacy = {
            "verification_state": "legacy_unverified",
            "stale": True,
            "last_success_utc": None,
            "sha256": self.status()["sha256"],
        }
        (self.root / "status.json").write_text(json.dumps(legacy))
        offline = Sample([None] * 8, [None] * 8, [], [])
        self.assertEqual(self.update([(self.a, offline)]), 2)
        self.assertEqual(self.status()["no_match"]["reachable_count"], 0)
        self.assertIsNone(self.status()["last_success_utc"])
        self.assertEqual(self.status()["verification_state"], "legacy_unverified")
        self.assertEqual(before["sub.txt"], self.bundle()["sub.txt"])
        saved = self.bundle()
        self.now += timedelta(hours=2)
        self.update([(self.a, offline)])
        self.assertEqual(self.bundle(), saved)

    def test_quick_never_promotes_or_refreshes_metrics(self):
        s = Sample([90] * 3, [70] * 3, [], [])
        self.update([(self.a, self.good)])
        before = self.bundle()
        self.now += timedelta(hours=1)
        self.update([(self.a, s), (self.b, s)], True)
        self.assertEqual(self.bundle(), before)
        self.update([(self.a, Sample([None] * 3, [None] * 3, [], []))], True)
        self.assertEqual(self.status()["verification_state"], "degraded")
        self.assertEqual(self.bundle()["sub.txt"], before["sub.txt"])

    def test_noop_updates_history_without_commit(self):
        self.update([(self.a, self.good)])
        before = self.bundle()
        self.now += timedelta(minutes=30)
        self.update([(self.a, self.good)])
        self.assertEqual(before, self.bundle())
        history = json.loads((self.root / ".state/history.json").read_bytes())
        self.assertEqual(len(history["nodes"][self.a.key]), 2)
        self.assertNotIn(self.a.uid, json.dumps(history))

    def test_failed_validation_changes_no_published_files(self):
        self.update([(self.a, self.good)])
        before = self.bundle()

        def fail(_):
            raise RuntimeError("rejected")

        with self.assertRaises(RuntimeError):
            self.update([(self.b, self.good)], verify=fail)
        self.assertEqual(before, self.bundle())

    def test_temporary_absence_does_not_reset_availability(self):
        offline = Sample([None] * 8, [None] * 8, [], [])
        self.update([(self.a, offline), (self.b, self.good)])
        self.now += timedelta(hours=2)
        self.update([(self.b, self.good)])
        self.now += timedelta(hours=2)
        self.update([(self.a, self.good), (self.b, self.good)])
        self.assertNotIn(b"#Berlin", self.bundle()["sub.txt"])
        self.now += timedelta(days=8)
        self.update([(self.a, self.good), (self.b, self.good)])
        self.assertIn(b"#Berlin", self.bundle()["sub.txt"])

    def test_corrupt_cache_does_not_stop_fresh_measurements(self):
        self.update([(self.a, self.good)])
        (self.root / ".state/history.json").write_bytes(b"partial")
        self.update([(self.a, self.bad), (self.b, self.good)])
        self.assertEqual(self.status()["selected_count"], 1)
        self.assertIn(b"#Paris", self.bundle()["sub.txt"])

    def test_noop_records_latest_verification_but_failed_validation_does_not(self):
        self.update([(self.a, self.good)])
        self.now += timedelta(minutes=22)
        self.update([(self.a, self.good)])
        self.now += timedelta(minutes=22)

        def invalid(_):
            raise ValueError("invalid")

        with self.assertRaises(ValueError):
            self.update([(self.a, self.good)], verify=invalid)
        history = json.loads((self.root / ".state/history.json").read_bytes())
        self.assertEqual(history["last_verified_utc"], "2026-01-01T00:22:00Z")

    def test_rollback_checks_authorization_and_hashes(self):
        self.update([(self.a, self.good)])
        before = self.bundle()
        self.update([(self.b, self.good)])
        with self.assertRaises(ValueError):
            self.pub.rollback(self.root, {self.b.key}, ORIGIN, self.now, lambda _: None)
        self.pub.rollback(self.root, {self.a.key, self.b.key}, ORIGIN, self.now, lambda _: None)
        self.assertEqual(before, self.bundle())
        (self.root / "sub_auto_x26.json").write_bytes(b"[]")
        with self.assertRaises(ValueError):
            self.pub.inspect_bundle(self.bundle())

    def test_write_failure_rolls_back_every_file(self):
        self.update([(self.a, self.good)])
        before = self.bundle()
        original = os.replace
        failed = []

        def flaky(src, dst):
            if Path(dst).name == "sub_auto.json" and not failed:
                failed.append(1)
                raise OSError("out of space")
            original(src, dst)

        with patch("os.replace", flaky), self.assertRaises(OSError):
            self.update([(self.b, self.good)])
        self.assertEqual(self.bundle(), before)

    def test_writer_lock(self):
        with (
            self.pub.lock(self.root),
            self.assertRaises((RuntimeError, OSError)),
            self.pub.lock(self.root),
        ):
            self.fail("overlapping build")

    def test_budget_rejected_before_probe(self):
        from scripts.benchmark import measure

        with self.assertRaises(ValueError):
            measure({"n": self.a}, None, Policy(budget_mib=1), ORIGIN)

    def test_restart_recovers_interrupted_write_before_next_build(self):
        self.update([(self.a, self.good)])
        before = self.bundle()
        journal = self.root / self.pub.PENDING
        journal.write_bytes(
            self.pub.pack(self.pub.read(self.root, (*self.pub.PUBLIC, self.pub.LAST)))
        )
        (self.root / "sub.txt").write_bytes(b"partial")
        with self.pub.lock(self.root):
            self.assertEqual(self.bundle(), before)
            self.assertFalse(journal.exists())

    def test_corrupt_status_can_be_repaired_by_full_verification(self):
        self.update([(self.a, self.good)])
        (self.root / "status.json").write_bytes(b"[]")
        self.update([(self.b, self.good)])
        self.assertIn(b"#Paris", self.bundle()["sub.txt"])

    def test_quick_after_failed_full_does_not_certify_speed(self):
        self.update([(self.a, self.good)])
        self.update([(self.a, self.bad)])
        self.update([(self.a, Sample([None] * 3, [None] * 3, [], []))], True)
        self.update([(self.a, Sample([120] * 3, [80] * 3, [], []))], True)
        self.assertNotEqual(self.status()["verification_state"], "verified")

    def test_restore_damaged_live_from_last_good(self):
        self.update([(self.a, self.good)])
        before = self.bundle()
        (self.root / "sub.txt").write_bytes(b"partial")
        self.pub.rollback(self.root, {self.a.key}, ORIGIN, self.now, lambda _: None)
        self.assertEqual(self.bundle(), before)
