import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class CLI(unittest.TestCase):
    def run_cli(self, *args, **env):
        return subprocess.run(
            [sys.executable, "scripts/build_sub.py", *args],
            capture_output=True,
            timeout=10,
            check=False,
            env={**os.environ, "PUBLIC_VLESS": "", "PROBE_ORIGIN": "", "PYTHONUTF8": "1", **env},
        )

    def test_bad_inventory_fails_before_download_without_logging_keys(self):
        with tempfile.TemporaryDirectory() as d:
            result = self.run_cli(
                "--root",
                d,
                "--mode",
                "full",
                "--config",
                "quality.toml",
                PROBE_ORIGIN="https://probe.example.org",
                PUBLIC_VLESS="vless://this-is-not-a-secret@127.0.0.1:443",
            )
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b"this-is-not-a-secret", result.stderr)
            self.assertFalse((Path(d) / "status.json").exists())
            self.assertFalse((Path(d) / "xray_bin").exists())

    def test_quick_unconfigured_does_not_create_subscriptions(self):
        with tempfile.TemporaryDirectory() as d:
            result = self.run_cli("--root", d, "--mode", "quick", "--config", "quality.toml")
            self.assertEqual(result.returncode, 1)
            self.assertFalse(list(Path(d).glob("sub*")))

    def test_status_works_without_cores(self):
        with tempfile.TemporaryDirectory() as d:
            result = self.run_cli("--root", d, "--mode", "status")
            self.assertEqual(result.returncode, 0)
            self.assertIn(b"stale", result.stdout)

    def test_auto_requires_authorized_inventory_before_network(self):
        with tempfile.TemporaryDirectory() as d:
            result = self.run_cli(
                "--root",
                d,
                "--mode",
                "auto",
                "--config",
                "quality.toml",
                PROBE_ORIGIN="https://probe.example.org",
                PUBLIC_VLESS="https://not-approved.example.org/feed",
            )
            self.assertEqual(result.returncode, 1)
            self.assertFalse((Path(d) / "xray_bin").exists())

    def test_status_tolerates_broken_history(self):
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d) / ".state"
            cache.mkdir()
            (cache / "history.json").write_text("truncated")
            result = self.run_cli("--root", d, "--mode", "status")
            self.assertEqual(result.returncode, 0)
            self.assertIn(b"stale", result.stdout)
