#!/usr/bin/env python3
"""CLI for measuring explicitly authorized VLESS nodes and managing releases."""

import argparse
import json
import logging
import os
import signal
import subprocess
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import automation, benchmark, publish, xray
from scripts.profiles import FORMATS, HEAD_URL, inventory, origin_url
from scripts.quality import Policy

logger = logging.getLogger(__name__)


def now():
    return datetime.now(UTC)


def summary(root):
    path = root / publish.STATUS
    report = json.loads(path.read_bytes()) if path.exists() else {}
    if not isinstance(report, dict):
        raise TypeError("Invalid status.json")
    output = {
        k: report.get(k)
        for k in ("verification_state", "last_success_utc", "valid_until_utc", "selected_count")
    }
    output["stale"] = publish.expired(report, now()) or report.get("stale", True)
    history = root / ".state/history.json"
    if history.exists():
        try:
            saved = json.loads(history.read_bytes())
            records = saved["nodes"].values()
            output["last_verified_utc"] = saved.get("last_verified_utc")
            output["last_check_utc"] = max((r[-1]["at"] for r in records if r), default=None)
        except (ValueError, TypeError, KeyError, AttributeError, IndexError):
            output["history_warning"] = "invalid_cache"
    print(json.dumps(output, ensure_ascii=False, indent=2))


def run(args):
    root = args.root.resolve()
    cache = Path(os.environ.get("XRAY_CACHE", root / "xray_bin"))
    if args.mode == "status":
        summary(root)
        return 0
    with publish.lock(root):
        if args.mode == "check":
            bundle = publish.read(root)
            report = publish.inspect_bundle(bundle)
            with xray.cores(cache) as binaries:
                xray.verify({k: bundle[k] for k in FORMATS}, binaries)
            summary(root)
            return 2 if report["stale"] or publish.expired(report, now()) else 0
        use_head = args.mode == "head" or (args.mode in ("auto", "rollback") and not args.origin)
        if not args.origin and not use_head:
            raise ValueError("Set PROBE_ORIGIN to your controlled HTTPS origin")
        origin = HEAD_URL if use_head else origin_url(args.origin)
        raw = os.environ.pop("PUBLIC_VLESS", "")
        if args.sources or not raw:
            path = args.sources or root / "sources.txt"
            raw = path.read_text(encoding="utf-8-sig")
        nodes = inventory(raw)
        with (args.config or root / "quality.toml").open("rb") as fp:
            policy = Policy(**tomllib.load(fp))
        mode = args.mode
        if mode == "auto":
            mode = "head" if use_head else automation.cycle_mode(root, nodes, policy, origin, now())

        def execute(selected):
            quick = selected == "quick"
            if selected == "full":
                policy.check_budget(len(nodes))
            logger.info("Mode %s, authorized unique endpoints %d", selected, len(nodes))
            with xray.cores(cache, quick) as binaries:

                def verify(files):
                    xray.verify(files, binaries)

                if selected == "rollback":
                    publish.rollback(root, set(nodes), origin, now(), verify)
                    return 0
                samples = benchmark.measure(nodes, binaries[True], policy, origin, quick)
                if selected == "head":
                    automation.head_summary(samples, policy)
                return publish.finish(root, nodes, samples, policy, origin, now(), quick, verify)

        result = execute(mode)
        if args.mode == "auto" and mode == "quick" and result == 2:
            logger.warning("Published set degraded. Rechecking all approved candidates now.")
            mode = "full"
            result = execute(mode)
        print(f"mode={mode}")
        summary(root)
        return result


def cancel(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=("auto", "head", "quick", "full", "check", "rollback", "status"),
        default="full",
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--sources", type=Path, help="File of approved VLESS URIs")
    parser.add_argument("--origin", default=os.getenv("PROBE_ORIGIN"))
    parser.add_argument("--config", type=Path, help="Override quality.toml")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, cancel)
    try:
        return run(args)
    except KeyboardInterrupt:
        logger.warning("Interrupted")
        return 130
    except (ValueError, RuntimeError) as exc:
        logger.error("%s", exc)
    except (OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        logger.error(
            "Build aborted (%s). Check configuration, files and Xray availability.",
            type(exc).__name__,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
