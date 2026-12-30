#!/usr/bin/env python3
"""
Backward-compatible CLI entrypoint delegating to the modular `vpn_sub` platform.
Preserves all previous CLI flags (--sources, --max-ms, --limit, --interface, --xray)
and root output paths (sub.txt, sub_base64.txt, sub_auto.json, sub_auto_x26.json, status.json).
"""

from __future__ import annotations

import argparse
import os
import sys

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from vpn_sub.config import AppConfig
from vpn_sub.pipeline import run_cycle


def main() -> int:
    parser = argparse.ArgumentParser(description="Build verified Happ/Incy VPN subscription (vpn_sub platform).")
    parser.add_argument("--sources", default="sources.txt", help="Path to public sources file")
    parser.add_argument("--output", default="sub.txt", help="Backward-compatible root plain-text subscription")
    parser.add_argument("--output-b64", default="sub_base64.txt")
    parser.add_argument("--output-json", default="sub_auto.json")
    parser.add_argument("--output-json-x26", default="sub_auto_x26.json")
    parser.add_argument("--status", default="status.json")
    parser.add_argument("--max-ms", type=float, default=400.0, help="Strict maximum HTTPS HEAD latency in ms")
    parser.add_argument("--limit", type=int, default=20, help="Max servers in main feed")
    parser.add_argument("--xray", default=None, help="Explicit path to xray binary")
    parser.add_argument("--interface", default=None, help="Physical OS interface (e.g. Ethernet) to bypass VPN TUN")
    parser.add_argument("--network-type", choices=["home", "lte"], default="home")
    parser.add_argument("--probe-id", default=None)
    parser.add_argument("--force-refresh", action="store_true")
    parser.add_argument("--no-speedtest", action="store_true")
    args, _unknown = parser.parse_known_args()

    cfg = AppConfig.load(repo_dir=REPO_DIR)
    cfg.sources_file = args.sources
    cfg.quality.max_latency_ms = float(args.max_ms)
    cfg.max_total_main_servers = max(1, int(args.limit))
    cfg.network_type = args.network_type
    if args.xray:
        cfg.xray_path = args.xray
    if args.interface:
        cfg.bind_interface = args.interface
    if args.probe_id:
        cfg.probe_id = args.probe_id
    if args.no_speedtest:
        cfg.enable_speedtest = False

    run_cycle(
        repo_dir=REPO_DIR,
        cfg=cfg,
        force_source_refresh=args.force_refresh,
        preserve_on_empty=True,
        verbose=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
