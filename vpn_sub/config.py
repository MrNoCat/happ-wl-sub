"""Configuration loader for vpn_sub platform (JSON file + safe environment overrides)."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from typing import Any


DEFAULT_COUNTRY_SLOTS = ["NL", "DE", "EE", "CH", "SE", "PL", "FI"]


@dataclass
class ScheduleConfig:
    source_refresh_sec: int = 3600
    availability_check_sec: int = 7200
    unavailable_recheck_sec: int = 1800
    quarantine_cooldown_sec: int = 21600
    speedtest_refresh_sec: int = 7200
    rating_recalc_sec: int = 1800
    publish_sec: int = 7200


@dataclass
class ConcurrencyConfig:
    initial_batch_size: int = 30
    min_batch_size: int = 10
    max_batch_size: int = 45
    source_fetch_workers: int = 6
    max_requests_per_host_sec: float = 2.0


@dataclass
class QualityConfig:
    max_latency_ms: float = 400.0
    fast_latency_ms: float = 200.0
    stable_min_uptime_pct: float = 95.0
    stable_max_jitter_ms: float = 40.0
    probes_per_server: int = 5
    recovery_consecutive_ok: int = 2
    degraded_fail_threshold: int = 1
    unavailable_fail_threshold: int = 2
    quarantine_fail_threshold: int = 4
    auto_flap_margin: float = 5.0
    speed_download_bytes: int = 131072   # 128 KB bounded test
    speed_upload_bytes: int = 32768      # 32 KB bounded test
    speed_timeout_sec: float = 4.5
    cold_max_ms: float = 1000.0
    min_download_mbps: float = 0.5


@dataclass
class AppConfig:
    profile_title: str = "m3owmeres ⚡Антизаглушка"
    auto_remark: str = "🇪🇺 Auto — Самый быстрый ⚡"
    probe_id: str = "ru-home-pc"
    network_type: str = "home"  # home | lte
    bind_interface: str | None = None
    xray_path: str | None = None
    pinned_xray_version: str = "v26.12.22"
    sources_file: str = "sources.txt"
    private_sources_file: str = "config/private_sources.local.json"
    private_feeds_dir: str = "private_feeds"
    publish_mode: str = "public_repo"          # public_repo | private_endpoint
    authorized_sources_only: bool = False      # True = ignore community lists, use only private/provider-authorized
    state_db_path: str = "state.db"
    feeds_dir: str = "feeds"
    check_url: str = "https://www.gstatic.com/generate_204"
    max_source_bytes: int = 5 * 1024 * 1024
    per_source_cap: int = 350
    max_total_main_servers: int = 20
    country_slot_order: list[str] = field(default_factory=lambda: list(DEFAULT_COUNTRY_SLOTS))
    enable_speedtest: bool = True
    allow_public_cloudflare_ips: bool = False
    schedule: ScheduleConfig = field(default_factory=ScheduleConfig)
    concurrency: ConcurrencyConfig = field(default_factory=ConcurrencyConfig)
    quality: QualityConfig = field(default_factory=QualityConfig)

    @classmethod
    def load(cls, path: str | None = None, repo_dir: str = ".") -> "AppConfig":
        cfg = cls()
        cfg_path = path or os.path.join(repo_dir, "config", "settings.json")
        if os.path.isfile(cfg_path):
            with open(cfg_path, "r", encoding="utf-8") as f:
                raw: dict[str, Any] = json.load(f)
            for k, v in raw.items():
                if k == "schedule" and isinstance(v, dict):
                    cfg.schedule = ScheduleConfig(**{sk: sv for sk, sv in v.items() if hasattr(cfg.schedule, sk)})
                elif k == "concurrency" and isinstance(v, dict):
                    cfg.concurrency = ConcurrencyConfig(**{ck: cv for ck, cv in v.items() if hasattr(cfg.concurrency, ck)})
                elif k == "quality" and isinstance(v, dict):
                    cfg.quality = QualityConfig(**{qk: qv for qk, qv in v.items() if hasattr(cfg.quality, qk)})
                elif hasattr(cfg, k):
                    setattr(cfg, k, v)

        # Safe environment overrides
        if os.environ.get("VPN_SUB_PROBE_ID"):
            cfg.probe_id = os.environ["VPN_SUB_PROBE_ID"].strip()
        if os.environ.get("VPN_SUB_NETWORK_TYPE") in ("home", "lte"):
            cfg.network_type = os.environ["VPN_SUB_NETWORK_TYPE"]
        if os.environ.get("VPN_SUB_INTERFACE"):
            cfg.bind_interface = os.environ["VPN_SUB_INTERFACE"].strip()
        if os.environ.get("VPN_SUB_MAX_MS"):
            try:
                cfg.quality.max_latency_ms = float(os.environ["VPN_SUB_MAX_MS"])
            except ValueError:
                pass
        if os.environ.get("VPN_SUB_PUBLISH_MODE") in ("public_repo", "private_endpoint"):
            cfg.publish_mode = os.environ["VPN_SUB_PUBLISH_MODE"]
        if os.environ.get("VPN_SUB_AUTHORIZED_ONLY", "").lower() in ("1", "true", "yes"):
            cfg.authorized_sources_only = True
        return cfg
