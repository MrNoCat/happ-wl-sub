"""
Atomic multi-format subscription publisher for Happ and Incy.

Generates 7 separate feeds in `feeds/`:
  - main       (also mirrored to root sub.txt / sub_base64.txt / sub_auto_x26.json / sub_auto.json)
  - fast       (<= 200 ms: excellent + good)
  - stable     (Healthy, high stability & low jitter)
  - vless      (all verified VLESS nodes)
  - hysteria2  (all verified Hysteria2 nodes)
  - lte        (ONLY genuinely LTE-network-verified nodes — never home network!)
  - auto       (Auto — Самый быстрый ⚡ failover balancer + top candidates)

Each feed is published in 4 formats:
  - <feed>.txt         (Happ & Incy plain-text URI with subscription directives)
  - <feed>_b64.txt     (Base64 encoded URI subscription)
  - <feed>_x26.json    (Xray 26.12+ JSON Array with burstObservatory leastPing Auto failover)
  - <feed>_legacy.json (Xray <=26.11 JSON Array for older Happ/Incy versions)

Strict safety gates:
  - Never publishes servers > max_latency_ms (400 ms)
  - Never publishes duplicate server_ids or endpoints
  - Runs Happ/Incy compatibility checks and real `xray run -test` before atomic swap
  - Preserves last known good subscription on empty result or validation error
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any

from .compat import check_node_compatibility, validate_xray_json_configs
from .config import AppConfig
from .models import ProtocolType, QualifiedServer, QualityState
from .parsers import build_clean_uri, build_xray_outbound
from .security import compute_file_sha256


FEED_NAMES: tuple[str, ...] = ("main", "fast", "stable", "vless", "hysteria2", "lte", "auto")
FEED_EXTS: tuple[str, ...] = (".txt", "_b64.txt", "_x26.json", "_legacy.json")
ROOT_SUB_FILES: tuple[str, ...] = ("sub.txt", "sub_base64.txt", "sub_auto_x26.json", "sub_auto.json")


def build_happ_inbounds() -> list[dict[str, Any]]:
    """Separate socks + http inbounds (avoids Happ iOS bug with 'mixed' inbound)."""
    return [
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": 10808,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        },
        {
            "tag": "http-in",
            "listen": "127.0.0.1",
            "port": 10809,
            "protocol": "http",
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        },
    ]


def build_happ_dns() -> dict[str, Any]:
    """Anti-TSPU DNS config: local/Yandex DoH for RU domains + Cloudflare/Google via tunnel."""
    return {
        "hosts": {
            "localhost": "127.0.0.1",
            "dns.google": ["8.8.8.8", "8.8.4.4"],
            "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
        },
        "servers": [
            {
                "address": "localhost",
                "domains": ["full:localhost", "domain:local", "domain:lan", "regexp:^[^.]+$"],
                "skipFallback": True,
                "queryStrategy": "UseIPv4",
                "timeoutMs": 3000,
            },
            {
                "address": "https+local://common.dot.dns.yandex.net/dns-query",
                "domains": ["domain:ru", "domain:su", "domain:xn--p1ai"],
                "skipFallback": True,
                "queryStrategy": "UseIPv4",
                "timeoutMs": 3000,
            },
            "1.1.1.1",
            "8.8.8.8",
        ],
        "queryStrategy": "UseIPv4",
    }


def build_auto_failover_json(
    items: list[QualifiedServer],
    leader: QualifiedServer,
    cfg: AppConfig,
    flat_schema: bool,
) -> dict[str, Any]:
    """
    Build '🇪🇺 Auto — Самый быстрый ⚡' Xray JSON config with real burstObservatory + leastPing
    automatic failover across all healthy servers (fallbackTag pinned to the highest-scoring leader).
    """
    ordered = [leader] + [x for x in items if x.node.server_id != leader.node.server_id]
    outbounds = [
        build_xray_outbound(item.node, f"proxy-{idx}", flat_schema=flat_schema, use_keepalive=True)
        for idx, item in enumerate(ordered, 1)
    ]
    outbounds.append({"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}})

    return {
        "remarks": cfg.auto_remark,
        "log": {"loglevel": "warning"},
        "dns": build_happ_dns(),
        "inbounds": build_happ_inbounds(),
        "outbounds": outbounds,
        "burstObservatory": {
            "subjectSelector": ["proxy-"],
            "pingConfig": {
                "destination": cfg.check_url,
                "connectivity": "",
                "interval": "15s",
                "sampling": 2,
                "timeout": "2s",
            },
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": [
                {
                    "tag": "auto-fastest",
                    "selector": ["proxy-"],
                    "fallbackTag": "proxy-1",
                    "strategy": {"type": "leastPing"},
                }
            ],
            "rules": [
                {
                    "type": "field",
                    "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"],
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "balancerTag": "auto-fastest",
                },
            ],
        },
    }


def build_single_node_json(item: QualifiedServer, flat_schema: bool) -> dict[str, Any]:
    ob = build_xray_outbound(item.node, "proxy", flat_schema=flat_schema, use_keepalive=True)
    return {
        "remarks": item.display_name,
        "log": {"loglevel": "warning"},
        "dns": build_happ_dns(),
        "inbounds": build_happ_inbounds(),
        "outbounds": [
            ob,
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"],
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "outboundTag": "proxy",
                },
            ],
        },
    }


def build_subscription_headers(cfg: AppConfig, title_suffix: str = "") -> list[str]:
    title = cfg.profile_title if not title_suffix else f"{cfg.profile_title[:16]} {title_suffix}"[:25]
    return [
        f"#profile-title: {title}",
        "#profile-update-interval: 2",
        "#ping-type: proxy-head",
        "#proxy-ping-mode: keepalive",
        "#proxy-ping-timeout: 10",
        f"#check-url-via-proxy: {cfg.check_url}",
        "#ping-result: time",
        "#subscription-ping-onopen-enabled: 1",
        "#fragmentation-enable: false",
        "#noises-enable: false",
        "#subscription-autoconnect: 1",
        "#subscription-autoconnect-type: lowestdelay",
        "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
    ]


def _atomic_write_text(path: str, content: str):
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    os.replace(tmp, path)


def _atomic_write_json(path: str, obj: Any):
    _atomic_write_text(path, json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def _filter_feed_subsets(
    main_slots: list[QualifiedServer],
    all_qualified: list[QualifiedServer],
    leader: QualifiedServer | None,
    cfg: AppConfig,
) -> dict[str, tuple[list[QualifiedServer], QualifiedServer | None, str]]:
    """Build the 7 named feed subsets strictly from real verified servers."""
    fast_items = [
        x for x in main_slots
        if (x.probe.effective_latency_ms or 9999.0) <= cfg.quality.fast_latency_ms
    ]
    stable_items = [
        x for x in main_slots
        if x.state == QualityState.HEALTHY
        and x.probe.disconnect_count == 0
        and x.probe.success_rate_pct >= 99.0
        and (x.speed is None or x.speed.jitter_ms is None or x.speed.jitter_ms <= cfg.quality.stable_max_jitter_ms)
    ]
    vless_items = [x for x in main_slots if x.node.protocol_family == "vless"]
    hy2_items = [x for x in main_slots if x.node.protocol_type == ProtocolType.HYSTERIA2]
    # Strict LTE separation: ONLY servers that passed real network_type='lte' verification!
    lte_items = [x for x in all_qualified if x.lte_verified and x.state in (QualityState.HEALTHY, QualityState.DEGRADED)]
    for idx, x in enumerate(lte_items, 1):
        if not x.display_name:
            x.display_name = f"🇪🇺 LTE | Резерв #{idx}"

    # Auto feed balances failover across ALL healthy main_slots while exposing a single Auto entry
    auto_items = list(main_slots) if leader else []

    def _lead(sub: list[QualifiedServer]) -> QualifiedServer | None:
        if not sub:
            return None
        if leader and any(x.node.server_id == leader.node.server_id for x in sub):
            return leader
        return max(sub, key=lambda x: x.score.total_score)

    return {
        "main": (main_slots, leader, ""),
        "fast": (fast_items, _lead(fast_items), "Fast"),
        "stable": (stable_items, _lead(stable_items), "Stable"),
        "vless": (vless_items, _lead(vless_items), "VLESS"),
        "hysteria2": (hy2_items, _lead(hy2_items), "Hy2"),
        "lte": (lte_items, _lead(lte_items), "LTE"),
        "auto": (auto_items, leader, "Auto"),
    }


def _render_feed_artifacts(
    feed_name: str,
    items: list[QualifiedServer],
    leader: QualifiedServer | None,
    title_suffix: str,
    cfg: AppConfig,
    include_auto_entry: bool = True,
) -> tuple[str, str, list[dict[str, Any]], list[dict[str, Any]]]:
    headers = build_subscription_headers(cfg, title_suffix=title_suffix)
    uris: list[str] = []
    json_x26: list[dict[str, Any]] = []
    json_legacy: list[dict[str, Any]] = []

    if items and leader and include_auto_entry:
        uris.append(build_clean_uri(leader.node, cfg.auto_remark))
        json_x26.append(build_auto_failover_json(items, leader, cfg, flat_schema=True))
        json_legacy.append(build_auto_failover_json(items, leader, cfg, flat_schema=False))

    if feed_name != "auto":
        for item in items:
            uris.append(build_clean_uri(item.node, item.display_name))
            json_x26.append(build_single_node_json(item, flat_schema=True))
            json_legacy.append(build_single_node_json(item, flat_schema=False))

    plain_txt = "\n".join(headers + uris) + "\n"
    b64_txt = base64.b64encode("\n".join(uris).encode("utf-8")).decode("ascii") + "\n" if uris else "\n"
    return plain_txt, b64_txt, json_x26, json_legacy


def publish_all_feeds(
    repo_dir: str,
    cfg: AppConfig,
    main_slots: list[QualifiedServer],
    all_qualified: list[QualifiedServer],
    leader: QualifiedServer | None,
    xray_exe: str | None = None,
    flat_xray_binary: bool = True,
    preserve_on_empty: bool = True,
) -> tuple[bool, dict[str, int], list[str], bool]:
    """
    Validate and atomically publish all 7 feeds + backward-compatible root files.
    Returns (published_ok, feed_counts, warnings, fallback_preserved).
    """
    warnings: list[str] = []
    feeds_dir = os.path.join(repo_dir, cfg.feeds_dir)
    root_sub = os.path.join(repo_dir, "sub.txt")

    # 1. Strict latency & compatibility pre-gate on every main candidate
    verified_slots: list[QualifiedServer] = []
    seen_ids: set[str] = set()
    for item in main_slots:
        ms = item.probe.effective_latency_ms
        if ms is None or ms > cfg.quality.max_latency_ms:
            warnings.append(f"Excluded {item.display_name}: latency {ms}ms > {cfg.quality.max_latency_ms}ms")
            continue
        if item.node.server_id in seen_ids:
            warnings.append(f"Excluded duplicate server_id {item.node.server_id}")
            continue
        ok_compat, issues = check_node_compatibility(item.node, item.display_name)
        if not ok_compat:
            warnings.append(f"Compat check rejected {item.display_name}: {', '.join(issues)}")
            continue
        seen_ids.add(item.node.server_id)
        verified_slots.append(item)

    if not verified_slots:
        if preserve_on_empty and os.path.isfile(root_sub):
            warnings.append("0 qualified servers passed strict <=400ms & compat gates; preserved last known good subscription.")
            return False, {}, warnings, True
        return False, {}, warnings + ["0 qualified servers available to publish."], False

    if leader is None or not any(x.node.server_id == leader.node.server_id for x in verified_slots):
        leader = verified_slots[0]

    subsets = _filter_feed_subsets(verified_slots, all_qualified, leader, cfg)
    rendered: dict[str, tuple[str, str, list[dict[str, Any]], list[dict[str, Any]]]] = {}
    feed_counts: dict[str, int] = {}

    for fname, (sub_items, sub_leader, suffix) in subsets.items():
        rendered[fname] = _render_feed_artifacts(fname, sub_items, sub_leader, suffix, cfg, include_auto_entry=True)
        feed_counts[fname] = len(sub_items)

    # 2. Validate generated JSON via real `xray run -test` before touching live files!
    if xray_exe and os.path.isfile(xray_exe):
        main_x26 = rendered["main"][2]
        main_legacy = rendered["main"][3]
        to_test = main_x26 if flat_xray_binary else main_legacy
        ok_xray, x_errs = validate_xray_json_configs(xray_exe, to_test)
        if not ok_xray:
            warnings.extend(x_errs)
            if preserve_on_empty and os.path.isfile(root_sub):
                warnings.append("Xray run -test failed; preserved last known good subscription.")
                return False, feed_counts, warnings, True
            return False, feed_counts, warnings, False

    # 3. Atomic write of all 7 feeds under feeds/
    os.makedirs(feeds_dir, exist_ok=True)
    for fname, (plain_txt, b64_txt, j_x26, j_leg) in rendered.items():
        _atomic_write_text(os.path.join(feeds_dir, f"{fname}.txt"), plain_txt)
        _atomic_write_text(os.path.join(feeds_dir, f"{fname}_b64.txt"), b64_txt)
        _atomic_write_json(os.path.join(feeds_dir, f"{fname}_x26.json"), j_x26)
        _atomic_write_json(os.path.join(feeds_dir, f"{fname}_legacy.json"), j_leg)

    # 4. Atomic mirror of `main` feed to root paths for 100% backward compatibility!
    main_plain, main_b64, main_x26, main_leg = rendered["main"]
    _atomic_write_text(os.path.join(repo_dir, "sub.txt"), main_plain)
    _atomic_write_text(os.path.join(repo_dir, "sub_base64.txt"), main_b64)
    _atomic_write_json(os.path.join(repo_dir, "sub_auto_x26.json"), main_x26)
    _atomic_write_json(os.path.join(repo_dir, "sub_auto.json"), main_leg)

    return True, feed_counts, warnings, False


def write_integrity_manifest(
    repo_dir: str,
    cfg: AppConfig,
    feed_counts: dict[str, int],
    run_id: str,
    updated_at_utc: str,
) -> tuple[str, str, int]:
    """
    Generate SHA-256 integrity proofs for every published subscription file:
      - `manifest.json` (structured SHA-256 + byte size inventory)
      - `feeds/checksums.sha256` (standard sha256sum format)
    """
    rel_targets: list[str] = list(ROOT_SUB_FILES)
    for fname in FEED_NAMES:
        for ext in FEED_EXTS:
            rel_targets.append(f"{cfg.feeds_dir}/{fname}{ext}")

    files_map: dict[str, dict[str, Any]] = {}
    checksum_lines: list[str] = []
    for rel in sorted(rel_targets):
        full_p = os.path.join(repo_dir, *rel.split("/"))
        if not os.path.isfile(full_p):
            continue
        digest = compute_file_sha256(full_p)
        sz = os.path.getsize(full_p)
        files_map[rel] = {"sha256": digest, "size_bytes": sz}
        checksum_lines.append(f"{digest}  {rel}")

    checksums_path = os.path.join(repo_dir, cfg.feeds_dir, "checksums.sha256")
    _atomic_write_text(checksums_path, "\n".join(checksum_lines) + ("\n" if checksum_lines else ""))

    manifest_obj = {
        "schema_version": 2,
        "run_id": run_id,
        "updated_at_utc": updated_at_utc,
        "probe_id": cfg.probe_id,
        "network_type": cfg.network_type,
        "max_latency_ms": cfg.quality.max_latency_ms,
        "feed_counts": feed_counts,
        "file_count": len(files_map),
        "files": files_map,
    }
    manifest_path = os.path.join(repo_dir, "manifest.json")
    _atomic_write_json(manifest_path, manifest_obj)
    return manifest_path, checksums_path, len(files_map)


def verify_published_integrity(repo_dir: str) -> tuple[bool, list[str]]:
    """
    Verify every published subscription file against `manifest.json` and `feeds/checksums.sha256`.
    Detects missing files, truncation, and 1-byte tampering.
    """
    errors: list[str] = []
    manifest_path = os.path.join(repo_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        return False, ["manifest.json missing"]

    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as e:
        return False, [f"manifest.json unreadable: {e}"]

    files_map = manifest.get("files")
    if not isinstance(files_map, dict) or not files_map:
        return False, ["manifest.json has empty or invalid 'files' section"]

    abs_repo = os.path.abspath(repo_dir)
    for rel, meta in files_map.items():
        if ".." in rel.split("/") or os.path.isabs(rel):
            errors.append(f"unsafe_manifest_path:{rel}")
            continue
        full_p = os.path.abspath(os.path.join(abs_repo, *rel.split("/")))
        if not full_p.startswith(abs_repo) or not os.path.isfile(full_p):
            errors.append(f"missing_file:{rel}")
            continue
        actual_size = os.path.getsize(full_p)
        expected_size = int(meta.get("size_bytes", -1))
        if actual_size != expected_size:
            errors.append(f"size_mismatch:{rel}(expected={expected_size},actual={actual_size})")
        actual_sha = compute_file_sha256(full_p)
        expected_sha = str(meta.get("sha256") or "")
        if actual_sha != expected_sha:
            errors.append(f"sha256_mismatch:{rel}")

    # Cross-check feeds/checksums.sha256 consistency
    csum_path = os.path.join(repo_dir, "feeds", "checksums.sha256")
    if not os.path.isfile(csum_path):
        errors.append("missing_file:feeds/checksums.sha256")
    else:
        parsed_csum: dict[str, str] = {}
        with open(csum_path, "r", encoding="utf-8") as cf:
            for line in cf:
                s = line.strip()
                if not s:
                    continue
                parts = s.split(None, 1)
                if len(parts) == 2:
                    parsed_csum[parts[1].strip()] = parts[0].strip()
        for rel, meta in files_map.items():
            if parsed_csum.get(rel) != meta.get("sha256"):
                errors.append(f"checksums_file_mismatch:{rel}")

    return len(errors) == 0, errors
