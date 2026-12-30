"""
Weighted Auto scoring (35% latency, 30% stability, 25% speed, 10% availability history),
anti-flap leader hysteresis, and Section 1 structured country/protocol slot organizer.
"""

from __future__ import annotations

from .config import DEFAULT_COUNTRY_SLOTS
from .models import (
    ProtocolType,
    QualifiedServer,
    QualityState,
    ScoreBreakdown,
)
from .parsers import country_name, iso_to_flag


WEIGHT_LATENCY = 0.35
WEIGHT_STABILITY = 0.30
WEIGHT_SPEED = 0.25
WEIGHT_HISTORY = 0.10


def compute_score(
    effective_latency_ms: float | None,
    success_rate_pct: float,
    latency_stddev_ms: float | None,
    disconnect_count: int,
    download_mbps: float | None,
    upload_mbps: float | None,
    packet_loss_pct: float,
    jitter_ms: float | None,
    history_uptime_pct: float,
    max_ms: float = 400.0,
) -> ScoreBreakdown:
    """
    Compute composite 0..100 score strictly following Section 7 weights:
      - Latency:   35%
      - Stability: 30%
      - Speed:     25%
      - History:   10%
    """
    # 1. Latency (35%): linear scale 0ms -> 100, max_ms (400ms) -> 0
    if effective_latency_ms is None or effective_latency_ms > max_ms or effective_latency_ms < 0:
        lat_score = 0.0
    else:
        lat_score = max(0.0, min(100.0, 100.0 * (1.0 - (effective_latency_ms / max_ms))))

    # 2. Stability (30%): success rate (50%) + low jitter/stddev (30%) + zero disconnects/loss (20%)
    var_ms = jitter_ms if jitter_ms is not None else (latency_stddev_ms if latency_stddev_ms is not None else 25.0)
    jitter_part = max(0.0, min(100.0, 100.0 - (var_ms * 1.5)))
    reliability_part = max(0.0, min(100.0, 100.0 - (disconnect_count * 35.0) - (packet_loss_pct * 2.0)))
    stab_score = (0.50 * max(0.0, min(100.0, success_rate_pct))) + (0.30 * jitter_part) + (0.20 * reliability_part)

    # 3. Speed (25%): realistic bounded 128KB TCP slow-start scale (10 Mbps DL / 5 Mbps UL -> 100);
    # unmeasured/failed speedtest gets a conservative 20.0 so it never outranks proven fast servers.
    if download_mbps is not None and upload_mbps is not None:
        dl_part = min(100.0, (download_mbps / 10.0) * 100.0)
        ul_part = min(100.0, (upload_mbps / 5.0) * 100.0)
        spd_score = 0.75 * dl_part + 0.25 * ul_part
    elif download_mbps is not None:
        spd_score = min(100.0, (download_mbps / 10.0) * 100.0)
    else:
        spd_score = 20.0

    # 4. Availability history (10%)
    hist_score = max(0.0, min(100.0, history_uptime_pct))

    total = (
        WEIGHT_LATENCY * lat_score
        + WEIGHT_STABILITY * stab_score
        + WEIGHT_SPEED * spd_score
        + WEIGHT_HISTORY * hist_score
    )
    return ScoreBreakdown(
        latency_score=round(lat_score, 2),
        stability_score=round(stab_score, 2),
        speed_score=round(spd_score, 2),
        history_score=round(hist_score, 2),
        total_score=round(total, 2),
    )


def select_auto_leader(
    candidates: list[QualifiedServer],
    previous_leader_id: str = "",
    flap_margin: float = 5.0,
) -> QualifiedServer | None:
    """
    Pick the 'Auto — Самый быстрый ⚡' leader by highest composite score (not lowest raw ping),
    applying anti-flap hysteresis so minor latency shifts don't churn the active server.
    """
    healthy = [c for c in candidates if c.state == QualityState.HEALTHY]
    pool = healthy if healthy else [c for c in candidates if c.state == QualityState.DEGRADED]
    if not pool:
        return None

    ranked = sorted(pool, key=lambda c: (-c.score.total_score, c.probe.effective_latency_ms or 9999.0))
    best = ranked[0]

    if previous_leader_id:
        for item in pool:
            if item.node.server_id == previous_leader_id:
                if best.score.total_score - item.score.total_score < flap_margin:
                    return item
                break
    return best


def protocol_display_suffix(proto_type: ProtocolType) -> str:
    if proto_type == ProtocolType.VLESS_XTLS:
        return "XTLS"
    if proto_type in (ProtocolType.VLESS_REALITY, ProtocolType.VLESS_WS_TLS, ProtocolType.VLESS_XHTTP_TLS):
        return "VLESS"
    if proto_type == ProtocolType.HYSTERIA2:
        return "Hysteria2"
    if proto_type == ProtocolType.TROJAN_TLS:
        return "Trojan"
    if proto_type == ProtocolType.SHADOWSOCKS:
        return "Shadowsocks"
    return "VLESS"


def organize_main_slots(
    candidates: list[QualifiedServer],
    country_slot_order: list[str] | None = None,
    max_total: int = 20,
) -> list[QualifiedServer]:
    """
    Organize verified servers into the structured Section 1 layout:
      1. Target countries in order (NL, DE, EE, CH, SE, PL, FI):
         <flag> <Country> | VLESS and/or <flag> <Country> | XTLS (plus Hysteria2/Trojan/SS if present)
      2. Additional verified foreign countries (e.g. FR, GB, US, CA, TW) with accurate <flag> <Country> | <Proto>
      3. Russia slots (ONLY if actually verified RU exit!): 🇷🇺 Russia | VLESS and/or 🇷🇺 Russia | Hysteria2
      4. LTE reserve slots (ONLY from genuinely LTE-verified servers: lte_verified=True!):
         🇪🇺 LTE | Резерв #1..#3

    Never fabricates empty/non-existent slots; never emits duplicate server_ids or duplicate labels.
    """
    order = country_slot_order or list(DEFAULT_COUNTRY_SLOTS)
    ranked = sorted(
        [c for c in candidates if c.state in (QualityState.HEALTHY, QualityState.DEGRADED)],
        key=lambda c: (
            0 if c.state == QualityState.HEALTHY else 1,
            -c.score.total_score,
            c.probe.effective_latency_ms or 9999.0,
        ),
    )

    selected: list[QualifiedServer] = []
    used_ids: set[str] = set()
    used_labels: set[str] = set()

    def _add_slot(item: QualifiedServer, label: str, slot_key: str) -> bool:
        if len(selected) >= max_total:
            return False
        if item.node.server_id in used_ids or label in used_labels:
            return False
        item.display_name = label
        item.slot_key = slot_key
        selected.append(item)
        used_ids.add(item.node.server_id)
        used_labels.add(label)
        return True

    def _pick_country_protocols(iso: str):
        flag = iso_to_flag(iso)
        cname = country_name(iso)
        cc_items = [c for c in ranked if c.node.country_iso == iso and c.node.server_id not in used_ids]
        # Prefer VLESS (non-Vision) first, then XTLS (Vision), then Hysteria2/Trojan/SS
        slot_Order = [
            ("VLESS", lambda c: c.node.protocol_type in (ProtocolType.VLESS_REALITY, ProtocolType.VLESS_WS_TLS, ProtocolType.VLESS_XHTTP_TLS)),
            ("XTLS", lambda c: c.node.protocol_type == ProtocolType.VLESS_XTLS),
            ("Hysteria2", lambda c: c.node.protocol_type == ProtocolType.HYSTERIA2),
            ("Trojan", lambda c: c.node.protocol_type == ProtocolType.TROJAN_TLS),
            ("Shadowsocks", lambda c: c.node.protocol_type == ProtocolType.SHADOWSOCKS),
        ]
        for suffix, pred in slot_Order:
            for item in cc_items:
                if item.node.server_id not in used_ids and pred(item):
                    _add_slot(item, f"{flag} {cname} | {suffix}", f"{iso}:{suffix}")
                    break

    # 1. Preferred target European countries (NL, DE, EE, CH, SE, PL, FI)
    for iso in order:
        if iso != "RU":
            _pick_country_protocols(iso)

    # 2. Other verified foreign countries (e.g. FR, GB, US, CA, TW) — never drop genuinely working fast countries
    other_foreign = []
    for item in ranked:
        iso = item.node.country_iso
        if iso not in order and iso != "RU" and iso not in other_foreign:
            other_foreign.append(iso)
    for iso in other_foreign:
        _pick_country_protocols(iso)

    # 3. Russia slots (ONLY genuinely verified RU exit nodes)
    ru_items = [c for c in ranked if c.node.country_iso == "RU" and c.node.server_id not in used_ids]
    for suffix, pred in [
        ("VLESS", lambda c: c.node.protocol_family == "vless"),
        ("Hysteria2", lambda c: c.node.protocol_type == ProtocolType.HYSTERIA2),
    ]:
        for item in ru_items:
            if item.node.server_id not in used_ids and pred(item):
                _add_slot(item, f"🇷🇺 Russia | {suffix}", f"RU:{suffix}")
                break

    # 4. LTE reserve slots — STRICTLY from genuinely LTE-verified servers (never home network!)
    lte_pool = [c for c in ranked if c.lte_verified and c.node.server_id not in used_ids]
    for idx, item in enumerate(lte_pool[:3], 1):
        _add_slot(item, f"🇪🇺 LTE | Резерв #{idx}", f"LTE:{idx}")

    return selected
