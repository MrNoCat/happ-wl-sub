"""
Weighted Auto scoring (35% latency, 30% stability, 25% speed, 10% availability history),
anti-flap leader hysteresis, and Section 1 structured country/protocol slot organizer.
"""

from __future__ import annotations

from .config import DEFAULT_COUNTRY_SLOTS
from .models import (
    AvailabilityWindows,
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
    availability: AvailabilityWindows | None = None,
    probes_passed: int = 3,
    tcp_connect_ms: float | None = None,
    cold_total_ms: float | None = None,
    p95_latency_ms: float | None = None,
    max_latency_ms: float | None = None,
) -> ScoreBreakdown:
    """
    Compute composite 0..100 score strictly following Section 7 weights:
      - Latency:   35% (blended P50 50% + P95 35% + Max 15%; hard SLA failure if ANY > max_ms)
      - Stability: 30% (current run + 7d disconnect frequency + jitter/stddev)
      - Speed:     25% (missing download speed = 0.0, never free points)
      - History:   10% (matured 24h / 7d / 30d windows; capped <= 50 when observation_hours < 24h)

    Stage 3 mathematical & SLA guarantees:
      - Any repeat latency (P50, P95, or Max) > max_ms fails SLA -> latency_score=0, total_score=0, sla_passed=False
      - Never awards 'high' confidence if observation_hours < 24.0 or required metrics are missing
      - Reports exact `uncapped_score` and explicit `cap_reasons` for full auditability
    """
    missing_metrics: list[str] = []
    cap_reasons: list[str] = []

    # 1. Latency (35%) with strict <= max_ms SLA across P50, P95, AND Max
    all_lat_vals = [
        float(v)
        for v in (effective_latency_ms, p95_latency_ms, max_latency_ms)
        if v is not None
    ]
    sla_passed = bool(all_lat_vals) and all(0.0 <= v <= max_ms for v in all_lat_vals)

    if effective_latency_ms is None:
        missing_metrics.append("latency")
    if not sla_passed:
        lat_score = 0.0
    else:
        med_v = float(effective_latency_ms)
        p95_v = float(p95_latency_ms) if p95_latency_ms is not None else med_v
        max_v = float(max_latency_ms) if max_latency_ms is not None else p95_v
        blended_ms = (0.50 * med_v) + (0.35 * p95_v) + (0.15 * max_v)
        lat_score = max(0.0, min(100.0, 100.0 * (1.0 - (blended_ms / max_ms))))
        if cold_total_ms is not None and float(cold_total_ms) > max_ms:
            cold_excess_ratio = (float(cold_total_ms) - max_ms) / max_ms
            cold_penalty = min(25.0, cold_excess_ratio * 15.0)
            lat_score = max(0.0, lat_score - cold_penalty)

    # 2. Stability (30%): success rate (50%) + low jitter/stddev (30%) + zero disconnects/loss (20%)
    var_ms = jitter_ms if jitter_ms is not None else latency_stddev_ms
    if var_ms is None:
        missing_metrics.append("jitter_stddev")
        jitter_part = 40.0
    else:
        jitter_part = max(0.0, min(100.0, 100.0 - (var_ms * 1.5)))

    hist_disc_rate = availability.disconnect_rate_pct if availability is not None else 0.0
    reliability_part = max(
        0.0,
        min(100.0, 100.0 - (disconnect_count * 35.0) - (packet_loss_pct * 2.0) - (hist_disc_rate * 1.5)),
    )
    stab_score = (0.50 * max(0.0, min(100.0, success_rate_pct))) + (0.30 * jitter_part) + (0.20 * reliability_part)

    # 3. Speed (25%): realistic bounded 128KB TCP slow-start scale (10 Mbps DL / 5 Mbps UL -> 100)
    if download_mbps is not None and upload_mbps is not None:
        dl_part = min(100.0, (download_mbps / 10.0) * 100.0)
        ul_part = min(100.0, (upload_mbps / 5.0) * 100.0)
        spd_score = 0.75 * dl_part + 0.25 * ul_part
    elif download_mbps is not None:
        missing_metrics.append("upload_mbps")
        spd_score = min(100.0, (download_mbps / 10.0) * 100.0) * 0.85
    else:
        missing_metrics.append("download_mbps")
        spd_score = 0.0

    # 4. Availability history (10%): strictly honor real observation span
    if availability is not None:
        obs_h = float(availability.observation_hours or 0.0)
        w_sum = 0.0
        v_sum = 0.0
        if availability.uptime_24h_pct is not None and obs_h >= 24.0:
            v_sum += 0.50 * availability.uptime_24h_pct
            w_sum += 0.50
        if availability.uptime_7d_pct is not None and obs_h >= 168.0:
            v_sum += 0.30 * availability.uptime_7d_pct
            w_sum += 0.30
        if availability.uptime_30d_pct is not None and obs_h >= 720.0:
            v_sum += 0.20 * availability.uptime_30d_pct
            w_sum += 0.20

        if w_sum > 0:
            hist_score = max(0.0, min(100.0, v_sum / w_sum))
        else:
            missing_metrics.append("observation_under_24h")
            obs_u = availability.observed_uptime_pct if availability.observed_uptime_pct is not None else history_uptime_pct
            maturity = min(1.0, max(0, availability.observed_samples) / 6.0)
            hist_score = min(50.0, max(0.0, obs_u * 0.50 * (0.40 + 0.60 * maturity)))
    else:
        hist_score = max(0.0, min(100.0, history_uptime_pct))

    if probes_passed < 3:
        missing_metrics.append("insufficient_probes")
    if cold_total_ms is None and tcp_connect_ms is None:
        missing_metrics.append("cold_breakdown")

    lat_r = round(lat_score, 2)
    stab_r = round(stab_score, 2)
    spd_r = round(spd_score, 2)
    hist_r = round(hist_score, 2)
    uncapped = round(
        WEIGHT_LATENCY * lat_r
        + WEIGHT_STABILITY * stab_r
        + WEIGHT_SPEED * spd_r
        + WEIGHT_HISTORY * hist_r,
        2,
    )
    total = uncapped

    # Strict caps: SLA breach -> 0.0; missing required measurements -> capped
    score_capped = False
    if not sla_passed:
        total = 0.0
        score_capped = True
        cap_reasons.append(f"sla_violation_over_{int(max_ms)}ms")
    else:
        if download_mbps is None and total > 65.0:
            total = 65.0
            score_capped = True
            cap_reasons.append("missing_download_mbps_cap_65")
        if (var_ms is None or probes_passed < 3) and total > 60.0:
            total = 60.0
            score_capped = True
            cap_reasons.append("missing_stability_or_probes_cap_60")

    # Rating confidence (0..100) — requires real >=24h observation span for 'high'
    conf = 0.0
    if probes_passed >= 5:
        conf += 20.0
    elif probes_passed >= 3:
        conf += 14.0
    elif probes_passed >= 2:
        conf += 8.0

    if cold_total_ms is not None and tcp_connect_ms is not None:
        conf += 10.0
    elif cold_total_ms is not None or tcp_connect_ms is not None:
        conf += 5.0

    if download_mbps is not None and upload_mbps is not None:
        conf += 20.0
    elif download_mbps is not None:
        conf += 14.0

    if var_ms is not None:
        conf += 10.0

    has_24h_span = True
    if availability is not None:
        obs_h = float(availability.observation_hours or 0.0)
        has_24h_span = obs_h >= 24.0 and availability.samples_24h >= 6
        conf += min(15.0, (obs_h / 24.0) * 15.0) if availability.samples_24h > 0 else 0.0
        conf += min(15.0, (obs_h / 168.0) * 15.0) if availability.samples_7d >= 6 else 0.0
        conf += min(10.0, (obs_h / 720.0) * 10.0) if availability.samples_30d >= 24 else 0.0
    elif history_uptime_pct > 0:
        conf += 10.0

    conf = round(max(0.0, min(100.0, conf)), 1)
    if sla_passed and conf >= 80.0 and download_mbps is not None and probes_passed >= 3 and has_24h_span:
        conf_level = "high"
    elif sla_passed and conf >= 45.0:
        conf_level = "medium"
    else:
        conf_level = "low"

    return ScoreBreakdown(
        latency_score=lat_r,
        stability_score=stab_r,
        speed_score=spd_r,
        history_score=hist_r,
        total_score=round(total, 2),
        confidence_score=conf,
        confidence_level=conf_level,
        missing_metrics=missing_metrics,
        score_capped=score_capped,
        uncapped_score=uncapped,
        cap_reasons=cap_reasons,
        sla_passed=sla_passed,
    )


def _is_tls_antistub_proto(item: QualifiedServer) -> bool:
    return item.node.protocol_family in ("vless", "hysteria2", "trojan")


def _has_usable_speed(item: QualifiedServer, min_mbps: float = 0.5) -> bool:
    return item.speed is not None and item.speed.download_mbps is not None and item.speed.download_mbps >= min_mbps


def select_auto_leader(
    candidates: list[QualifiedServer],
    previous_leader_id: str = "",
    flap_margin: float = 5.0,
) -> QualifiedServer | None:
    """
    Pick the 'Auto — Самый быстрый ⚡' leader strictly preferring reliable anti-TSPU TLS/REALITY
    protocols with verified usable throughput (>= 0.5 Mbps), applying anti-flap hysteresis:
      1. Healthy TLS/REALITY (VLESS / Hysteria2 / Trojan) with usable speed (>= 0.5 Mbps)
      2. Healthy any-protocol with usable speed (>= 0.5 Mbps)
      3. Healthy any-protocol
      4. Degraded TLS/REALITY with usable speed (>= 0.5 Mbps)
      5. Fallback: highest-scoring remaining SLA-passing server
    """
    sla_ok = [c for c in candidates if c.score.sla_passed]
    if not sla_ok:
        return None

    healthy = [c for c in sla_ok if c.state == QualityState.HEALTHY]
    degraded = [c for c in sla_ok if c.state == QualityState.DEGRADED]

    tiers = [
        [c for c in healthy if _is_tls_antistub_proto(c) and _has_usable_speed(c)],
        [c for c in healthy if _has_usable_speed(c)],
        healthy,
        [c for c in degraded if _is_tls_antistub_proto(c) and _has_usable_speed(c)],
        degraded,
    ]
    pool: list[QualifiedServer] = []
    for t in tiers:
        if t:
            pool = t
            break
    if not pool:
        return None

    ranked = sorted(
        pool,
        key=lambda c: (-c.score.total_score, -c.score.confidence_score, c.probe.sla_latency_ms or 9999.0),
    )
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

    Strict quality guarantees:
      - NEVER pads or force-fills slots to reach an arbitrary count
      - NEVER includes servers that violated the <= 400ms SLA
      - NEVER emits duplicate server_ids, host/protocol pairs, or labels
    """
    order = country_slot_order or list(DEFAULT_COUNTRY_SLOTS)
    ranked = sorted(
        [c for c in candidates if c.state in (QualityState.HEALTHY, QualityState.DEGRADED) and c.score.sla_passed],
        key=lambda c: (
            0 if c.state == QualityState.HEALTHY else 1,
            -c.score.total_score,
            c.probe.sla_latency_ms or 9999.0,
        ),
    )

    selected: list[QualifiedServer] = []
    used_ids: set[str] = set()
    used_host_protos: set[tuple[str, str]] = set()
    used_labels: set[str] = set()

    def _add_slot(item: QualifiedServer, label: str, slot_key: str) -> bool:
        if len(selected) >= max_total:
            return False
        host_key = (item.node.resolved_ipv4 or item.node.host).lower()
        hp_key = (host_key, item.node.protocol_family)
        if item.node.server_id in used_ids or hp_key in used_host_protos or label in used_labels:
            return False
        item.display_name = label
        item.slot_key = slot_key
        selected.append(item)
        used_ids.add(item.node.server_id)
        used_host_protos.add(hp_key)
        used_labels.add(label)
        return True

    def _pick_country_protocols(iso: str):
        flag = iso_to_flag(iso)
        cname = country_name(iso)
        cc_items = [c for c in ranked if c.node.country_iso == iso and c.node.server_id not in used_ids]
        slot_defs = [
            ("XTLS", lambda c: c.node.protocol_type == ProtocolType.VLESS_XTLS),
            ("VLESS", lambda c: c.node.protocol_type in (ProtocolType.VLESS_REALITY, ProtocolType.VLESS_WS_TLS, ProtocolType.VLESS_XHTTP_TLS)),
            ("Hysteria2", lambda c: c.node.protocol_type == ProtocolType.HYSTERIA2),
            ("Trojan", lambda c: c.node.protocol_type == ProtocolType.TROJAN_TLS),
            ("Shadowsocks", lambda c: c.node.protocol_type == ProtocolType.SHADOWSOCKS),
        ]
        # Evaluate each slot's best candidate and assign in best-quality order so a slow gRPC node
        # on a shared IP NEVER crowds out a faster XTLS Vision / XHTTP node on the same IP!
        slot_best: list[tuple[tuple[int, float, float], str, QualifiedServer]] = []
        for suffix, pred in slot_defs:
            matches = [it for it in cc_items if pred(it)]
            if matches:
                top = matches[0]  # cc_items is already sorted by (Healthy, -score, sla_ms)
                rank_key = (
                    0 if top.state == QualityState.HEALTHY else 1,
                    -top.score.total_score,
                    top.probe.sla_latency_ms or 9999.0,
                )
                slot_best.append((rank_key, suffix, top))
        slot_best.sort(key=lambda x: x[0])

        # Re-present VLESS before XTLS when both exist on distinct IPs, matching screenshot layout
        chosen_for_cc: list[tuple[str, QualifiedServer]] = []
        for _rk, suffix, top in slot_best:
            if _add_slot(top, f"{flag} {cname} | {suffix}", f"{iso}:{suffix}"):
                chosen_for_cc.append((suffix, top))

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
