"""Typed domain models for servers, separated cold/repeat probes, 24h/7d/30d availability, confidence scoring, and metrics."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class ProtocolType(str, Enum):
    VLESS_REALITY = "vless_reality"
    VLESS_XTLS = "vless_xtls"
    VLESS_WS_TLS = "vless_ws_tls"
    VLESS_XHTTP_TLS = "vless_xhttp_tls"
    HYSTERIA2 = "hysteria2"
    TROJAN_TLS = "trojan_tls"
    SHADOWSOCKS = "shadowsocks"


class QualityState(str, Enum):
    PENDING = "Pending"
    HEALTHY = "Healthy"
    DEGRADED = "Degraded"
    UNAVAILABLE = "Unavailable"
    QUARANTINE = "Quarantine"


class NetworkType(str, Enum):
    HOME = "home"
    LTE = "lte"


class LatencyCategory(str, Enum):
    EXCELLENT = "excellent"    # 0-100 ms
    GOOD = "good"              # 101-200 ms
    ACCEPTABLE = "acceptable"  # 201-300 ms
    TOLERABLE = "tolerable"    # 301-400 ms
    EXCLUDED = "excluded"      # > 400 ms


def classify_latency(ms: float | None, max_ms: float = 400.0) -> LatencyCategory:
    if ms is None or ms < 0 or ms > max_ms:
        return LatencyCategory.EXCLUDED
    if ms <= 100.0:
        return LatencyCategory.EXCELLENT
    if ms <= 200.0:
        return LatencyCategory.GOOD
    if ms <= 300.0:
        return LatencyCategory.ACCEPTABLE
    if ms <= max_ms:
        return LatencyCategory.TOLERABLE
    return LatencyCategory.EXCLUDED


@dataclass
class ServerNode:
    server_id: str
    protocol_type: ProtocolType
    protocol_family: str  # vless | hysteria2 | trojan | shadowsocks
    host: str
    port: int
    transport: str        # tcp | ws | xhttp | grpc | hysteria
    security: str         # reality | tls | none
    sni: str
    raw_remark: str
    source: str
    source_tier: str = "public"  # whitelist | public | private
    resolved_ipv4: str = ""
    entry_cc: str = ""
    entry_asn: str = ""
    exit_cc: str = ""
    remark_cc: str = ""
    geo_verified: bool = False
    geo_mismatch: bool = False
    country_iso: str = "EU"
    params: dict[str, Any] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize non-secret server metadata for telemetry and reports."""
        return {
            "server_id": self.server_id,
            "protocol_type": self.protocol_type.value,
            "protocol_family": self.protocol_family,
            "host": self.host,
            "resolved_ipv4": self.resolved_ipv4,
            "port": self.port,
            "transport": self.transport,
            "security": self.security,
            "sni": self.sni,
            "country_iso": self.country_iso,
            "entry_cc": self.entry_cc,
            "exit_cc": self.exit_cc,
            "remark_cc": self.remark_cc,
            "geo_verified": self.geo_verified,
            "geo_mismatch": self.geo_mismatch,
            "source": self.source,
            "source_tier": self.source_tier,
        }


@dataclass
class ProbeResult:
    server_id: str
    probe_id: str
    network_type: NetworkType
    timestamp_utc: str
    success: bool
    dns_ok: bool = True
    # Separated cold connection breakdown
    connect_ms: float | None = None      # Real direct TCP SYN-ACK RTT to proxy endpoint
    tls_ms: float | None = None          # Cold proxy tunnel + strict TLS handshake time
    ttfb_ms: float | None = None         # Cold HTTPS HEAD Time-To-First-Byte
    http_ms: float | None = None         # Cold HTTPS HEAD full response header time
    total_https_ms: float | None = None  # Cold full HTTPS HEAD request duration
    # Separated repeat (warm keep-alive) HTTPS HEAD statistics
    keepalive_med_ms: float | None = None    # Median (P50) of repeat HTTPS HEAD requests
    keepalive_p95_ms: float | None = None    # 95th percentile of repeat HTTPS HEAD requests
    keepalive_max_ms: float | None = None    # Max of repeat HTTPS HEAD requests
    keepalive_min_ms: float | None = None    # Min of repeat HTTPS HEAD requests
    repeat_ttfb_med_ms: float | None = None  # Median TTFB on repeat HTTPS HEAD requests
    probes_attempted: int = 0
    probes_passed: int = 0
    success_rate_pct: float = 0.0
    latency_stddev_ms: float | None = None
    disconnect_count: int = 0
    http_status: int | None = None
    exit_cc: str = ""
    geo_verified: bool = False
    error_type: str = ""
    error_detail: str = ""

    @property
    def effective_latency_ms(self) -> float | None:
        return self.keepalive_med_ms if self.keepalive_med_ms is not None else self.total_https_ms

    @property
    def category(self) -> LatencyCategory:
        if not self.success:
            return LatencyCategory.EXCLUDED
        return classify_latency(self.effective_latency_ms)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["network_type"] = self.network_type.value
        d["category"] = self.category.value
        return d


@dataclass
class SpeedResult:
    server_id: str
    network_type: NetworkType
    timestamp_utc: str
    download_mbps: float | None = None
    upload_mbps: float | None = None
    packet_loss_pct: float = 0.0
    jitter_ms: float | None = None
    throughput_stability_pct: float | None = None
    reconnect_count: int = 0
    bytes_downloaded: int = 0
    bytes_uploaded: int = 0

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["network_type"] = self.network_type.value
        return d


@dataclass
class AvailabilityWindows:
    uptime_24h_pct: float | None = None
    samples_24h: int = 0
    uptime_7d_pct: float | None = None
    samples_7d: int = 0
    uptime_30d_pct: float | None = None
    samples_30d: int = 0
    disconnect_rate_pct: float = 0.0
    total_disconnects_7d: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScoreBreakdown:
    latency_score: float      # 0..100 (weight 35%)
    stability_score: float    # 0..100 (weight 30%)
    speed_score: float        # 0..100 (weight 25%)
    history_score: float      # 0..100 (weight 10%)
    total_score: float        # 0..100 weighted composite (strictly capped if metrics missing)
    confidence_score: float = 0.0        # 0..100 rating reliability
    confidence_level: str = "low"        # high | medium | low
    missing_metrics: list[str] = field(default_factory=list)
    score_capped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class QualifiedServer:
    node: ServerNode
    probe: ProbeResult
    speed: SpeedResult | None
    state: QualityState
    score: ScoreBreakdown
    display_name: str = ""
    slot_key: str = ""
    home_verified: bool = False
    lte_verified: bool = False
    history_uptime_pct: float = 0.0
    availability: AvailabilityWindows = field(default_factory=AvailabilityWindows)


@dataclass
class RunMetrics:
    run_id: str
    probe_id: str
    network_type: str
    started_at_utc: str
    finished_at_utc: str
    duration_sec: float
    total_fetched: int
    duplicates_removed: int
    invalid_rejected: int
    total_checked: int
    working_count: int
    over_400ms_count: int
    published_count: int
    mean_latency_ms: float | None
    median_latency_ms: float | None
    p95_latency_ms: float | None
    max_latency_ms: float | None
    availability_pct: float
    country_distribution: dict[str, int] = field(default_factory=dict)
    protocol_distribution: dict[str, int] = field(default_factory=dict)
    source_tier_distribution: dict[str, int] = field(default_factory=dict)
    latency_buckets: dict[str, int] = field(default_factory=dict)
    state_distribution: dict[str, int] = field(default_factory=dict)
    source_stats: dict[str, int] = field(default_factory=dict)
    feed_counts: dict[str, int] = field(default_factory=dict)
    auto_leader_id: str = ""
    auto_leader_name: str = ""
    auto_leader_score: float | None = None
    auto_leader_confidence: str = "low"
    geo_verified_count: int = 0
    geo_mismatch_count: int = 0
    private_servers_checked: int = 0
    private_servers_working: int = 0
    fallback_preserved: bool = False
    integrity_verified: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
