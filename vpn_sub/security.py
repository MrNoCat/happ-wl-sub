"""Security controls: SSRF/internal-network blocking, input validation, TLS enforcement, rate limiting, secret masking."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.parse


# Comprehensive internal/private/metadata CIDR blocks (used for SSRF prevention & Xray blackhole rules)
SSRF_BLOCK_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",      # CGNAT
    "127.0.0.0/8",        # Loopback
    "169.254.0.0/16",     # Link-local / Cloud Metadata (AWS/GCP/Azure)
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",        # Multicast
    "240.0.0.0/4",        # Reserved
    "::1/128",
    "::/128",
    "fc00::/7",           # Unique local IPv6
    "fe80::/10",          # Link-local IPv6
    "ff00::/8",           # Multicast IPv6
)

_SSRF_NETS = [ipaddress.ip_network(c) for c in SSRF_BLOCK_CIDRS]

CLOUDFLARE_IPV4_NETS = [
    ipaddress.ip_network(c)
    for c in (
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "104.16.0.0/12",
        "108.162.192.0/18",
        "131.0.72.0/22",
        "141.101.64.0/18",
        "162.158.0.0/15",
        "172.64.0.0/13",
        "188.114.96.0/20",
        "190.93.240.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
    )
]

INTERNAL_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home.arpa",
    ".corp",
    ".intranet",
)

INTERNAL_HOST_EXACT = {
    "localhost",
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "example.com",
    "example.org",
    "0.0.0.0",
}

BLOCKED_TRAP_SUFFIXES = (
    ".pages.dev",
    ".workers.dev",
    ".trycloudflare.com",
    ".cloudflare.com",
    ".rkn",
    ".1tut1.click",
)

BLOCKED_TRAP_EXACT = {"cloudflare.com", "www.cloudflare.com", "fuck.rkn"}

BLOCKED_ENTRY_ASNS = {"AS216246", "AS29182"}

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")

# Patterns for automatic secret/credential masking in logs
_MASK_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b([0-9a-fA-F]{4})[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{8}([0-9a-fA-F]{4})\b"), r"\1****-****-****-****-********\2"),
    (re.compile(r"(?i)((?:vless|trojan|hysteria2|hy2|ss)://)([^@\s/#?]+)(@)"), r"\1***MASKED***\3"),
    (re.compile(r"(?i)([?&](?:pbk|password|auth|pass|token|secret|key)=)([^&\s#]+)"), r"\1***MASKED***"),
    (re.compile(r'(?i)("(?:id|password|auth|publicKey|privateKey|token)"\s*:\s*")([^"]+)(")'), r"\1***MASKED***\3"),
    (re.compile(r"(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s]+)"), r"\1***MASKED***"),
]


def mask_secrets(text: str) -> str:
    """Redact UUIDs, passwords, keys, auth params, and bearer tokens before logging."""
    if not text:
        return ""
    masked = str(text)
    for pattern, repl in _MASK_PATTERNS:
        masked = pattern.sub(repl, masked)
    return masked


def has_control_chars(text: str) -> bool:
    return bool(_CONTROL_CHAR_RE.search(text or ""))


def is_internal_or_reserved_ip(ip_str: str) -> bool:
    """Return True if IP is private, loopback, link-local, metadata, CGNAT, multicast, or invalid."""
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global:
        return True
    return any(ip in net for net in _SSRF_NETS)


def is_cloudflare_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
        return isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in CLOUDFLARE_IPV4_NETS)
    except ValueError:
        return False


def is_blocked_trap_domain(host: str) -> bool:
    low = (host or "").lower().strip().rstrip(".")
    if not low:
        return False
    return low in BLOCKED_TRAP_EXACT or any(low.endswith(sfx) for sfx in BLOCKED_TRAP_SUFFIXES)


def validate_public_host(host: str, allow_cloudflare: bool = False) -> bool:
    """Validate that a hostname or IP is syntactically valid and not internal/private/SSRF."""
    if not host or len(host) > 253 or has_control_chars(host):
        return False
    clean = host.strip().strip("[]").lower().rstrip(".")
    if not clean or clean in INTERNAL_HOST_EXACT:
        return False
    if any(clean.endswith(sfx) for sfx in INTERNAL_HOST_SUFFIXES):
        return False
    if not allow_cloudflare and is_blocked_trap_domain(clean):
        return False
    try:
        ipaddress.ip_address(clean)
        if is_internal_or_reserved_ip(clean):
            return False
        if not allow_cloudflare and is_cloudflare_ip(clean):
            return False
        return True
    except ValueError:
        return bool(_HOSTNAME_RE.match(clean))


def resolve_safe_ipv4(host: str, allow_cloudflare: bool = False) -> str | None:
    """Resolve hostname to a verified public IPv4 address; block any SSRF/internal target."""
    if not validate_public_host(host, allow_cloudflare=allow_cloudflare):
        return None
    clean = host.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(clean)
        if isinstance(ip, ipaddress.IPv4Address) and not is_internal_or_reserved_ip(str(ip)):
            if not allow_cloudflare and is_cloudflare_ip(str(ip)):
                return None
            return str(ip)
        return None
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(clean, 443, socket.AF_INET, socket.SOCK_STREAM)
        for info in infos:
            ip_str = info[4][0]
            if is_internal_or_reserved_ip(ip_str):
                return None  # Reject entire domain if any A record points to internal/SSRF IP!
            if not allow_cloudflare and is_cloudflare_ip(ip_str):
                continue
            return ip_str
    except Exception:
        return None
    return None


def validate_source_url(url: str) -> tuple[bool, str]:
    """Ensure source URL is strictly HTTPS, public (non-SSRF), free of control chars and embedded creds."""
    if not url or len(url) > 2048 or has_control_chars(url):
        return False, "invalid_or_control_chars"
    u = urllib.parse.urlsplit(url.strip())
    if u.scheme.lower() != "https":
        return False, "https_required"
    if u.username or u.password:
        return False, "embedded_credentials_forbidden"
    host = u.hostname or ""
    if not validate_public_host(host, allow_cloudflare=True):
        return False, "internal_or_invalid_host"
    # Verify resolved IP is not internal/SSRF (DNS rebinding guard)
    try:
        infos = socket.getaddrinfo(host, u.port or 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for info in infos:
            if is_internal_or_reserved_ip(info[4][0]):
                return False, "ssrf_resolved_internal_ip"
    except Exception:
        # Allow DNS lookup deferral if host is fetched via interface-bound proxy; hostname check already passed
        pass
    return True, "ok"


def build_strict_tls_context() -> ssl.SSLContext:
    """Return a strict TLS 1.2+ SSLContext with certificate & hostname verification enabled."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class DomainRateLimiter:
    """Thread-safe per-domain request rate limiter to avoid hammering upstream sources."""

    def __init__(self, max_per_sec: float = 2.0):
        self._min_interval = 1.0 / max(max_per_sec, 0.1)
        self._lock = threading.Lock()
        self._last_ts: dict[str, float] = {}

    def wait(self, domain: str):
        key = (domain or "default").lower()
        sleep_for = 0.0
        with self._lock:
            now = time.monotonic()
            prev = self._last_ts.get(key, 0.0)
            elapsed = now - prev
            if elapsed < self._min_interval:
                sleep_for = self._min_interval - elapsed
                self._last_ts[key] = now + sleep_for
            else:
                self._last_ts[key] = now
        if sleep_for > 0:
            time.sleep(sleep_for)
