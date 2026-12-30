"""
Security controls:
  - SSRF/internal-network blocking (both pre-DNS, post-DNS, AND across HTTP redirects!)
  - SafeRedirectHandler rejecting redirects to HTTP/internal/metadata/excessive hops
  - Strict input & CRLF/header-injection validation
  - Mandatory TLS 1.2+ certificate verification
  - Secret/credential masking in logs & leak scanner across public artifacts
  - SHA-256 integrity hashing & domain rate limiting
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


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
    "::/96",              # Deprecated IPv4-compatible IPv6 (e.g. ::127.0.0.1)
    "::ffff:0:0/96",      # IPv4-mapped IPv6
    "::ffff:0:0:0/96",    # IPv4-translated IPv6
    "64:ff9b::/96",       # RFC 6052 NAT64 well-known prefix (is_global=True in Python!)
    "64:ff9b:1::/48",     # RFC 8215 local-use NAT64
    "100::/64",           # RFC 6666 discard-only
    "2001::/32",          # Teredo tunneling
    "2001:2::/48",        # Benchmarking
    "2001:db8::/32",      # Documentation
    "2002::/16",          # 6to4 tunneling
    "fc00::/7",           # Unique local IPv6
    "fe80::/10",          # Link-local IPv6
    "ff00::/8",           # Multicast IPv6
)

SSRF_BLOCK_DOMAINS: tuple[str, ...] = (
    "full:localhost",
    "full:metadata.google.internal",
    "full:metadata",
    "full:instance-data",
    "domain:local",
    "domain:localhost",
    "domain:internal",
    "domain:lan",
    "domain:home.arpa",
    "domain:corp",
    "domain:intranet",
)

_SSRF_NETS = [ipaddress.ip_network(c) for c in SSRF_BLOCK_CIDRS]
# Go's net.IP unmaps ::ffff:0:0/96 to 4-byte IPv4 (making /96 invalid in Xray geodata);
# IPv4 SSRF CIDRs already match IPv4-mapped IPv6 inside Xray-core.
XRAY_SSRF_BLOCK_CIDRS: tuple[str, ...] = tuple(c for c in SSRF_BLOCK_CIDRS if c != "::ffff:0:0/96")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0o?[0-7]+|\d+)$", re.IGNORECASE)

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
_CRLF_RE = re.compile(r"[\r\n]")
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")

_MASK_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b([0-9a-fA-F]{4})[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{8}([0-9a-fA-F]{4})\b"), r"\1****-****-****-****-********\2"),
    (re.compile(r"(?i)((?:vless|trojan|hysteria2|hy2|ss)://)([^@\s/#?]+)(@)"), r"\1***MASKED***\3"),
    (re.compile(r"(?i)([?&](?:pbk|password|auth|pass|token|secret|key)=)([^&\s#]+)"), r"\1***MASKED***"),
    (re.compile(r'(?i)("(?:id|password|auth|publicKey|privateKey|token)"\s*:\s*")([^"]+)(")'), r"\1***MASKED***\3"),
    (re.compile(r"(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s]+)"), r"\1***MASKED***"),
    (re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), "***GH_TOKEN_MASKED***"),
]


def mask_secrets(text: str) -> str:
    """Redact UUIDs, passwords, keys, auth params, GitHub tokens, and bearer tokens before logging."""
    if not text:
        return ""
    masked = str(text)
    for pattern, repl in _MASK_PATTERNS:
        masked = pattern.sub(repl, masked)
    return masked


def has_control_chars(text: str) -> bool:
    return bool(_CONTROL_CHAR_RE.search(text or "")) or bool(_CRLF_RE.search(text or ""))


def has_crlf_or_header_injection(text: str) -> bool:
    """Detect raw or percent-encoded CR/LF injection attempts in header/path/SNI fields."""
    if not text:
        return False
    low = text.lower()
    return bool(_CRLF_RE.search(text)) or "%0d" in low or "%0a" in low or "\x00" in text


def is_internal_or_reserved_ip(ip_str: str) -> bool:
    """
    Return True if IP is private, loopback, link-local, metadata, CGNAT, multicast,
    IPv6 transition/embedded-IPv4 bypass (NAT64 64:ff9b::, ::/96, ::ffff:, 6to4, Teredo),
    zone-scoped IPv6 (%eth0), obfuscated IPv4, or invalid.
    """
    raw = (ip_str or "").strip().strip("[]")
    if not raw or "%" in raw:
        return True
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv6Address):
        # Always block explicit SSRF/transition IPv6 networks first (catches 64:ff9b:: & ::/96 where is_global=True!)
        if any(ip in net for net in _SSRF_NETS):
            return True
        if ip.ipv4_mapped is not None and is_internal_or_reserved_ip(str(ip.ipv4_mapped)):
            return True
        if ip.sixtofour is not None:
            return True
        if ip.teredo is not None:
            return True
        if not ip.is_global:
            return True
        return False

    if not ip.is_global:
        return True
    return any(ip in net for net in _SSRF_NETS)


def _is_obfuscated_ip_literal(host: str) -> bool:
    """Detect octal/hex/shortened/integer IPv4 obfuscation like 0177.0.0.1, 0x7f000001, 2130706433, 127.1."""
    labels = host.split(".")
    if not labels:
        return True
    if all(_NUMERIC_LABEL_RE.match(lbl) for lbl in labels):
        return True
    return False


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
    """Validate that a hostname or IP is syntactically valid and not internal/private/SSRF/obfuscated."""
    if not host or len(host) > 253 or has_control_chars(host) or has_crlf_or_header_injection(host):
        return False
    clean = host.strip().strip("[]").lower().rstrip(".")
    if not clean or "%" in clean or clean in INTERNAL_HOST_EXACT:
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
        if _is_obfuscated_ip_literal(clean):
            return False
        return bool(_HOSTNAME_RE.match(clean))


def resolve_all_safe_ips(host: str, port: int = 443, allow_cloudflare: bool = True) -> list[str]:
    """
    Resolve ALL A and AAAA records for `host` once and validate EVERY returned IP.
    Rejects the ENTIRE host (returns []) if ANY record resolves to an internal/SSRF/IPv6-bypass IP
    to prevent dual-record / split-horizon DNS rebinding.
    """
    if not validate_public_host(host, allow_cloudflare=allow_cloudflare):
        return []
    clean = host.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(clean)
        if is_internal_or_reserved_ip(str(ip)):
            return []
        if not allow_cloudflare and is_cloudflare_ip(str(ip)):
            return []
        return [str(ip)]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(clean, int(port), socket.AF_UNSPEC, socket.SOCK_STREAM)
    except Exception:
        return []

    v4_list: list[str] = []
    v6_list: list[str] = []
    seen: set[str] = set()
    for fam, _st, _pr, _cn, sockaddr in infos:
        ip_str = sockaddr[0]
        if is_internal_or_reserved_ip(ip_str):
            return []  # Any internal record poisons the entire resolution!
        if not allow_cloudflare and is_cloudflare_ip(ip_str):
            continue
        if ip_str in seen:
            continue
        seen.add(ip_str)
        if fam == socket.AF_INET:
            v4_list.append(ip_str)
        elif fam == socket.AF_INET6:
            v6_list.append(ip_str)
    return v4_list + v6_list


def resolve_safe_ipv4(host: str, allow_cloudflare: bool = False) -> str | None:
    """Resolve hostname to a verified public IPv4 address; reject if ANY A or AAAA record is internal/SSRF."""
    all_ips = resolve_all_safe_ips(host, port=443, allow_cloudflare=allow_cloudflare)
    for ip_str in all_ips:
        try:
            if isinstance(ipaddress.ip_address(ip_str), ipaddress.IPv4Address):
                return ip_str
        except ValueError:
            continue
    return None


def validate_source_url(url: str) -> tuple[bool, str]:
    """Ensure source URL is strictly HTTPS, public (non-SSRF), free of control chars and embedded creds."""
    if not url or len(url) > 2048 or has_control_chars(url) or has_crlf_or_header_injection(url):
        return False, "invalid_or_control_chars"
    u = urllib.parse.urlsplit(url.strip())
    if u.scheme.lower() != "https":
        return False, "https_required"
    if u.username or u.password:
        return False, "embedded_credentials_forbidden"
    host = u.hostname or ""
    if not validate_public_host(host, allow_cloudflare=True):
        return False, "internal_or_invalid_host"
    try:
        infos = socket.getaddrinfo(host, u.port or 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for info in infos:
            if is_internal_or_reserved_ip(info[4][0]):
                return False, "ssrf_resolved_internal_ip"
    except Exception:
        pass
    return True, "ok"


class PinnedSafeHTTPSConnection(http.client.HTTPSConnection):
    """
    Anti-DNS-Rebinding HTTPSConnection:
      - Resolves & validates ALL A/AAAA records ONCE immediately before connect()
      - Connects TCP directly to the exact pinned public IP (eliminates TOCTOU DNS rebinding!)
      - Wraps TLS with strict cert & hostname verification against the original `self.host` SNI.
    """

    def connect(self):
        if self._tunnel_host:
            # Explicit proxy tunnel: validate tunnel target host before CONNECT
            if not validate_public_host(self._tunnel_host, allow_cloudflare=True):
                raise urllib.error.URLError(f"Blocked unsafe tunnel target: {mask_secrets(self._tunnel_host)}")
            super().connect()
            return

        safe_ips = resolve_all_safe_ips(self.host, self.port or 443, allow_cloudflare=True)
        if not safe_ips:
            raise urllib.error.URLError(f"Blocked SSRF or unresolvable host: {mask_secrets(self.host)}")

        last_err: Exception | None = None
        raw_sock = None
        for ip_lit in safe_ips:
            try:
                raw_sock = socket.create_connection((ip_lit, self.port or 443), self.timeout, self.source_address)
                break
            except Exception as e:
                last_err = e
        if raw_sock is None:
            raise last_err or OSError(f"Failed connecting to validated IPs for {self.host}")

        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except Exception:
                pass
            raise


class PinnedSafeHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib HTTPSHandler enforcing single-lookup pinned IP connections against DNS rebinding."""

    def __init__(self, context: ssl.SSLContext | None = None):
        super().__init__(context=context or build_strict_tls_context())

    def https_open(self, req):
        return self.do_open(PinnedSafeHTTPSConnection, req, context=self._context)


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    Hardened HTTP redirect handler:
      - Re-validates every hop against HTTPS-only & SSRF/IPv6 rules
      - Prevents redirect loops across visited URLs
      - Strips Authorization / Cookie / Proxy-Authorization headers on cross-host redirects
      - Caps total hops at 3.
    """

    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        ok, reason = validate_source_url(newurl)
        if not ok:
            raise urllib.error.URLError(f"Blocked unsafe redirect ({reason}): {mask_secrets(newurl)}")

        visited = getattr(req, "_safe_redirect_visited", None)
        if visited is None:
            visited = {req.full_url}
        if newurl in visited:
            raise urllib.error.URLError(f"Blocked redirect loop to: {mask_secrets(newurl)}")
        if len(visited) > self.max_redirections:
            raise urllib.error.URLError("Blocked excessive redirect chain (>3 hops)")

        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None

        # Strip sensitive headers when crossing origins
        old_host = (urllib.parse.urlsplit(req.full_url).hostname or "").lower()
        new_host = (urllib.parse.urlsplit(newurl).hostname or "").lower()
        if old_host != new_host:
            for hdr in ("Authorization", "Cookie", "Proxy-Authorization"):
                new_req.remove_header(hdr)
                new_req.unredirected_hdrs.pop(hdr, None)
                new_req.unredirected_hdrs.pop(hdr.capitalize(), None)

        new_visited = set(visited)
        new_visited.add(newurl)
        setattr(new_req, "_safe_redirect_visited", new_visited)
        return new_req


def build_strict_tls_context() -> ssl.SSLContext:
    """Return a strict TLS 1.2+ SSLContext with certificate & hostname verification enabled."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def compute_file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def extract_private_secrets(private_file_path: str) -> list[str]:
    """Extract sensitive tokens/UUIDs/passwords/private-keys from private_sources.local.json or env for leak auditing."""
    secrets: list[str] = []
    sources_data: list[dict] = []
    raw_env = os.environ.get("VPN_SUB_PRIVATE_SOURCES", "").strip()
    if raw_env:
        try:
            obj = json.loads(raw_env)
            if isinstance(obj, dict):
                sources_data.append(obj)
        except Exception:
            pass
    if private_file_path and os.path.isfile(private_file_path):
        try:
            with open(private_file_path, "r", encoding="utf-8") as f:
                obj = json.load(f)
            if isinstance(obj, dict):
                sources_data.append(obj)
        except Exception:
            pass

    for data in sources_data:
        for u in data.get("subscription_urls", []):
            if isinstance(u, str) and len(u) > 12:
                parts = urllib.parse.urlsplit(u)
                if parts.path and len(parts.path) > 8:
                    secrets.append(parts.path)
                if parts.query:
                    secrets.append(parts.query)
        for uri in data.get("direct_uris", []):
            if isinstance(uri, str) and "://" in uri:
                parts = urllib.parse.urlsplit(uri)
                if parts.username and len(parts.username) >= 8:
                    secrets.append(parts.username)
                if parts.password and len(parts.password) >= 6:
                    secrets.append(parts.password)
                qs = urllib.parse.parse_qs(parts.query)
                for qk in ("pbk", "obfs-password", "password", "auth", "token"):
                    val = (qs.get(qk, [""])[0] or "").strip()
                    if len(val) >= 8:
                        secrets.append(val)
    return sorted(set(secrets))


def audit_public_files_for_leaks(repo_dir: str, private_secrets: list[str] | None = None) -> list[str]:
    """
    Scan ALL public-repo files (metadata, reports, configs, AND published feeds/subscriptions)
    to guarantee zero private credentials, base64-encoded private secrets, PEM private keys,
    or API/GitHub tokens ever enter public outputs.
    """
    findings: list[str] = []
    secret_list = list(private_secrets or [])
    token_re = re.compile(
        r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
    )
    pem_key_re = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\"privateKey\"\s*:\s*\"[^\"]+\"")
    raw_cred_re = re.compile(r"(?i)(?:vless|trojan|hysteria2|hy2|ss)://(?!\*\*\*MASKED\*\*\*)[^@\s]+@")

    # 1. Public metadata/report files must NEVER contain raw proxy URIs, private keys, tokens, or private secrets
    non_uri_public_files = [
        "status.json",
        "report.md",
        "manifest.json",
        "sources.txt",
        os.path.join("config", "settings.json"),
    ]
    for rel in non_uri_public_files:
        fp = os.path.join(repo_dir, rel)
        if not os.path.isfile(fp):
            continue
        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
            body = f.read()
        if token_re.search(body):
            findings.append(f"token_leak_in:{rel}")
        if pem_key_re.search(body):
            findings.append(f"private_key_leak_in:{rel}")
        if raw_cred_re.search(body):
            findings.append(f"raw_proxy_uri_in_metadata:{rel}")
        for sec in secret_list:
            if sec and sec in body:
                findings.append(f"private_secret_leak_in:{rel}")

    # 2. Public subscription/feed files MUST NEVER contain ANY private-tier secret (raw OR base64-decoded!) or tokens/PEM keys
    sub_files: list[str] = [
        "sub.txt",
        "sub_base64.txt",
        "sub_auto.json",
        "sub_auto_x26.json",
    ]
    feeds_dir = os.path.join(repo_dir, "feeds")
    if os.path.isdir(feeds_dir):
        for fn in sorted(os.listdir(feeds_dir)):
            if fn.endswith((".txt", ".json", ".sha256")):
                sub_files.append(os.path.join("feeds", fn))

    for rel in sub_files:
        fp = os.path.join(repo_dir, rel)
        if not os.path.isfile(fp):
            continue
        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
            body = f.read()
        check_blobs = [body]
        # Also inspect base64-decoded body for _b64.txt / sub_base64.txt
        if rel.endswith(("_b64.txt", "sub_base64.txt")) and body.strip():
            try:
                raw_b64 = body.strip()
                dec = base64.b64decode(raw_b64 + "=" * (-len(raw_b64) % 4)).decode("utf-8", errors="ignore")
                check_blobs.append(dec)
            except Exception:
                pass
        for blob in check_blobs:
            if token_re.search(blob):
                findings.append(f"token_leak_in:{rel}")
                break
            if pem_key_re.search(blob):
                findings.append(f"private_key_leak_in:{rel}")
                break
            for sec in secret_list:
                if sec and sec in blob:
                    findings.append(f"private_secret_leak_in:{rel}")
                    break

    return sorted(set(findings))


class DomainRateLimiter:
    """Thread-safe per-domain request rate limiter."""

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
