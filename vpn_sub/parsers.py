"""
Canonical parsers, deduplicators, URI builders, and Xray JSON outbound generators
for all 7 supported protocols:
  1. VLESS TCP REALITY
  2. VLESS XTLS Vision
  3. VLESS WebSocket TLS
  4. VLESS XHTTP TLS / REALITY
  5. Hysteria2
  6. Trojan TLS
  7. Shadowsocks (AEAD & 2022 ciphers only)
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.parse
from typing import Any

from .models import ProtocolType, ServerNode
from .security import (
    has_control_chars,
    has_crlf_or_header_injection,
    is_blocked_trap_domain,
    validate_public_host,
)


ALLOWED_FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "randomized"}
ALLOWED_VISION_FLOWS = {"xtls-rprx-vision", "xtls-rprx-vision-udp443"}
ALLOWED_SS_METHODS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
}
INCOMPATIBLE_SS2022_PREFIX = "2022-blake3-"

COUNTRY_NAMES: dict[str, str] = {
    "AE": "UAE", "AL": "Albania", "AM": "Armenia", "AR": "Argentina", "AT": "Austria",
    "AU": "Australia", "BE": "Belgium", "BG": "Bulgaria", "BR": "Brazil", "BY": "Belarus",
    "CA": "Canada", "CH": "Switzerland", "CY": "Cyprus", "CZ": "Czechia", "DE": "Germany",
    "DK": "Denmark", "EE": "Estonia", "ES": "Spain", "EU": "Europe", "FI": "Finland",
    "FR": "France", "GB": "United Kingdom", "GE": "Georgia", "GR": "Greece", "HK": "Hong Kong",
    "HU": "Hungary", "IE": "Ireland", "IL": "Israel", "IN": "India", "IS": "Iceland",
    "IT": "Italy", "JP": "Japan", "KR": "South Korea", "KZ": "Kazakhstan", "LT": "Lithuania",
    "LU": "Luxembourg", "LV": "Latvia", "MD": "Moldova", "MX": "Mexico", "NL": "Netherlands",
    "NO": "Norway", "NZ": "New Zealand", "PL": "Poland", "PT": "Portugal", "QA": "Qatar",
    "RO": "Romania", "RS": "Serbia", "RU": "Russia", "SE": "Sweden", "SG": "Singapore",
    "SK": "Slovakia", "TR": "Turkey", "TW": "Taiwan", "UA": "Ukraine", "US": "USA",
}

COUNTRY_NAME_KEYWORDS: list[tuple[str, str]] = [
    ("netherlands", "NL"), ("нидерланд", "NL"), ("holland", "NL"), ("amsterdam", "NL"),
    ("germany", "DE"), ("герман", "DE"), ("frankfurt", "DE"), ("berlin", "DE"),
    ("estonia", "EE"), ("эстон", "EE"), ("tallinn", "EE"),
    ("switzerland", "CH"), ("швейцар", "CH"), ("zurich", "CH"),
    ("sweden", "SE"), ("швец", "SE"), ("stockholm", "SE"),
    ("poland", "PL"), ("польш", "PL"), ("warsaw", "PL"),
    ("finland", "FI"), ("финлянд", "FI"), ("helsinki", "FI"),
    ("turkey", "TR"), ("турц", "TR"), ("istanbul", "TR"),
    ("france", "FR"), ("франц", "FR"), ("paris", "FR"),
    ("norway", "NO"), ("норвег", "NO"), ("oslo", "NO"),
    ("united kingdom", "GB"), ("великобрит", "GB"), ("london", "GB"),
    ("latvia", "LV"), ("латв", "LV"), ("riga", "LV"),
    ("lithuania", "LT"), ("литв", "LT"),
    ("austria", "AT"), ("австр", "AT"), ("vienna", "AT"),
    ("czech", "CZ"), ("чех", "CZ"), ("prague", "CZ"),
    ("israel", "IL"), ("израил", "IL"),
    ("united arab emirates", "AE"), ("dubai", "AE"), ("оаэ", "AE"),
    ("italy", "IT"), ("итал", "IT"),
    ("spain", "ES"), ("испан", "ES"),
    ("canada", "CA"), ("канад", "CA"),
    ("united states", "US"), ("сша", "US"),
    ("singapore", "SG"), ("сингапур", "SG"),
    ("japan", "JP"), ("япон", "JP"),
    ("taiwan", "TW"), ("тайван", "TW"),
    ("russia", "RU"), ("росси", "RU"), ("moscow", "RU"), ("москв", "RU"),
]


def iso_to_flag(code: str) -> str:
    c = (code or "").upper()
    if len(c) != 2 or not c.isalpha():
        return "🇪🇺"
    return chr(0x1F1E6 + ord(c[0]) - ord("A")) + chr(0x1F1E6 + ord(c[1]) - ord("A"))


def flag_to_iso(flag: str) -> str:
    return "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in flag)


def country_name(iso: str) -> str:
    c = (iso or "EU").upper()
    return COUNTRY_NAMES.get(c, c if len(c) == 2 else "Europe")


def extract_remark_country_iso(raw_remark: str, allow_ru: bool = True) -> str:
    """Extract the country ISO claimed by a config remark (flag emoji or country keyword)."""
    flags = re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", raw_remark or "")
    if flags:
        isos = [flag_to_iso(f) for f in flags]
        specific = [c for c in isos if c not in ("RU", "EU")]
        if specific:
            return specific[0]
        if allow_ru and "RU" in isos:
            low = (raw_remark or "").lower()
            if "youtube" in low or "russia" in low or "росси" in low:
                return "RU"

    low = (raw_remark or "").lower()
    for kw, iso in COUNTRY_NAME_KEYWORDS:
        if iso == "RU" and not allow_ru:
            continue
        if kw in low:
            return iso
    return ""


def infer_country_iso(raw_remark: str, entry_cc: str = "", exit_cc: str = "", allow_ru_exit: bool = True) -> str:
    """
    Resolve country ISO code strictly preferring factual geolocation over untrusted remark labels:
      1. Verified tunnel exit GeoIP (`exit_cc`)
      2. Verified entry IP GeoIP (`entry_cc`, when non-RU/non-EU)
      3. Remark claim fallback (only before GeoIP or for RU-entry relay when exit GeoIP timed out)
    """
    ex = (exit_cc or "").upper()
    if len(ex) == 2 and ex.isalpha() and ex != "EU":
        if allow_ru_exit or ex != "RU":
            return ex

    ent = (entry_cc or "").upper()
    if len(ent) == 2 and ent.isalpha() and ent not in ("EU", "RU"):
        return ent

    remark_iso = extract_remark_country_iso(raw_remark, allow_ru=allow_ru_exit)
    if remark_iso:
        if remark_iso == "RU" and ent and ent != "RU":
            return ent
        return remark_iso

    if allow_ru_exit and ent == "RU" and ex == "RU":
        return "RU"
    return "EU"


def _make_server_id(protocol_family: str, host: str, port: int, cred: str, sni: str, extra: str = "") -> str:
    raw = f"{protocol_family}|{host.lower()}|{port}|{cred}|{sni.lower()}|{extra}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


def _is_insecure_flag(qs: dict[str, list[str]]) -> bool:
    for key in ("allowInsecure", "allowinsecure", "insecure"):
        val = (qs.get(key, [""])[0] or "").strip().lower()
        if val in ("1", "true", "yes"):
            return True
    return False


def _clean_fp(raw_fp: str) -> str:
    fp = (raw_fp or "chrome").strip().lower()
    return fp if fp in ALLOWED_FINGERPRINTS else "chrome"


def _clean_alpn(alpn_raw: str) -> list[str] | None:
    if not alpn_raw:
        return []
    if "[" in alpn_raw or '"' in alpn_raw or "'" in alpn_raw:
        return None  # Malformed JSON-like ALPN breaks Happ/Incy import
    items = [x.strip() for x in alpn_raw.split(",") if x.strip()]
    for it in items:
        if it not in ("h2", "http/1.1", "h3"):
            return None
    return items


def _parse_vless(line: str, source: str, source_tier: str, allow_cf: bool) -> ServerNode | None:
    u = urllib.parse.urlsplit(line)
    host = u.hostname or ""
    try:
        port = u.port or 443
    except ValueError:
        return None
    uuid = (u.username or "").strip()
    if not host or not (1 <= port <= 65535) or not uuid or len(uuid) < 8 or len(uuid) > 64:
        return None
    if has_control_chars(uuid) or has_crlf_or_header_injection(uuid) or has_crlf_or_header_injection(u.query):
        return None
    if not validate_public_host(host, allow_cloudflare=allow_cf):
        return None

    qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    getq = lambda k, d="": (qs.get(k, [d])[0] or d).strip()

    if _is_insecure_flag(qs):
        return None  # Security: never allow disabled TLS verification

    enc = getq("encryption", "none") or "none"
    if enc != "none":
        return None

    sec = getq("security", "none").lower()
    net = getq("type", "tcp").lower()
    if net == "raw":
        net = "tcp"
    flow = getq("flow", "")
    alpn_list = _clean_alpn(getq("alpn", ""))
    if alpn_list is None:
        return None

    sni = getq("sni", "") or getq("host", "") or host
    host_hdr = getq("host", "")
    if not allow_cf and (is_blocked_trap_domain(sni) or is_blocked_trap_domain(host_hdr)):
        return None
    if any(has_control_chars(v) or has_crlf_or_header_injection(v) for v in (sni, host_hdr)):
        return None

    fp = _clean_fp(getq("fp", "chrome"))
    pbk = getq("pbk", "")
    sid = getq("sid", "")
    spx = getq("spx", "")
    path = getq("path", "/") or "/"
    service_name = getq("serviceName", "")
    mode = getq("mode", "")
    if any(has_control_chars(v) or has_crlf_or_header_injection(v) for v in (pbk, sid, spx, path, service_name, mode)):
        return None

    # Reject garbage Telegram-spam host headers on tcp
    if net == "tcp" and ("telegram" in host_hdr.lower() or host_hdr.startswith("/")):
        host_hdr = ""

    if sec == "reality":
        if net not in ("tcp", "grpc", "xhttp"):
            return None
        if not pbk or len(pbk) < 30:
            return None
        try:
            raw_pbk = base64.urlsafe_b64decode(pbk + "=" * (-len(pbk) % 4))
            if len(raw_pbk) != 32:
                return None
        except Exception:
            return None
        if sid and (len(sid) > 16 or len(sid) % 2 != 0 or any(c not in "0123456789abcdefABCDEF" for c in sid)):
            return None
    elif sec == "tls":
        if net not in ("tcp", "ws", "xhttp", "grpc"):
            return None
        if net == "tcp" and flow not in ALLOWED_VISION_FLOWS:
            return None
    else:
        return None

    valid_flow = flow if (flow in ALLOWED_VISION_FLOWS and net == "tcp") else ""
    if net == "xhttp":
        proto_type = ProtocolType.VLESS_XHTTP_TLS
    elif net == "ws":
        proto_type = ProtocolType.VLESS_WS_TLS
    elif valid_flow:
        proto_type = ProtocolType.VLESS_XTLS
    else:
        proto_type = ProtocolType.VLESS_REALITY

    remark = urllib.parse.unquote(u.fragment).strip() if u.fragment else f"{host}:{port}"
    rem_cc = extract_remark_country_iso(remark)
    params: dict[str, Any] = {
        "uuid": uuid,
        "flow": valid_flow,
        "fp": fp,
        "pbk": pbk,
        "sid": sid,
        "spx": spx,
        "alpn": alpn_list,
        "path": path if net in ("ws", "xhttp") else "",
        "host_hdr": host_hdr if net in ("ws", "xhttp") else "",
        "serviceName": service_name if net == "grpc" else "",
        "mode": mode if (net == "grpc" and mode == "multi") or (net == "xhttp" and mode in ("auto", "packet-up", "stream-up", "stream-one")) else "",
    }
    sid_key = _make_server_id("vless", host, port, uuid, sni, f"{net}|{sec}|{params['path']}|{params['serviceName']}")
    return ServerNode(
        server_id=sid_key,
        protocol_type=proto_type,
        protocol_family="vless",
        host=host,
        port=int(port),
        transport=net,
        security=sec,
        sni=sni,
        raw_remark=remark,
        source=source,
        source_tier=source_tier,
        remark_cc=rem_cc,
        country_iso=infer_country_iso(remark),
        params=params,
    )


def _parse_hysteria2(line: str, source: str, source_tier: str, allow_cf: bool) -> ServerNode | None:
    u = urllib.parse.urlsplit(line)
    host = u.hostname or ""
    try:
        port = u.port or 443
    except ValueError:
        return None
    auth = urllib.parse.unquote(u.username or "")
    if u.password:
        auth = f"{auth}:{urllib.parse.unquote(u.password)}"
    if not host or not (1 <= port <= 65535) or not auth or len(auth) > 256:
        return None
    if has_control_chars(auth) or has_crlf_or_header_injection(auth) or has_crlf_or_header_injection(u.query):
        return None
    if not validate_public_host(host, allow_cloudflare=allow_cf):
        return None

    qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    getq = lambda k, d="": (qs.get(k, [d])[0] or d).strip()
    if _is_insecure_flag(qs):
        return None

    sni = getq("sni", "") or host
    if not allow_cf and is_blocked_trap_domain(sni):
        return None
    obfs = getq("obfs", "").lower()
    obfs_pw = getq("obfs-password", "")
    if any(has_control_chars(v) or has_crlf_or_header_injection(v) for v in (sni, obfs, obfs_pw)):
        return None
    if obfs and obfs != "salamander":
        return None
    if obfs == "salamander" and not obfs_pw:
        return None

    remark = urllib.parse.unquote(u.fragment).strip() if u.fragment else f"{host}:{port}"
    rem_cc = extract_remark_country_iso(remark)
    params = {
        "auth": auth,
        "obfs": obfs,
        "obfs_password": obfs_pw,
        "alpn": ["h3"],
    }
    sid_key = _make_server_id("hysteria2", host, port, auth, sni, obfs)
    return ServerNode(
        server_id=sid_key,
        protocol_type=ProtocolType.HYSTERIA2,
        protocol_family="hysteria2",
        host=host,
        port=int(port),
        transport="hysteria",
        security="tls",
        sni=sni,
        raw_remark=remark,
        source=source,
        source_tier=source_tier,
        remark_cc=rem_cc,
        country_iso=infer_country_iso(remark),
        params=params,
    )


def _parse_trojan(line: str, source: str, source_tier: str, allow_cf: bool) -> ServerNode | None:
    u = urllib.parse.urlsplit(line)
    host = u.hostname or ""
    try:
        port = u.port or 443
    except ValueError:
        return None
    password = urllib.parse.unquote(u.username or "").strip()
    if not host or not (1 <= port <= 65535) or not password or len(password) > 256:
        return None
    if has_control_chars(password) or has_crlf_or_header_injection(password) or has_crlf_or_header_injection(u.query):
        return None
    if not validate_public_host(host, allow_cloudflare=allow_cf):
        return None

    qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    getq = lambda k, d="": (qs.get(k, [d])[0] or d).strip()
    if _is_insecure_flag(qs):
        return None

    sec = getq("security", "tls").lower() or "tls"
    if sec != "tls":
        return None
    net = getq("type", "tcp").lower() or "tcp"
    if net == "raw":
        net = "tcp"
    if net not in ("tcp", "ws", "grpc", "xhttp"):
        return None

    alpn_list = _clean_alpn(getq("alpn", ""))
    if alpn_list is None:
        return None
    sni = getq("sni", "") or getq("peer", "") or getq("host", "") or host
    if not allow_cf and is_blocked_trap_domain(sni):
        return None
    tr_path = (getq("path", "/") or "/") if net in ("ws", "xhttp") else ""
    tr_host = getq("host", "") if net in ("ws", "xhttp") else ""
    tr_svc = getq("serviceName", "") if net == "grpc" else ""
    if any(has_control_chars(v) or has_crlf_or_header_injection(v) for v in (sni, tr_path, tr_host, tr_svc)):
        return None

    remark = urllib.parse.unquote(u.fragment).strip() if u.fragment else f"{host}:{port}"
    rem_cc = extract_remark_country_iso(remark)
    params = {
        "password": password,
        "fp": _clean_fp(getq("fp", "chrome")),
        "alpn": alpn_list,
        "path": tr_path,
        "host_hdr": tr_host,
        "serviceName": tr_svc,
    }
    sid_key = _make_server_id("trojan", host, port, password, sni, f"{net}|{params['path']}")
    return ServerNode(
        server_id=sid_key,
        protocol_type=ProtocolType.TROJAN_TLS,
        protocol_family="trojan",
        host=host,
        port=int(port),
        transport=net,
        security="tls",
        sni=sni,
        raw_remark=remark,
        source=source,
        source_tier=source_tier,
        remark_cc=rem_cc,
        country_iso=infer_country_iso(remark),
        params=params,
    )


def _b64_decode_str(s: str) -> str:
    padded = s.strip() + "=" * (-len(s.strip()) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")


def _parse_shadowsocks(line: str, source: str, source_tier: str, allow_cf: bool) -> ServerNode | None:
    raw = line[len("ss://"):].strip()
    remark = ""
    if "#" in raw:
        raw, frag = raw.split("#", 1)
        remark = urllib.parse.unquote(frag).strip()
    query_str = ""
    if "?" in raw:
        raw, query_str = raw.split("?", 1)
        # Reject unknown plugin transports that Happ/Incy Xray core cannot run natively
        qs = urllib.parse.parse_qs(query_str)
        if qs.get("plugin"):
            return None

    method = ""
    password = ""
    host = ""
    port = 0

    if "@" in raw:
        userinfo, hostport = raw.rsplit("@", 1)
        if ":" in userinfo and not re.fullmatch(r"[A-Za-z0-9+/=_-]+", userinfo):
            method, password = userinfo.split(":", 1)
            method = urllib.parse.unquote(method)
            password = urllib.parse.unquote(password)
        else:
            try:
                decoded = _b64_decode_str(userinfo)
                if ":" not in decoded:
                    return None
                method, password = decoded.split(":", 1)
            except Exception:
                if ":" not in userinfo:
                    return None
                method, password = userinfo.split(":", 1)
                method = urllib.parse.unquote(method)
                password = urllib.parse.unquote(password)
        parsed_hp = urllib.parse.urlsplit(f"ss://{hostport}")
        host = parsed_hp.hostname or ""
        try:
            port = parsed_hp.port or 0
        except ValueError:
            return None
    else:
        try:
            decoded = _b64_decode_str(raw)
        except Exception:
            return None
        if "@" not in decoded:
            return None
        userinfo, hostport = decoded.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
        parsed_hp = urllib.parse.urlsplit(f"ss://{hostport}")
        host = parsed_hp.hostname or ""
        try:
            port = parsed_hp.port or 0
        except ValueError:
            return None

    method = method.strip().lower()
    if method not in ALLOWED_SS_METHODS:
        return None  # Reject deprecated/insecure SS ciphers
    if not host or not (1 <= port <= 65535) or not password or len(password) > 256:
        return None
    if has_control_chars(password) or has_crlf_or_header_injection(password) or has_crlf_or_header_injection(query_str):
        return None
    if not validate_public_host(host, allow_cloudflare=allow_cf):
        return None

    if not remark:
        remark = f"{host}:{port}"
    rem_cc = extract_remark_country_iso(remark)
    sid_key = _make_server_id("shadowsocks", host, port, f"{method}:{password}", "")
    return ServerNode(
        server_id=sid_key,
        protocol_type=ProtocolType.SHADOWSOCKS,
        protocol_family="shadowsocks",
        host=host,
        port=int(port),
        transport="tcp",
        security="none",
        sni="",
        raw_remark=remark,
        source=source,
        source_tier=source_tier,
        remark_cc=rem_cc,
        country_iso=infer_country_iso(remark),
        params={"method": method, "password": password},
    )


def authorization_for_tier(source_tier: str) -> str:
    t = (source_tier or "public").strip().lower()
    if t == "private":
        return "owner_authorized"
    if t == "provider_authorized":
        return "provider_authorized"
    return "community_unverified_owner"


def parse_proxy_uri_with_reason(
    line: str,
    source: str = "unknown",
    source_tier: str = "public",
    allow_cloudflare: bool = False,
) -> tuple[ServerNode | None, str]:
    """
    Parse any supported proxy URI into a validated ServerNode and return (node, reason).
    On success returns (node, 'ok'). On failure returns (None, <single canonical reason code>)
    so accounting strictly preserves: raw_entries_processed == valid_parsed + sum(rejection_reasons).
    """
    text = (line or "").strip()
    if not text or text.startswith("#"):
        return None, "empty_or_comment"
    if len(text) > 4096:
        return None, "uri_too_long"
    if has_control_chars(text) or has_crlf_or_header_injection(text):
        return None, "control_or_crlf_chars"

    low = text.lower()
    if not low.startswith(("vless://", "hysteria2://", "hy2://", "trojan://", "ss://")):
        return None, "unsupported_scheme"

    try:
        if low.startswith("vless://"):
            node = _parse_vless(text, source, source_tier, allow_cloudflare)
        elif low.startswith(("hysteria2://", "hy2://")):
            node = _parse_hysteria2(text, source, source_tier, allow_cloudflare)
        elif low.startswith("trojan://"):
            node = _parse_trojan(text, source, source_tier, allow_cloudflare)
        else:
            node = _parse_shadowsocks(text, source, source_tier, allow_cloudflare)
    except Exception:
        return None, "malformed_uri_or_params"

    if node is not None:
        node.server_authorization = authorization_for_tier(source_tier)
        return node, "ok"

    # Classify exact primary rejection reason (1 config -> 1 reason)
    if any(k in low for k in ("allowinsecure=1", "allowinsecure=true", "allowinsecure=yes", "insecure=1", "insecure=true", "insecure=yes")):
        return None, "allow_insecure_tls"
    try:
        u = urllib.parse.urlsplit(text)
        host = u.hostname or ""
        if host and not validate_public_host(host, allow_cloudflare=True):
            return None, "ssrf_or_internal_host"
        if not allow_cloudflare and host and not validate_public_host(host, allow_cloudflare=False):
            return None, "cloudflare_or_trap_blocked"
        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        sni = (qs.get("sni", [""])[0] or qs.get("host", [""])[0] or "").strip()
        if not allow_cloudflare and sni and is_blocked_trap_domain(sni):
            return None, "cloudflare_or_trap_blocked"
    except Exception:
        pass
    if low.startswith("ss://"):
        try:
            raw_ss = text[5:].split("#", 1)[0].split("?", 1)[0]
            if "@" in raw_ss:
                ui = raw_ss.rsplit("@", 1)[0]
                dec_ui = ui if ":" in ui else _b64_decode_str(ui)
                if dec_ui.lower().startswith(INCOMPATIBLE_SS2022_PREFIX):
                    return None, "ss2022_incompatible_in_happ"
        except Exception:
            pass
        return None, "weak_or_unsupported_ss"
    if "security=reality" in low:
        return None, "invalid_reality_params"
    return None, "malformed_uri_or_params"


def parse_proxy_uri(
    line: str,
    source: str = "unknown",
    source_tier: str = "public",
    allow_cloudflare: bool = False,
) -> ServerNode | None:
    """Parse any supported proxy URI into a validated ServerNode, or return None if invalid/insecure."""
    node, _ = parse_proxy_uri_with_reason(
        line,
        source=source,
        source_tier=source_tier,
        allow_cloudflare=allow_cloudflare,
    )
    return node


def deduplicate_nodes(nodes: list[ServerNode]) -> tuple[list[ServerNode], int]:
    """
    Remove duplicate servers across both server_id and endpoint tuple
    (protocol_family, resolved_ip_or_host, port, transport, sni), preferring private > whitelist > public.
    """
    tier_rank = {"private": 0, "provider_authorized": 1, "whitelist": 2, "public": 3}
    ordered = sorted(nodes, key=lambda n: tier_rank.get(n.source_tier, 9))
    seen_ids: set[str] = set()
    seen_endpoints: set[tuple[str, str, int, str, str]] = set()
    unique: list[ServerNode] = []
    removed = 0
    for n in ordered:
        addr = n.resolved_ipv4 or n.host.lower()
        ep = (n.protocol_family, addr, n.port, n.transport, n.sni.lower())
        if n.server_id in seen_ids or ep in seen_endpoints:
            removed += 1
            continue
        seen_ids.add(n.server_id)
        seen_endpoints.add(ep)
        unique.append(n)
    return unique, removed


def build_clean_uri(node: ServerNode, label: str | None = None) -> str:
    """Serialize a ServerNode into a strictly canonical URI compatible with Happ & Incy."""
    addr = node.resolved_ipv4 or node.host
    frag = urllib.parse.quote(label or node.raw_remark or f"{addr}:{node.port}", safe="")
    p = node.params

    if node.protocol_family == "vless":
        q: list[tuple[str, str]] = [
            ("encryption", "none"),
            ("security", node.security),
            ("type", node.transport),
        ]
        if p.get("flow") and node.transport == "tcp":
            q.append(("flow", p["flow"]))
        if node.sni:
            q.append(("sni", node.sni))
        q.append(("fp", p.get("fp") or "chrome"))
        if node.security == "reality":
            q.append(("pbk", p["pbk"]))
            if p.get("sid"):
                q.append(("sid", p["sid"]))
            if p.get("spx"):
                q.append(("spx", p["spx"]))
        elif p.get("alpn"):
            q.append(("alpn", ",".join(p["alpn"])))
        if node.transport == "ws":
            q.append(("path", p.get("path") or "/"))
            if p.get("host_hdr"):
                q.append(("host", p["host_hdr"]))
        elif node.transport == "xhttp":
            q.append(("path", p.get("path") or "/"))
            if p.get("host_hdr"):
                q.append(("host", p["host_hdr"]))
            if p.get("mode"):
                q.append(("mode", p["mode"]))
        elif node.transport == "grpc":
            if p.get("serviceName"):
                q.append(("serviceName", p["serviceName"]))
            if p.get("mode") == "multi":
                q.append(("mode", "multi"))
        return f"vless://{p['uuid']}@{addr}:{node.port}?{urllib.parse.urlencode(q, safe='/,')}#{frag}"

    if node.protocol_family == "hysteria2":
        q = []
        if node.sni:
            q.append(("sni", node.sni))
        if p.get("obfs") == "salamander" and p.get("obfs_password"):
            q.append(("obfs", "salamander"))
            q.append(("obfs-password", p["obfs_password"]))
        auth_enc = urllib.parse.quote(p["auth"], safe="")
        qs_s = f"?{urllib.parse.urlencode(q)}" if q else ""
        return f"hysteria2://{auth_enc}@{addr}:{node.port}{qs_s}#{frag}"

    if node.protocol_family == "trojan":
        q = [("security", "tls"), ("type", node.transport)]
        if node.sni:
            q.append(("sni", node.sni))
        q.append(("fp", p.get("fp") or "chrome"))
        if p.get("alpn"):
            q.append(("alpn", ",".join(p["alpn"])))
        if node.transport in ("ws", "xhttp"):
            q.append(("path", p.get("path") or "/"))
            if p.get("host_hdr"):
                q.append(("host", p["host_hdr"]))
        elif node.transport == "grpc" and p.get("serviceName"):
            q.append(("serviceName", p["serviceName"]))
        pw_enc = urllib.parse.quote(p["password"], safe="")
        return f"trojan://{pw_enc}@{addr}:{node.port}?{urllib.parse.urlencode(q, safe='/,')}#{frag}"

    if node.protocol_family == "shadowsocks":
        userinfo_b64 = base64.urlsafe_b64encode(f"{p['method']}:{p['password']}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{userinfo_b64}@{addr}:{node.port}#{frag}"

    raise ValueError(f"Unsupported protocol family: {node.protocol_family}")


def build_xray_outbound(
    node: ServerNode,
    tag: str,
    flat_schema: bool = True,
    bind_interface: str | None = None,
    use_keepalive: bool = False,
) -> dict[str, Any]:
    """
    Build an Xray-core outbound JSON object for any of the 7 supported protocols.
    - flat_schema=True: Xray 26.12+ flat settings format
    - flat_schema=False: legacy Xray <=26.11 vnext/servers format
    Strictly enforces allowInsecure=False on all TLS outbounds.
    """
    addr = node.resolved_ipv4 or node.host
    p = node.params
    sockopt: dict[str, Any] = {}
    if bind_interface:
        sockopt["interface"] = bind_interface
    if use_keepalive:
        sockopt["tcpKeepAliveIdle"] = 300
        sockopt["tcpKeepAliveInterval"] = 60

    if node.protocol_family == "vless":
        if flat_schema:
            settings: dict[str, Any] = {
                "address": addr,
                "port": int(node.port),
                "id": p["uuid"],
                "encryption": "none",
            }
            if p.get("flow"):
                settings["flow"] = p["flow"]
        else:
            user: dict[str, Any] = {"id": p["uuid"], "encryption": "none"}
            if p.get("flow"):
                user["flow"] = p["flow"]
            settings = {"vnext": [{"address": addr, "port": int(node.port), "users": [user]}]}

        stream: dict[str, Any] = {"network": node.transport, "security": node.security}
        if node.security == "reality":
            rs: dict[str, Any] = {
                "serverName": node.sni,
                "fingerprint": p.get("fp") or "chrome",
                "publicKey": p["pbk"],
                "shortId": p.get("sid", ""),
            }
            if p.get("spx"):
                rs["spiderX"] = p["spx"]
            stream["realitySettings"] = rs
        else:
            ts: dict[str, Any] = {
                "serverName": node.sni,
                "fingerprint": p.get("fp") or "chrome",
                "allowInsecure": False,
            }
            if p.get("alpn"):
                ts["alpn"] = list(p["alpn"])
            stream["tlsSettings"] = ts

        if node.transport == "ws":
            ws: dict[str, Any] = {"path": p.get("path") or "/"}
            if p.get("host_hdr"):
                ws["host"] = p["host_hdr"]
            stream["wsSettings"] = ws
        elif node.transport == "xhttp":
            xs: dict[str, Any] = {"path": p.get("path") or "/"}
            if p.get("host_hdr"):
                xs["host"] = p["host_hdr"]
            if p.get("mode"):
                xs["mode"] = p["mode"]
            stream["xhttpSettings"] = xs
        elif node.transport == "grpc":
            gs: dict[str, Any] = {"serviceName": p.get("serviceName", "")}
            if p.get("mode") == "multi":
                gs["multiMode"] = True
            stream["grpcSettings"] = gs
        if sockopt:
            stream["sockopt"] = sockopt
        return {"tag": tag, "protocol": "vless", "settings": settings, "streamSettings": stream}

    if node.protocol_family == "hysteria2":
        stream = {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": {
                "serverName": node.sni,
                "alpn": ["h3"],
                "allowInsecure": False,
            },
            "hysteriaSettings": {
                "version": 2,
                "auth": p["auth"],
            },
        }
        if sockopt:
            stream["sockopt"] = sockopt
        return {
            "tag": tag,
            "protocol": "hysteria",
            "settings": {"version": 2, "address": addr, "port": int(node.port)},
            "streamSettings": stream,
        }

    if node.protocol_family == "trojan":
        if flat_schema:
            settings = {"address": addr, "port": int(node.port), "password": p["password"]}
        else:
            settings = {"servers": [{"address": addr, "port": int(node.port), "password": p["password"]}]}
        ts = {
            "serverName": node.sni,
            "fingerprint": p.get("fp") or "chrome",
            "allowInsecure": False,
        }
        if p.get("alpn"):
            ts["alpn"] = list(p["alpn"])
        stream = {"network": node.transport, "security": "tls", "tlsSettings": ts}
        if node.transport == "ws":
            ws = {"path": p.get("path") or "/"}
            if p.get("host_hdr"):
                ws["host"] = p["host_hdr"]
            stream["wsSettings"] = ws
        elif node.transport == "xhttp":
            xs = {"path": p.get("path") or "/"}
            if p.get("host_hdr"):
                xs["host"] = p["host_hdr"]
            stream["xhttpSettings"] = xs
        elif node.transport == "grpc":
            stream["grpcSettings"] = {"serviceName": p.get("serviceName", "")}
        if sockopt:
            stream["sockopt"] = sockopt
        return {"tag": tag, "protocol": "trojan", "settings": settings, "streamSettings": stream}

    if node.protocol_family == "shadowsocks":
        if flat_schema:
            settings = {
                "address": addr,
                "port": int(node.port),
                "method": p["method"],
                "password": p["password"],
            }
        else:
            settings = {
                "servers": [{
                    "address": addr,
                    "port": int(node.port),
                    "method": p["method"],
                    "password": p["password"],
                }]
            }
        outbound: dict[str, Any] = {"tag": tag, "protocol": "shadowsocks", "settings": settings}
        if sockopt:
            outbound["streamSettings"] = {"network": "tcp", "sockopt": sockopt}
        return outbound

    raise ValueError(f"Unsupported protocol family: {node.protocol_family}")
