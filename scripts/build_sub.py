#!/usr/bin/env python3
"""
Automated Happ VLESS whitelist-bypass ("antizaglushka") subscription builder.

- Fetches public whitelist-bypass VLESS lists from sources.txt
- Launches official Xray-core in batches and runs real end-to-end Proxy HTTPS HEAD checks
  (https://www.gstatic.com/generate_204)
- Filters strictly to fast working nodes (median HTTPS HEAD <= --max-ms, default 400 ms)
- Deduplicates by host:port so all selected nodes (default 8) are distinct servers
- Generates:
  1. sub_auto.json      — Happ JSON Array subscription (Xray <=26.11 vnext format) with
                          "Auto - Самый быстрый ⚡" ALWAYS first (real Xray burstObservatory + leastPing
                          balancer across all 8 nodes) + all 8 individual nodes below it
  2. sub_auto_x26.json  — Same Happ JSON Array subscription in Xray 26.12+ flat settings format
  3. sub.txt            — Universal Happ plain-text subscription (works on ALL Happ versions) with
                          "Auto - Самый быстрый ⚡" first + Happ proxy-head & lowestdelay headers + all 8 nodes
  4. sub_base64.txt     — Base64-encoded version of sub.txt node list
  5. status.json        — Detailed benchmark telemetry
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile


PROFILE_TITLE = "m3owmeres ⚡Антизаглушка"
AUTO_REMARK = "🇪🇺 Auto - Самый быстрый ⚡"
PINNED_XRAY_VERSION = "v26.12.22"
# No country priority (purely fastest HTTPS HEAD <= 400ms), except mandatory 1 USA server
PREFERRED_COUNTRIES: list[str] = []
REQUIRED_COUNTRIES: list[str] = ["US"]
EXCLUDED_COUNTRIES = {"RU"}
USA_FALLBACK_SOURCE = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt"
TIER2_REALITY_SOURCES = [
    ("igareck/BLACK_VLESS_RUS.txt", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt", 200),
    ("rjsxrd/bypass-1.txt", "https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-1.txt", 180),
    ("happ-tmn/reality.txt", "https://raw.githubusercontent.com/happ-tmn/happ-tmn-subscriptions/main/sub/reality.txt", 180),
]
MAX_SOURCE_BYTES = 5 * 1024 * 1024
GSTATIC_HOST = "www.gstatic.com"
GSTATIC_PATH = "/generate_204"
GSTATIC_URL = f"https://{GSTATIC_HOST}{GSTATIC_PATH}"
CF_HOST = "cp.cloudflare.com"
CF_PATH = "/generate_204"

COUNTRY_NAMES: dict[str, str] = {
    "AE": "UAE",
    "AL": "Albania",
    "AM": "Armenia",
    "AT": "Austria",
    "AU": "Australia",
    "BE": "Belgium",
    "BG": "Bulgaria",
    "BR": "Brazil",
    "BY": "Belarus",
    "CA": "Canada",
    "CH": "Switzerland",
    "CY": "Cyprus",
    "CZ": "Czechia",
    "DE": "Germany",
    "DK": "Denmark",
    "EE": "Estonia",
    "ES": "Spain",
    "EU": "Europe",
    "FI": "Finland",
    "FR": "France",
    "GB": "United Kingdom",
    "GE": "Georgia",
    "GR": "Greece",
    "HK": "Hong Kong",
    "HU": "Hungary",
    "IE": "Ireland",
    "IL": "Israel",
    "IN": "India",
    "IS": "Iceland",
    "IT": "Italy",
    "JP": "Japan",
    "KR": "South Korea",
    "KZ": "Kazakhstan",
    "LT": "Lithuania",
    "LU": "Luxembourg",
    "LV": "Latvia",
    "MD": "Moldova",
    "NL": "Netherlands",
    "NO": "Norway",
    "PL": "Poland",
    "PT": "Portugal",
    "RO": "Romania",
    "RS": "Serbia",
    "RU": "Russia",
    "SE": "Sweden",
    "SG": "Singapore",
    "SK": "Slovakia",
    "TR": "Turkey",
    "UA": "Ukraine",
    "US": "USA",
}


def iso_to_flag(code: str) -> str:
    code = code.upper()
    if len(code) != 2 or not code.isalpha():
        return "🌐"
    return chr(0x1F1E6 + ord(code[0]) - ord("A")) + chr(0x1F1E6 + ord(code[1]) - ord("A"))


def flag_to_iso(flag: str) -> str:
    return "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in flag)


COUNTRY_NAME_KEYWORDS: list[tuple[str, str]] = [
    ("netherlands", "NL"), ("нидерланд", "NL"), ("holland", "NL"), ("amsterdam", "NL"),
    ("germany", "DE"), ("герман", "DE"), ("frankfurt", "DE"), ("berlin", "DE"),
    ("estonia", "EE"), ("эстон", "EE"), ("tallinn", "EE"),
    ("switzerland", "CH"), ("швейцар", "CH"), ("zurich", "CH"),
    ("turkey", "TR"), ("турц", "TR"), ("istanbul", "TR"),
    ("finland", "FI"), ("финлянд", "FI"), ("helsinki", "FI"),
    ("poland", "PL"), ("польш", "PL"), ("warsaw", "PL"),
    ("france", "FR"), ("франц", "FR"), ("paris", "FR"),
    ("sweden", "SE"), ("швец", "SE"), ("stockholm", "SE"),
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
    ("bulgaria", "BG"), ("болгар", "BG"),
    ("romania", "RO"), ("румын", "RO"),
    ("canada", "CA"), ("канад", "CA"),
    ("united states", "US"), ("сша", "US"),
    ("singapore", "SG"), ("сингапур", "SG"),
    ("japan", "JP"), ("япон", "JP"),
    ("russia", "RU"), ("росси", "RU"),
]


def resolve_country(raw_name: str, host: str) -> tuple[str, str]:
    """Return (iso_code, '<flag_emoji> <CountryName>') so Happ renders the circular flag icon cleanly."""
    flags = re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", raw_name or "")
    chosen_iso: str | None = None
    if flags:
        isos = [flag_to_iso(fl) for fl in flags]
        # On relay/Anycast nodes listing e.g. '🇱🇻 🇷🇺', prefer the non-RU exit country flag
        non_ru = [c for c in isos if c != "RU"]
        chosen_iso = non_ru[0] if non_ru else isos[0]

    if not chosen_iso and raw_name:
        low = raw_name.lower()
        for kw, iso in COUNTRY_NAME_KEYWORDS:
            if kw in low:
                chosen_iso = iso
                break

    geo_country_name: str | None = None
    if not chosen_iso:
        try:
            ip_str = socket.gethostbyname(host)
            req = urllib.request.Request(
                f"http://ip-api.com/json/{ip_str}?fields=countryCode,country",
                headers={"User-Agent": "happ-wl-sub/2.0"},
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read(8192).decode("utf-8", errors="ignore"))
                if data.get("countryCode"):
                    chosen_iso = str(data["countryCode"]).upper()
                    geo_country_name = data.get("country")
        except Exception:
            pass

    if chosen_iso:
        name = COUNTRY_NAMES.get(chosen_iso) or geo_country_name or chosen_iso
        return chosen_iso, f"{iso_to_flag(chosen_iso)} {name}"
    return "EU", "🇪🇺 Europe"


def select_diverse_nodes(
    verified: list[dict],
    max_ms: float,
    limit: int,
    preferred_countries: list[str],
    excluded_countries: set[str],
    unique_countries: bool = True,
) -> list[dict]:
    """
    Pick up to `limit` verified servers strictly <= max_ms (excluding RU exits):
      Pass 1: fastest server per preferred country (NL, DE, EE, CH, TR, FI, PL)
      Pass 2: fastest server per any other distinct foreign country
      Pass 3 (only if unique_countries=False): fill remaining slots with duplicate countries
    Finally sort selected servers by median HTTPS HEAD ascending so proxy-1 is the fastest.
    """
    pool = [
        n for n in verified
        if n["https_head_med"] <= max_ms and n.get("country_iso") not in excluded_countries
    ]
    pool.sort(key=lambda x: (x["https_head_med"], x["https_head_min"]))

    selected: list[dict] = []
    used_ids: set[int] = set()
    used_countries: set[str] = set()

    # Pass 1: one fastest node per preferred country
    for iso in preferred_countries:
        if len(selected) >= limit:
            break
        for idx, n in enumerate(pool):
            if idx not in used_ids and n.get("country_iso") == iso:
                selected.append(n)
                used_ids.add(idx)
                used_countries.add(iso)
                break

    # Pass 2: one fastest node per other distinct foreign country
    for idx, n in enumerate(pool):
        if len(selected) >= limit:
            break
        iso = n.get("country_iso", "")
        if idx not in used_ids and iso not in used_countries:
            selected.append(n)
            used_ids.add(idx)
            used_countries.add(iso)

    if not unique_countries:
        # Pass 3a: fill remaining slots preferring PREFERRED_COUNTRIES
        pref_set = set(preferred_countries)
        for idx, n in enumerate(pool):
            if len(selected) >= limit:
                break
            if idx not in used_ids and n.get("country_iso") in pref_set:
                selected.append(n)
                used_ids.add(idx)

        # Pass 3b: fill any remaining slots with fastest remaining foreign servers
        for idx, n in enumerate(pool):
            if len(selected) >= limit:
                break
            if idx not in used_ids:
                selected.append(n)
                used_ids.add(idx)

    selected.sort(key=lambda x: (x["https_head_med"], x["https_head_min"]))
    return selected


def ensure_xray(explicit_path: str | None = None) -> str:
    if explicit_path and os.path.isfile(explicit_path):
        return os.path.abspath(explicit_path)

    system = platform.system().lower()
    exe_name = "xray.exe" if system == "windows" else "xray"

    local_bin = os.path.abspath(os.path.join("xray_bin", exe_name))
    if os.path.isfile(local_bin):
        return local_bin

    in_path = shutil.which(exe_name)
    if in_path:
        return in_path

    arch = platform.machine().lower()
    if system == "windows":
        asset_name = "Xray-windows-64.zip"
    elif system == "linux":
        asset_name = "Xray-linux-arm64-v8a.zip" if "arm" in arch or "aarch64" in arch else "Xray-linux-64.zip"
    elif system == "darwin":
        asset_name = "Xray-macos-arm64-v8a.zip" if "arm" in arch else "Xray-macos-64.zip"
    else:
        raise RuntimeError(f"Unsupported OS: {system}/{arch}")

    # Download pinned XTLS/Xray-core directly without hitting rate-limited api.github.com
    download_url = f"https://github.com/XTLS/Xray-core/releases/download/{PINNED_XRAY_VERSION}/{asset_name}"
    print(f"Downloading XTLS/Xray-core {PINNED_XRAY_VERSION} ({asset_name})...", flush=True)

    os.makedirs("xray_bin", exist_ok=True)
    zip_path = os.path.join("xray_bin", asset_name)
    headers = {"User-Agent": "happ-wl-sub/2.0"}
    gh_token = os.environ.get("GITHUB_TOKEN")
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    last_err = None
    for attempt in range(1, 4):
        try:
            req_dl = urllib.request.Request(download_url, headers=headers)
            with urllib.request.urlopen(req_dl, timeout=60) as r, open(zip_path, "wb") as out:
                shutil.copyfileobj(r, out)
            last_err = None
            break
        except Exception as e:
            last_err = e
            print(f"Xray download attempt {attempt}/3 failed: {e}", flush=True)
            time.sleep(2 * attempt)
    if last_err is not None:
        raise RuntimeError(f"Failed to download Xray-core after 3 attempts: {last_err}")

    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall("xray_bin")
    os.remove(zip_path)

    if system != "windows" and os.path.isfile(local_bin):
        os.chmod(local_bin, os.stat(local_bin).st_mode | stat.S_IEXEC)

    if not os.path.isfile(local_bin):
        raise RuntimeError(f"Extracted archive did not contain {local_bin}")
    return local_bin


def detect_xray_flat_vless(xray_exe: str) -> bool:
    """Xray 26.12+ removed settings.vnext in favor of flat settings."""
    try:
        out = subprocess.check_output([xray_exe, "version"], text=True, timeout=5)
        m = re.search(r"Xray\s+(\d+)\.(\d+)\.", out)
        if m:
            major, minor = int(m.group(1)), int(m.group(2))
            return (major > 26) or (major == 26 and minor >= 12)
    except Exception:
        pass
    return True


def fetch_text(url: str, timeout: int = 15) -> str:
    last_err = None
    raw = ""
    for attempt in range(1, 3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Happ/2.0"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read(MAX_SOURCE_BYTES).decode("utf-8", errors="ignore").strip()
            last_err = None
            break
        except Exception as e:
            last_err = e
            if attempt < 2:
                time.sleep(1.5)
    if last_err is not None:
        raise last_err
    if "://" not in raw:
        try:
            padded = raw + "=" * (-len(raw) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return raw


# Cloudflare IPv4 ranges and non-whitelist domain suffixes blocked on Russian mobile whitelists
BLOCKED_NON_WL_NETS = [
    ipaddress.ip_network(cidr)
    for cidr in (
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
BLOCKED_NON_WL_SUFFIXES = (
    ".pages.dev",
    ".workers.dev",
    ".trycloudflare.com",
    ".cloudflare.com",
    ".rkn",
    ".1tut1.click",
)
BLOCKED_NON_WL_EXACT = {"cloudflare.com", "www.cloudflare.com", "fuck.rkn"}
# Entry ASNs empirically observed as TSPU-dropped / non-whitelisted on RU mobile networks
BLOCKED_ENTRY_ASNS = {"AS216246", "AS29182"}


def is_valid_public_host(host: str) -> bool:
    if not host:
        return False
    low = host.lower().strip("[]")
    if low in ("localhost", "example.com", "0.0.0.0") or low in BLOCKED_NON_WL_EXACT:
        return False
    if any(low.endswith(sfx) for sfx in BLOCKED_NON_WL_SUFFIXES):
        return False
    try:
        ip = ipaddress.ip_address(low)
        if not ip.is_global:
            return False
        if isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in BLOCKED_NON_WL_NETS):
            return False
        return True
    except ValueError:
        return "." in low


def is_blocked_sni(sni: str) -> bool:
    low = (sni or "").lower().strip()
    if not low:
        return False
    return low in BLOCKED_NON_WL_EXACT or any(low.endswith(sfx) for sfx in BLOCKED_NON_WL_SUFFIXES)


def resolve_ipv4(host: str) -> str | None:
    """Resolve hostname to a global IPv4 address so Happ never hits TSPU/whitelist DNS blocking."""
    h = host.strip("[]")
    try:
        ip = ipaddress.ip_address(h)
        return str(ip) if (isinstance(ip, ipaddress.IPv4Address) and ip.is_global) else None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, 443, socket.AF_INET, socket.SOCK_STREAM)
        for info in infos:
            ip_str = info[4][0]
            ip = ipaddress.ip_address(ip_str)
            if ip.is_global and not any(ip in net for net in BLOCKED_NON_WL_NETS):
                return ip_str
    except Exception:
        pass
    return None


def rewrite_vless_host_clean(base_uri: str, ipv4: str) -> str:
    """Replace domain host with pre-resolved IPv4 (preserving SNI/Host) and strip broken fragment/noises params."""
    u = urllib.parse.urlsplit(base_uri)
    userinfo = u.username or ""
    if u.password:
        userinfo = f"{userinfo}:{u.password}"
    port = u.port or 443
    netloc = f"{userinfo}@{ipv4}:{port}" if userinfo else f"{ipv4}:{port}"

    qs_pairs = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
    # Strip fragment/noises: on Happ iOS 6.5+ fragment breaks xtls-rprx-vision and triples gRPC latency
    filtered = [(k, v) for k, v in qs_pairs if k.lower() not in ("fragment", "noises")]
    new_query = urllib.parse.urlencode(filtered, safe=",-/:")
    return urllib.parse.urlunsplit((u.scheme, netloc, u.path, new_query, ""))


def batch_lookup_entry_ip_info(ips: list[str]) -> dict[str, tuple[str, str]]:
    """
    Query ip-api.com batch endpoint (1 HTTP call for up to 100 IPs) to get (countryCode, asn_code).
    Returns {} gracefully if ip-api.com is temporarily unreachable.
    """
    unique_ips = sorted(set(ips))
    result: dict[str, tuple[str, str]] = {}
    for i in range(0, len(unique_ips), 90):
        chunk = unique_ips[i : i + 90]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode,as",
                data=json.dumps(chunk).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "happ-wl-sub/2.0"},
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                rows = json.loads(resp.read(131072).decode("utf-8", errors="ignore"))
                for row in rows:
                    q = row.get("query")
                    cc = str(row.get("countryCode") or "").upper()
                    asn = str(row.get("as") or "").split(" ", 1)[0].upper()
                    if q:
                        result[q] = (cc, asn)
        except Exception:
            break
    return result


def build_vless_outbound_from_parts(
    parts: dict,
    tag: str,
    flat_vless: bool,
    use_anti_tspu_sockopt: bool = False,
    override_address: str | None = None,
) -> dict:
    addr = override_address or parts["host"]
    if flat_vless:
        settings_obj: dict = {
            "address": addr,
            "port": int(parts["port"]),
            "id": parts["uuid"],
            "encryption": "none",
        }
        if parts["valid_flow"]:
            settings_obj["flow"] = parts["valid_flow"]
    else:
        user_obj: dict = {"id": parts["uuid"], "encryption": "none"}
        if parts["valid_flow"]:
            user_obj["flow"] = parts["valid_flow"]
        settings_obj = {
            "vnext": [
                {
                    "address": addr,
                    "port": int(parts["port"]),
                    "users": [user_obj],
                }
            ]
        }

    stream = json.loads(json.dumps(parts["stream"]))
    if use_anti_tspu_sockopt:
        stream["sockopt"] = {
            "tcpKeepAliveIdle": 300,
            "tcpKeepAliveInterval": 60,
        }

    return {
        "tag": tag,
        "protocol": "vless",
        "settings": settings_obj,
        "streamSettings": stream,
    }


def parse_vless(line: str, flat_vless: bool = True, require_wl_tag: bool = False) -> dict | None:
    line = line.strip()
    if not line.startswith("vless://"):
        return None
    try:
        u = urllib.parse.urlsplit(line)
        host = u.hostname
        port = u.port or 443
        uuid = u.username
        if not host or not uuid or len(uuid) < 8:
            return None
        if not is_valid_public_host(host):
            return None

        name = urllib.parse.unquote(u.fragment).strip() if u.fragment else f"{host}:{port}"
        if require_wl_tag:
            low_name = name.lower()
            if not any(tag in low_name for tag in ("[wl", "[*cidr]", "wl/", "whitelist", "white")):
                return None

        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        getq = lambda k, d="": qs.get(k, [d])[0]

        sec = (getq("security", "none") or "none").lower()
        net = (getq("type", "tcp") or "tcp").lower()
        flow = getq("flow", "")
        alpn_raw = getq("alpn", "")

        # Reject malformed upstream URIs (e.g. alpn=["http/1.1"] with JSON brackets) that break Happ URI import
        if "[" in alpn_raw or '"' in alpn_raw:
            return None

        # Russia TSPU / mobile whitelist resilience:
        # Allow VLESS Reality (tcp/raw/grpc/xhttp) OR VLESS TLS (xhttp/grpc, or tcp/raw with xtls-rprx-vision).
        # Reject plain TLS+WebSocket (ws/httpupgrade) which passes from US CI runners but is widely blocked in RU.
        if sec == "reality":
            if net not in ("tcp", "raw", "grpc", "xhttp"):
                return None
        elif sec == "tls":
            if net in ("xhttp", "grpc"):
                pass
            elif net in ("tcp", "raw") and flow in ("xtls-rprx-vision", "xtls-rprx-vision-udp443"):
                pass
            else:
                return None
        else:
            return None

        enc = getq("encryption", "none") or "none"
        if enc != "none":
            return None

        sni = getq("sni", "") or getq("host", "") or host
        if is_blocked_sni(sni) or is_blocked_sni(getq("host", "")):
            return None
        fp = getq("fp", "chrome") or "chrome"
        pbk = getq("pbk", "")
        sid = getq("sid", "")
        spx = getq("spx", "")
        path = getq("path", "/")
        host_hdr = getq("host", "")
        service_name = getq("serviceName", "")
        mode = getq("mode", "")

        if sec == "reality":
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

        valid_flow = flow if (flow in ("xtls-rprx-vision", "xtls-rprx-vision-udp443") and net in ("tcp", "raw")) else ""

        stream: dict = {"network": net, "security": sec}
        if sec == "reality":
            rs = {
                "serverName": sni,
                "fingerprint": fp,
                "publicKey": pbk,
                "shortId": sid,
            }
            if spx:
                rs["spiderX"] = spx
            stream["realitySettings"] = rs
        elif sec == "tls":
            ts: dict = {
                "serverName": sni,
                "fingerprint": fp,
            }
            if alpn_raw:
                cleaned_alpn = alpn_raw.strip("[]")
                alpn_list = [x.strip().strip("\"'") for x in cleaned_alpn.split(",") if x.strip().strip("\"'")]
                if alpn_list:
                    ts["alpn"] = alpn_list
            stream["tlsSettings"] = ts

        if net == "ws":
            ws = {"path": path or "/"}
            if host_hdr:
                ws["host"] = host_hdr
            stream["wsSettings"] = ws
        elif net == "grpc":
            gs: dict = {"serviceName": service_name}
            if mode == "multi":
                gs["multiMode"] = True
            stream["grpcSettings"] = gs
        elif net == "xhttp":
            xs = {"path": path or "/"}
            if host_hdr:
                xs["host"] = host_hdr
            if mode in ("auto", "packet-up", "stream-up", "stream-one"):
                xs["mode"] = mode
            stream["xhttpSettings"] = xs
        elif net == "httpupgrade":
            hs = {"path": path or "/"}
            if host_hdr:
                hs["host"] = host_hdr
            stream["httpupgradeSettings"] = hs

        parts = {
            "host": host,
            "port": int(port),
            "uuid": uuid,
            "valid_flow": valid_flow,
            "stream": stream,
        }
        outbound = build_vless_outbound_from_parts(parts, "tmp", flat_vless=flat_vless)
        return {
            "raw": line,
            "base_uri": line.split("#", 1)[0],
            "host": host,
            "port": int(port),
            "security": sec,
            "sni": sni,
            "type": net,
            "name": name,
            "parts": parts,
            "outbound": outbound,
        }
    except Exception:
        return None


def proxy_head_https_keepalive(proxy_port: int, target_host: str = GSTATIC_HOST, target_path: str = GSTATIC_PATH, timeout: float = 3.5, samples: int = 3):
    """
    Open one real HTTPS tunnel via Xray proxy, verify warmup HEAD 204 (cold_ms),
    then measure `samples` keep-alive HTTPS HEAD requests over the established tunnel (1 RTT each).
    This works accurately even from distant GitHub Actions US runners where cold 3-RTT handshake
    adds ~300ms of transatlantic overhead to Russian whitelist relays.
    """
    conn = None
    try:
        ctx = ssl.create_default_context()
        t_cold = time.perf_counter()
        conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=timeout, context=ctx)
        conn.set_tunnel(target_host, 443)
        conn.request("HEAD", target_path, headers={"Host": target_host, "Connection": "keep-alive", "User-Agent": "Happ/2.0"})
        resp = conn.getresponse()
        resp.read()
        cold_ms = round((time.perf_counter() - t_cold) * 1000.0, 1)
        if resp.status not in (200, 204):
            return None, []

        times = []
        for i in range(samples):
            t0 = time.perf_counter()
            conn_hdr = "close" if i == samples - 1 else "keep-alive"
            try:
                conn.request("HEAD", target_path, headers={"Host": target_host, "Connection": conn_hdr, "User-Agent": "Happ/2.0"})
                r = conn.getresponse()
                r.read()
                dt = round((time.perf_counter() - t0) * 1000.0, 1)
                if r.status not in (200, 204):
                    break
                times.append(dt)
            except Exception:
                # Server/target closed keep-alive socket; fall back to a fresh HTTPS HEAD probe
                dt_fb, _ = proxy_head_https(proxy_port, target_host, target_path, timeout=timeout)
                if dt_fb is None:
                    break
                times.append(dt_fb)
                break
        return cold_ms, times
    except Exception:
        return None, []
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def proxy_head_https(proxy_port: int, target_host: str = GSTATIC_HOST, target_path: str = GSTATIC_PATH, timeout: float = 3.0):
    t0 = time.perf_counter()
    conn = None
    try:
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=timeout, context=ctx)
        conn.set_tunnel(target_host, 443)
        conn.request("HEAD", target_path, headers={"Host": target_host, "Connection": "close", "User-Agent": "Happ/2.0"})
        resp = conn.getresponse()
        resp.read()
        dt = (time.perf_counter() - t0) * 1000.0
        if resp.status in (200, 204):
            return round(dt, 1), resp.status
        return None, resp.status
    except Exception:
        return None, None
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def proxy_head_http(proxy_port: int, target_host: str = CF_HOST, target_path: str = CF_PATH, timeout: float = 2.0):
    t0 = time.perf_counter()
    conn = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=timeout)
        conn.request("HEAD", f"http://{target_host}{target_path}", headers={"Host": target_host, "Connection": "close", "User-Agent": "Happ/2.0"})
        resp = conn.getresponse()
        resp.read()
        dt = (time.perf_counter() - t0) * 1000.0
        if resp.status in (200, 204):
            return round(dt, 1), resp.status
        return None, resp.status
    except Exception:
        return None, None
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def build_xray_bench_config(nodes: list[dict], base_port: int) -> dict:
    inbounds, outbounds, rules = [], [], []
    for idx, node in enumerate(nodes):
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        out = json.loads(json.dumps(node["outbound"]))
        out["tag"] = out_tag
        inbounds.append({"tag": in_tag, "listen": "127.0.0.1", "port": base_port + idx, "protocol": "http"})
        outbounds.append(out)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})
    return {"log": {"loglevel": "none"}, "inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules}}


def run_xray_screen_batch(xray_exe: str, nodes: list[dict], base_port: int = 24000, timeout: float = 3.0, depth: int = 0) -> list[dict]:
    if not nodes:
        return []

    cfg = build_xray_bench_config(nodes, base_port)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(cfg, tf)
        cfg_path = tf.name
    log_path = cfg_path + ".log"

    proc = None
    log_fh = None
    try:
        # Redirect Xray output to a temp file (never a PIPE) to prevent 64KB pipe buffer deadlocks on Linux
        log_fh = open(log_path, "wb")
        proc = subprocess.Popen([xray_exe, "run", "-c", cfg_path], stdout=log_fh, stderr=subprocess.STDOUT)
        started = False
        for _ in range(35):
            if proc.poll() is not None:
                log_fh.close()
                log_fh = None
                try:
                    with open(log_path, "r", encoding="utf-8", errors="ignore") as lf:
                        out_err = lf.read()
                except Exception:
                    out_err = ""
                m = re.search(r"tag out_(\d+)", out_err)
                if m and depth < 20:
                    bad_idx = int(m.group(1))
                    cleaned = [n for i, n in enumerate(nodes) if i != bad_idx]
                    return run_xray_screen_batch(xray_exe, cleaned, base_port=base_port, timeout=timeout, depth=depth + 1)
                if len(nodes) > 1:
                    mid = len(nodes) // 2
                    return (
                        run_xray_screen_batch(xray_exe, nodes[:mid], base_port=base_port, timeout=timeout, depth=depth + 1)
                        + run_xray_screen_batch(xray_exe, nodes[mid:], base_port=base_port, timeout=timeout, depth=depth + 1)
                    )
                return []
            try:
                s = socket.create_connection(("127.0.0.1", base_port), timeout=0.15)
                s.close()
                started = True
                break
            except Exception:
                time.sleep(0.08)

        if not started:
            return []

        working = []
        with ThreadPoolExecutor(max_workers=min(len(nodes), 60)) as ex:
            fut_map = {
                ex.submit(proxy_head_https, base_port + idx, GSTATIC_HOST, GSTATIC_PATH, timeout): node
                for idx, node in enumerate(nodes)
            }
            for f in as_completed(fut_map):
                node = fut_map[f]
                dt, _ = f.result()
                if dt is not None:
                    nc = dict(node)
                    nc["screen_https_ms"] = dt
                    working.append(nc)
        return working
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        if log_fh:
            try:
                log_fh.close()
            except Exception:
                pass
        for pth in (cfg_path, log_path):
            try:
                os.remove(pth)
            except Exception:
                pass


def benchmark_sequential(xray_exe: str, nodes: list[dict], base_port: int = 25000, max_probe_ms: float = 1200.0) -> list[dict]:
    if not nodes:
        return []
    cfg = build_xray_bench_config(nodes, base_port)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(cfg, tf)
        cfg_path = tf.name

    proc = None
    try:
        # DEVNULL avoids Linux 64KB PIPE deadlock completely
        proc = subprocess.Popen([xray_exe, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started = False
        for _ in range(35):
            if proc.poll() is not None:
                return []
            try:
                s = socket.create_connection(("127.0.0.1", base_port), timeout=0.15)
                s.close()
                started = True
                break
            except Exception:
                time.sleep(0.08)
        if not started:
            return []

        probe_timeout = max(max_probe_ms / 1000.0, 2.5)
        use_keepalive = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
        verified = []
        for idx, node in enumerate(nodes):
            p = base_port + idx
            if use_keepalive:
                # On US/EU GitHub Actions runners, measure 1-RTT keep-alive HTTPS HEAD after cold warmup
                # so Russian whitelist relays aren't penalized by 3x transatlantic handshake overhead.
                cold_ms, ka_times = proxy_head_https_keepalive(p, GSTATIC_HOST, GSTATIC_PATH, timeout=probe_timeout, samples=3)
                if cold_ms is None or len(ka_times) < 2:
                    continue
                ka_times.sort()
                med = ka_times[1] if len(ka_times) == 3 else round((ka_times[0] + ka_times[1]) / 2.0, 1)
                min_ms = ka_times[0]
                ok_str = f"{len(ka_times)}/3 (ka, cold={cold_ms}ms)"
            else:
                # Local run (e.g. from Russia): measure full cold HTTPS HEAD directly
                https_times = []
                dt1, _ = proxy_head_https(p, GSTATIC_HOST, GSTATIC_PATH, timeout=probe_timeout)
                if dt1 is None:
                    continue
                https_times.append(dt1)
                for _ in range(2):
                    dt, _ = proxy_head_https(p, GSTATIC_HOST, GSTATIC_PATH, timeout=probe_timeout)
                    if dt is not None:
                        https_times.append(dt)
                if len(https_times) < 2:
                    continue
                https_times.sort()
                med = https_times[1] if len(https_times) == 3 else round((https_times[0] + https_times[1]) / 2.0, 1)
                min_ms = https_times[0]
                cold_ms = med
                ok_str = f"{len(https_times)}/3"

            item = {k: v for k, v in node.items() if k != "outbound"}
            item["https_head_med"] = med
            item["https_head_min"] = min_ms
            item["https_cold_ms"] = cold_ms
            item["http_head_min"] = None
            item["https_ok"] = ok_str
            verified.append(item)

        verified.sort(key=lambda x: (x["https_head_med"], x["https_head_min"]))
        return verified
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        try:
            os.remove(cfg_path)
        except Exception:
            pass


def build_happ_json_inbounds() -> list[dict]:
    """Explicit socks + http inbounds for cross-platform Happ compatibility (iOS, Android, Desktop)."""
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


def build_happ_json_dns() -> dict:
    """Anti-TSPU DNS config: local/Yandex DoH for local domains + Google/Cloudflare via tunnel."""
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


def build_anti_tspu_fragment_outbound() -> dict:
    """Empirically verified low-latency anti-TSPU fragment dialer outbound (safe on Happ iOS 6.5+ / Xray 26)."""
    return {
        "tag": "fragment",
        "protocol": "freedom",
        "settings": {
            "fragment": {
                "packets": "1-3",
                "length": "50-100",
                "interval": "1-5",
            },
        },
    }


def build_auto_fastest_config(selected: list[dict], flat_vless: bool) -> dict:
    """
    Build the '🇪🇺 Auto - Самый быстрый ⚡' Xray JSON config:
    Uses burstObservatory + leastPing balancer across all selected nodes,
    with pre-resolved IPv4 addresses + tcpKeepAlive (no fragment so Vision/gRPC stay fast and stable).
    """
    outbounds = []
    for idx, node in enumerate(selected, 1):
        outbounds.append(
            build_vless_outbound_from_parts(
                node["parts"],
                f"proxy-{idx}",
                flat_vless=flat_vless,
                use_anti_tspu_sockopt=True,
                override_address=node.get("resolved_ipv4"),
            )
        )
    outbounds.append({"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}})

    return {
        "remarks": AUTO_REMARK,
        "log": {"loglevel": "warning"},
        "dns": build_happ_json_dns(),
        "inbounds": build_happ_json_inbounds(),
        "outbounds": outbounds,
        "burstObservatory": {
            "subjectSelector": ["proxy-"],
            "pingConfig": {
                "destination": GSTATIC_URL,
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


def build_single_node_config(node: dict, label: str, flat_vless: bool) -> dict:
    outbound = build_vless_outbound_from_parts(
        node["parts"],
        "proxy",
        flat_vless=flat_vless,
        use_anti_tspu_sockopt=True,
        override_address=node.get("resolved_ipv4"),
    )
    return {
        "remarks": label,
        "log": {"loglevel": "warning"},
        "dns": build_happ_json_dns(),
        "inbounds": build_happ_json_inbounds(),
        "outbounds": [
            outbound,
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


def build_happ_json_subscription(selected: list[dict], labels: list[str], flat_vless: bool) -> list[dict]:
    configs = [build_auto_fastest_config(selected, flat_vless=flat_vless)]
    for node, label in zip(selected, labels):
        configs.append(build_single_node_config(node, label, flat_vless=flat_vless))
    return configs


def rename_vless_uri(base_uri: str, label: str, description: str | None = None) -> str:
    frag = urllib.parse.quote(label, safe="")
    if description:
        desc_b64 = base64.b64encode(description.encode("utf-8")).decode("ascii")
        frag = f"{frag}?serverDescription={urllib.parse.quote(desc_b64, safe='')}"
    return f"{base_uri}#{frag}"


def load_sources(path: str) -> list[str]:
    urls = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def fill_from_ru_checked_reality(
    xray_exe: str,
    flat_vless: bool,
    max_ms: float,
    existing_selected: list[dict],
    limit: int,
    required_countries: list[str],
    excluded_countries: set[str],
) -> list[dict]:
    """
    Supplement pure WL relays using igareck's Russia-checked BLACK_VLESS_RUS.txt (strictly VLESS Reality,
    <= max_ms, unique countries, pre-resolved IPv4) to guarantee:
      1) every country in `required_countries` (e.g. USA) is present, and
      2) up to `limit` (8) fast unique-country servers <= max_ms are always available.
    """
    used_countries = {n.get("country_iso") for n in existing_selected}
    need_required = [c for c in required_countries if c not in used_countries]
    if len(existing_selected) >= limit and not need_required:
        return existing_selected

    print(
        f"Filling up to {limit} unique countries (need_required={need_required}) from Tier-2 Reality sources...",
        flush=True,
    )
    nodes: list[dict] = []
    seen_u: set[str] = set()
    for src_label, src_url, cap in TIER2_REALITY_SOURCES:
        try:
            text = fetch_text(src_url, timeout=15)
            added_src = 0
            for line in text.splitlines():
                if added_src >= cap:
                    break
                parsed = parse_vless(line, flat_vless=flat_vless, require_wl_tag=False)
                if not parsed or parsed["security"] != "reality" or parsed["base_uri"] in seen_u:
                    continue
                seen_u.add(parsed["base_uri"])
                parsed["source"] = src_label
                nodes.append(parsed)
                added_src += 1
            print(f"  [TIER2] {src_label}: +{added_src} Reality", flush=True)
        except Exception as e:
            print(f"  [TIER2] {src_label}: ERROR ({e})", flush=True)

    if not nodes:
        return existing_selected

    working: list[dict] = []
    for bi, i in enumerate(range(0, len(nodes), 60)):
        working.extend(run_xray_screen_batch(xray_exe, nodes[i : i + 60], base_port=24500 + (bi % 5) * 100, timeout=3.2))
    working.sort(key=lambda x: x["screen_https_ms"])

    # Pre-resolve IPv4 + batch GeoIP for Stage-1 Tier-2 winners (dedupe by resolved IPv4:port!)
    w_resolved: list[dict] = []
    w_ips: list[str] = []
    seen_w_ip_port: set[tuple[str, int]] = {(n.get("resolved_ipv4", ""), n["port"]) for n in existing_selected}
    for w in working[:120]:
        ipv4 = resolve_ipv4(w["host"])
        if not ipv4:
            continue
        ip_port = (ipv4, w["port"])
        if ip_port in seen_w_ip_port:
            continue
        seen_w_ip_port.add(ip_port)
        w["resolved_ipv4"] = ipv4
        w_ips.append(ipv4)
        w_resolved.append(w)

    geo_map = batch_lookup_entry_ip_info(w_ips)

    # Pick up to 2 fastest candidates per non-RU country (required countries first), cap 36
    cands: list[dict] = []
    cc_counts: dict[str, int] = {}
    req_set = set(need_required)
    for w in w_resolved:
        # Prefer flag/keyword in name first; fall back to batch GeoIP country code
        flags = re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", w["name"] or "")
        iso = ""
        if flags:
            isos = [flag_to_iso(fl) for fl in flags]
            non_ru = [c for c in isos if c != "RU"]
            iso = non_ru[0] if non_ru else isos[0]
        if not iso and w["name"]:
            low = w["name"].lower()
            for kw, code in COUNTRY_NAME_KEYWORDS:
                if kw in low:
                    iso = code
                    break
        if not iso:
            geo_cc, _ = geo_map.get(w["resolved_ipv4"], ("", ""))
            iso = geo_cc
        if iso and iso in COUNTRY_NAMES:
            w["country_iso"] = iso
            w["display_label"] = f"{iso_to_flag(iso)} {COUNTRY_NAMES[iso]}"
        elif iso and len(iso) == 2:
            w["country_iso"] = iso
            w["display_label"] = f"{iso_to_flag(iso)} {iso}"
        else:
            w["country_iso"] = "EU"
            w["display_label"] = "🇪🇺 Europe"

    for req_only in (True, False):
        for w in w_resolved:
            if len(cands) >= 36:
                break
            iso = w.get("country_iso", "")
            if iso in excluded_countries or iso in used_countries:
                continue
            if req_only and iso not in req_set:
                continue
            if cc_counts.get(iso, 0) >= 2:
                continue
            cc_counts[iso] = cc_counts.get(iso, 0) + 1
            cands.append(w)

    verified = benchmark_sequential(xray_exe, cands, base_port=25200, max_probe_ms=max(max_ms * 2.5, 1200.0))
    fast_pool = [n for n in verified if n["https_head_med"] <= max_ms]
    fast_pool.sort(key=lambda x: (x["https_head_med"], x["https_head_min"]))

    added: list[dict] = []
    added_cc: set[str] = set()
    # 1) Satisfy required countries (e.g., US) first
    for req_iso in need_required:
        for n in fast_pool:
            if n.get("country_iso") == req_iso and req_iso not in added_cc:
                n["is_wl"] = False
                added.append(n)
                added_cc.add(req_iso)
                break

    # 2) Fill remaining slots up to `limit` with fastest unique foreign countries <= max_ms
    result = list(existing_selected)
    for req_node in added:
        if len(result) >= limit:
            result = result[: limit - 1] + [req_node]
        else:
            result.append(req_node)
        used_countries.add(req_node["country_iso"])

    for n in fast_pool:
        if len(result) >= limit:
            break
        iso = n.get("country_iso", "")
        if iso in used_countries or iso in excluded_countries:
            continue
        n["is_wl"] = False
        result.append(n)
        used_countries.add(iso)

    # Keep true RU-whitelist relays first (so Auto / proxy-1 is always a true WL relay working in RU),
    # then sort each tier purely by fastest HTTPS HEAD <= 400ms
    result.sort(key=lambda x: (0 if x.get("is_wl", True) else 1, x["https_head_med"], x["https_head_min"]))
    return result


def main():
    parser = argparse.ArgumentParser(description="Build fast Happ VLESS whitelist-bypass subscription with Auto fastest selector.")
    parser.add_argument("--sources", default="sources.txt", help="Path to sources list file")
    parser.add_argument("--output", default="sub.txt", help="Output plain-text Happ subscription path")
    parser.add_argument("--output-b64", default="sub_base64.txt", help="Output Base64 subscription path")
    parser.add_argument("--output-json", default="sub_auto.json", help="Output Happ JSON Array subscription (Xray <=26.11 vnext)")
    parser.add_argument("--output-json-x26", default="sub_auto_x26.json", help="Output Happ JSON Array subscription (Xray 26.12+ flat)")
    parser.add_argument("--status", default="status.json", help="Output JSON status report path")
    parser.add_argument("--max-ms", type=float, default=400.0, help="Maximum median HTTPS HEAD latency in ms")
    parser.add_argument("--fallback-max-ms", type=float, default=700.0, help="Fallback max ms if 0 nodes pass --max-ms; 0 disables fallback")
    parser.add_argument("--limit", type=int, default=8, help="Maximum number of distinct servers in subscription")
    parser.add_argument("--batch-size", type=int, default=60, help="Xray batch size for initial screening")
    parser.add_argument("--xray", default=None, help="Explicit path to xray binary")
    parser.add_argument("--allow-duplicate-countries", action="store_true", default=False, help="Allow multiple servers from the same country")
    parser.add_argument("--preserve-on-empty", action="store_true", default=True, help="Keep existing files if 0 nodes qualify")
    args = parser.parse_args()

    socket.setdefaulttimeout(6.0)
    xray_exe = ensure_xray(args.xray)
    flat_vless = detect_xray_flat_vless(xray_exe)
    print(f"Using Xray: {xray_exe} (flat_vless={flat_vless})", flush=True)

    source_urls = load_sources(args.sources)
    all_nodes: list[dict] = []
    seen_uris: set[str] = set()
    source_stats: dict[str, int] = {}

    for url in source_urls:
        short_name = "/".join(url.split("/")[-3:])
        # Mixed mirrors (like PulseProxy) must have explicit [WL or [*CIDR] tags so non-WL nodes cannot leak in
        require_wl_tag = "pulseproxy" in url.lower()
        try:
            text = fetch_text(url, timeout=15)
            added = 0
            for line in text.splitlines():
                parsed = parse_vless(line, flat_vless=flat_vless, require_wl_tag=require_wl_tag)
                if parsed and parsed["base_uri"] not in seen_uris:
                    seen_uris.add(parsed["base_uri"])
                    parsed["source"] = short_name
                    all_nodes.append(parsed)
                    added += 1
            source_stats[short_name] = added
            print(f"[SRC] {short_name}: +{added} valid VLESS", flush=True)
        except Exception as e:
            source_stats[short_name] = -1
            print(f"[SRC] {short_name}: ERROR ({e})", flush=True)

    print(f"Total unique VLESS configs to test: {len(all_nodes)}", flush=True)

    working: list[dict] = []
    total_batches = (len(all_nodes) + args.batch_size - 1) // args.batch_size
    for batch_idx, i in enumerate(range(0, len(all_nodes), args.batch_size)):
        batch = all_nodes[i : i + args.batch_size]
        t0 = time.perf_counter()
        # Rotate port range per batch to avoid Linux TIME_WAIT bind collisions
        batch_base_port = 24000 + (batch_idx % 10) * 100
        res = run_xray_screen_batch(xray_exe, batch, base_port=batch_base_port, timeout=3.2)
        working.extend(res)
        print(f"Batch {batch_idx + 1}/{total_batches}: {len(res)}/{len(batch)} HTTPS HEAD 204 ({time.perf_counter() - t0:.1f}s)", flush=True)

    working.sort(key=lambda x: x["screen_https_ms"])
    print(f"Passed Stage 1 HTTPS HEAD: {len(working)}/{len(all_nodes)}", flush=True)

    # Pre-tag country from flags/keywords (zero network) so Stage 2 prioritizes diverse non-RU countries
    pref_set = set(PREFERRED_COUNTRIES)
    stage2_candidates: list[dict] = []
    seen_hp_stage2: set[tuple[str, int]] = set()
    country_counts: dict[str, int] = {}
    # Pass A: up to 3 fastest candidates per non-RU country (preferred countries first), cap 45
    for pass_pref_only in (True, False):
        for n in working:
            if len(stage2_candidates) >= 45:
                break
            hp = (n["host"], n["port"])
            if hp in seen_hp_stage2:
                continue
            flags = re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", n["name"] or "")
            isos = [flag_to_iso(fl) for fl in flags]
            non_ru = [c for c in isos if c != "RU"]
            quick_iso = non_ru[0] if non_ru else (isos[0] if isos else "")
            if quick_iso in EXCLUDED_COUNTRIES:
                continue
            if pass_pref_only and quick_iso not in pref_set:
                continue
            if quick_iso and country_counts.get(quick_iso, 0) >= 3:
                continue
            seen_hp_stage2.add(hp)
            if quick_iso:
                country_counts[quick_iso] = country_counts.get(quick_iso, 0) + 1
            stage2_candidates.append(n)

    print(f"Stage 2 sequential benchmark (3x HTTPS HEAD) on {len(stage2_candidates)} diverse servers...", flush=True)
    max_probe_ms = max(args.max_ms * 2.5, args.fallback_max_ms * 1.5, 1200.0)
    verified = benchmark_sequential(xray_exe, stage2_candidates, base_port=25000, max_probe_ms=max_probe_ms)

    # Pre-resolve every verified server hostname to IPv4 (defeats mobile carrier DNS blocking!)
    # and check entry IP country/ASN so only genuine Russian whitelisted relays are selected.
    resolved_verified: list[dict] = []
    for n in verified:
        ipv4 = resolve_ipv4(n["host"])
        if not ipv4:
            continue
        n["resolved_ipv4"] = ipv4
        iso, label = resolve_country(n["name"], n["host"])
        n["country_iso"] = iso
        n["display_label"] = label
        resolved_verified.append(n)

    entry_info = batch_lookup_entry_ip_info([n["resolved_ipv4"] for n in resolved_verified])
    if entry_info:
        ru_filtered = []
        for n in resolved_verified:
            cc, asn = entry_info.get(n["resolved_ipv4"], ("", ""))
            n["entry_cc"] = cc
            n["entry_asn"] = asn
            if asn in BLOCKED_ENTRY_ASNS:
                continue
            # Require entry relay IP to be inside Russia (RU) when GeoIP succeeded
            if cc and cc != "RU":
                continue
            ru_filtered.append(n)
        if ru_filtered:
            resolved_verified = ru_filtered

    # Deduplicate again by (resolved_ipv4, port) after domain pre-resolution
    deduped_verified: list[dict] = []
    seen_ip_port: set[tuple[str, int]] = set()
    for n in resolved_verified:
        k = (n["resolved_ipv4"], n["port"])
        if k not in seen_ip_port:
            seen_ip_port.add(k)
            deduped_verified.append(n)
    verified = deduped_verified

    unique_countries = not args.allow_duplicate_countries
    used_fallback = False
    priority_list = REQUIRED_COUNTRIES + [c for c in PREFERRED_COUNTRIES if c not in REQUIRED_COUNTRIES]
    selected = select_diverse_nodes(
        verified, args.max_ms, args.limit, priority_list, EXCLUDED_COUNTRIES, unique_countries=unique_countries
    )
    if not selected and args.fallback_max_ms > args.max_ms:
        selected = select_diverse_nodes(
            verified, args.fallback_max_ms, args.limit, priority_list, EXCLUDED_COUNTRIES, unique_countries=unique_countries
        )
        if selected:
            used_fallback = True

    # Fill remaining unique-country slots (up to `limit`) + guarantee mandatory USA from Russia-checked BLACK_VLESS_RUS Reality
    selected = fill_from_ru_checked_reality(
        xray_exe,
        flat_vless=flat_vless,
        max_ms=args.max_ms,
        existing_selected=selected,
        limit=args.limit,
        required_countries=REQUIRED_COUNTRIES,
        excluded_countries=EXCLUDED_COUNTRIES,
    )

    mode_str = f"fallback <= {args.fallback_max_ms:.0f}ms" if used_fallback else f"strict <= {args.max_ms:.0f}ms"
    print(f"\nVerified total: {len(verified)} | Selected ({mode_str}, country-diverse, no RU): {len(selected)}/{args.limit}", flush=True)
    for idx, n in enumerate(selected, 1):
        http_s = f"{n['http_head_min']:.1f}ms" if n["http_head_min"] is not None else "n/a"
        print(
            f"  #{idx} | {n['display_label']:18s} | HTTPS HEAD={n['https_head_med']:.1f}ms (min={n['https_head_min']:.1f}ms) | "
            f"HTTP HEAD={http_s} | {n['security']}/{n['type']} | {n['host']}:{n['port']}",
            flush=True,
        )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    status_data = {
        "updated_at_utc": now_iso,
        "max_https_head_ms": args.max_ms,
        "used_fallback": used_fallback,
        "limit": args.limit,
        "total_parsed": len(all_nodes),
        "stage1_working": len(working),
        "stage2_verified": len(verified),
        "selected_count": len(selected),
        "auto_server_name": AUTO_REMARK,
        "sources": source_stats,
        "selected": [
            {
                "name": n["name"],
                "host": n["host"],
                "port": n["port"],
                "security": n["security"],
                "type": n["type"],
                "sni": n["sni"],
                "https_head_med_ms": n["https_head_med"],
                "https_head_min_ms": n["https_head_min"],
                "http_head_min_ms": n["http_head_min"],
                "source": n["source"],
            }
            for n in selected
        ],
    }

    with open(args.status, "w", encoding="utf-8") as f:
        json.dump(status_data, f, ensure_ascii=False, indent=2)

    ok_sources = sum(1 for v in source_stats.values() if v > 0)
    if args.preserve_on_empty and os.path.isfile(args.output):
        if not selected:
            print("WARNING: 0 nodes qualified. Preserving existing subscription files.", flush=True)
            return
        if ok_sources <= 1 and len(selected) < 3:
            print(f"WARNING: Only {ok_sources} source reachable and {len(selected)} nodes found. Preserving existing subscription files.", flush=True)
            return

    # Clean labels already resolved: ONLY country flag (first, for Happ icon) + country name
    labels: list[str] = [n["display_label"] for n in selected]

    # 1 & 2. Happ JSON Array subscriptions with real dynamic "🇪🇺 Auto - Самый быстрый ⚡" (leastPing) FIRST
    json_vnext = build_happ_json_subscription(selected, labels, flat_vless=False)
    json_x26 = build_happ_json_subscription(selected, labels, flat_vless=True)

    # Self-test generated Auto config against local Xray binary before overwriting live subscription files
    check_list = json_x26 if flat_vless else json_vnext
    for idx_c, cfg_item in enumerate(check_list):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(cfg_item, tf)
            tmp_cfg = tf.name
        try:
            res_test = subprocess.run([xray_exe, "run", "-test", "-c", tmp_cfg], capture_output=True, text=True, timeout=10)
            if res_test.returncode != 0:
                print(f"ERROR: Self-test failed for entry {idx_c} ({cfg_item.get('remarks')}): {res_test.stdout[:300]}", flush=True)
                print("Preserving existing live subscription files.", flush=True)
                return
        finally:
            try:
                os.remove(tmp_cfg)
            except Exception:
                pass
    print(f"Self-test OK: {len(check_list)}/{len(check_list)} configs validated by Xray.", flush=True)

    with open(args.output_json, "w", encoding="utf-8", newline="\n") as f:
        json.dump(json_vnext, f, ensure_ascii=False, indent=2)
        f.write("\n")

    with open(args.output_json_x26, "w", encoding="utf-8", newline="\n") as f:
        json.dump(json_x26, f, ensure_ascii=False, indent=2)
        f.write("\n")

    # 3 & 4. Universal plain-text Happ subscription (sub.txt + sub_base64.txt)
    header_lines = [
        f"#profile-title: {PROFILE_TITLE}",
        "#profile-update-interval: 2",
        "#ping-type: proxy-head",
        "#proxy-ping-mode: keepalive",
        "#proxy-ping-timeout: 10",
        f"#check-url-via-proxy: {GSTATIC_URL}",
        "#ping-result: time",
        "#subscription-ping-onopen-enabled: 1",
        "#fragmentation-enable: false",
        "#noises-enable: false",
        "#subscription-autoconnect: 1",
        "#subscription-autoconnect-type: lowestdelay",
        "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
    ]

    vless_lines = []
    if selected:
        # Always FIRST in sub.txt: "🇪🇺 Auto - Самый быстрый ⚡" pointing to the #1 fastest verified server
        best_uri = rewrite_vless_host_clean(selected[0]["base_uri"], selected[0]["resolved_ipv4"])
        vless_lines.append(rename_vless_uri(best_uri, AUTO_REMARK))

    for n, label in zip(selected, labels):
        node_uri = rewrite_vless_host_clean(n["base_uri"], n["resolved_ipv4"])
        vless_lines.append(rename_vless_uri(node_uri, label))

    plain_content = "\n".join(header_lines + vless_lines) + "\n"
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(plain_content)

    b64_content = base64.b64encode("\n".join(vless_lines).encode("utf-8")).decode("ascii")
    with open(args.output_b64, "w", encoding="utf-8", newline="\n") as f:
        f.write(b64_content + "\n")

    print(
        f"Saved {len(selected)} servers + '{AUTO_REMARK}' to {args.output_json}, {args.output_json_x26}, {args.output}, {args.output_b64}",
        flush=True,
    )


if __name__ == "__main__":
    main()
