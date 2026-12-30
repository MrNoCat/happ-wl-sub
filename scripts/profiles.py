"""Parse a strict common VLESS subset once and derive all wire formats from it."""

import base64
import hashlib
import ipaddress
import json
import logging
import re
import socket
import unicodedata
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit
from uuid import UUID

logger = logging.getLogger(__name__)

AUTO = "Auto — Самый быстрый ⚡"
HEAD_URL = "https://www.gstatic.com/generate_204"
HEAD_LABEL = "🇪🇺 Auto - Самый быстрый ⚡"
HEAD_HEADERS = (
    "#profile-title: m3owmeres ⚡Антизаглушка\n"
    "#profile-update-interval: 2\n"
    "#ping-type: proxy-head\n"
    "#proxy-ping-mode: keepalive\n"
    "#proxy-ping-timeout: 10\n"
    f"#check-url-via-proxy: {HEAD_URL}\n"
    "#ping-result: time\n"
    "#subscription-ping-onopen-enabled: 1\n"
    "#subscription-autoconnect: 1\n"
    "#subscription-autoconnect-type: lowestdelay\n"
).encode()
FORMATS = ("sub.txt", "sub_base64.txt", "sub_auto.json", "sub_auto_x26.json")


def encode(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def check(condition):
    if not condition:
        raise ValueError("Invalid VLESS profile or subscription")


def host_name(host):
    check(host and "%" not in host)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        check(len(host) <= 253 and "." in host and not host.split(".")[-1].isdigit())
        for part in host.split("."):
            check(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part))
        return host.lower()
    check(
        ip.is_global
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_loopback
        and not ip.is_link_local
    )
    return str(ip)


def origin_url(value):
    url = urlsplit(value)
    check(
        url.scheme == "https"
        and url.hostname
        and url.username is None
        and not url.path.strip("/")
        and not url.query
        and not url.fragment
        and value.isascii()
        and not re.search(r"[\x00-\x20\\?#]", value)
    )
    address = host_name(url.hostname)
    check(url.port != 0 and not url.netloc.endswith(":"))
    return "https://" + authority(address) + (f":{url.port}" if url.port else "")


def authority(host):
    return f"[{host}]" if ":" in host else host


@dataclass(frozen=True)
class Node:
    host: str
    port: int
    uid: str
    query: dict
    name: str

    @property
    def uri(self):
        params = urlencode(sorted(self.query.items()), quote_via=quote)
        return f"vless://{self.uid}@{authority(self.host)}:{self.port}?{params}"

    @property
    def key(self):
        return hashlib.sha256(self.uri.encode()).hexdigest()[:24]

    def outbound(self, tag, flat):
        q = self.query
        user = {"id": self.uid, "encryption": "none"}
        if q.get("flow"):
            user["flow"] = q["flow"]
        target = {"address": self.host, "port": self.port}
        settings = {**target, **user} if flat else {"vnext": [{**target, "users": [user]}]}
        security = {"serverName": q["sni"]}
        if "fp" in q:
            security["fingerprint"] = q["fp"]
        if q["security"] == "reality":
            security.update(publicKey=q["pbk"], shortId=q.get("sid", ""))
            if q.get("spx"):
                security["spiderX"] = q["spx"]
        elif "alpn" in q:
            security["alpn"] = q["alpn"].split(",")
        stream = {
            "network": q["type"],
            "security": q["security"],
            q["security"] + "Settings": security,
        }
        if q["type"] == "grpc":
            stream["grpcSettings"] = {
                "serviceName": q["serviceName"],
                "multiMode": q.get("mode") == "multi",
            }
            if "authority" in q:
                stream["grpcSettings"]["authority"] = q["authority"]
        elif q["type"] == "xhttp":
            stream["xhttpSettings"] = {k: q[k] for k in ("path", "host", "mode") if k in q}
        return {"tag": tag, "protocol": "vless", "settings": settings, "streamSettings": stream}


def parse(line):
    check(
        len(line) <= 4096
        and line.startswith("vless://")
        and not re.search(r"[\x00-\x1f\x7f]|%(?![0-9a-fA-F]{2})", line)
    )
    u = urlsplit(line)
    check(
        u.hostname
        and u.port
        and u.username
        and u.password is None
        and not u.path
        and u.netloc.count("@") == 1
    )
    uid = str(UUID(u.username))
    check(uid == u.username.lower())
    host = host_name(u.hostname)
    pairs = parse_qsl(
        u.query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=20
    )
    q = dict(pairs)
    check(len(q) == len(pairs))
    for value in q.values():
        check(not re.search(r"[\x00-\x1f\x7f]", value))
    name = unicodedata.normalize(
        "NFC", unquote(u.fragment, errors="strict") or f"{authority(host)}:{u.port}"
    )
    check(all(unicodedata.category(c) not in ("Cc", "Cs", "Cf", "Zl", "Zp") for c in name))
    name = " ".join(name.split())
    check(name and len(name) <= 100 and name not in (AUTO, HEAD_LABEL))
    check(q.get("security") in ("tls", "reality") and q.setdefault("encryption", "none") == "none")
    q["sni"] = host_name(q.get("sni") or host)
    if q.setdefault("type", "tcp") == "raw":
        q["type"] = "tcp"
    allowed = {"type", "security", "encryption", "sni", "fp"}
    if q.get("headerType") == "none":
        q.pop("headerType")
    if q["security"] == "reality":
        allowed.update(("pbk", "sid", "spx"))
        check(re.fullmatch(r"[A-Za-z0-9_-]{43}", q.get("pbk", "")))
        check(len(base64.urlsafe_b64decode(q["pbk"] + "=")) == 32)
        check(re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}", q.get("sid", "")))
        check(not q.get("spx") or q["spx"].startswith("/"))
        q.setdefault("fp", "chrome")
    else:
        allowed.add("alpn")
        if "alpn" in q:
            check(set(q["alpn"].split(",")) <= {"h2", "http/1.1"})
    if "fp" in q:
        check(q["fp"] in ("chrome", "firefox", "safari", "ios", "android", "edge", "qq"))
    if q["type"] == "tcp":
        allowed.add("flow")
        check(q.get("flow", "") in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443"))
    elif q["type"] == "grpc":
        allowed.update(("serviceName", "mode", "authority"))
        check(q.get("mode", "gun") in ("gun", "multi") and "h2" in q.get("alpn", "h2").split(","))
        q.setdefault("serviceName", "")
        if "authority" in q:
            q["authority"] = host_name(q["authority"])
    elif q["type"] == "xhttp":
        allowed.update(("path", "host", "mode"))
        check(q.get("mode", "auto") in ("auto", "packet-up", "stream-up", "stream-one"))
        check(q.setdefault("path", "/").startswith("/"))
        q["host"] = host_name(q.get("host") or q["sni"])
    else:
        raise ValueError("Unsupported transport")
    check(set(q) <= allowed)
    return Node(host, u.port, uid, q, name)


def inventory(raw):
    """Only operator-supplied URIs. Pin DNS before both measurement and delivery."""
    check(len(raw.encode()) <= 512 * 1024)
    unique = {}
    resolved = {}
    for number, line in enumerate(raw.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            node = parse(line)
            if node.host not in resolved:
                addresses = socket.getaddrinfo(node.host, node.port, type=socket.SOCK_STREAM)
                ips = {host_name(a[4][0]) for a in addresses}
                check(ips)
                resolved[node.host] = min(ips, key=lambda ip: (":" in ip, ip))
            node = replace(node, host=resolved[node.host])
            unique.setdefault((node.host, node.port), node)
            check(len(unique) <= 64)
        except socket.gaierror:
            logger.warning("Line %d unavailable (DNS)", number)
        except (ValueError, UnicodeError):
            raise ValueError(f"Invalid authorized profile at line {number}") from None
    if not unique:
        raise ValueError("No authorized profiles available")
    return {n.key: n for n in unique.values()}


def config(nodes, name, flat, probe=None):
    inbounds = [
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": 10808,
            "protocol": "socks",
            "settings": {"udp": True},
        },
        {"tag": "http-in", "listen": "127.0.0.1", "port": 10809, "protocol": "http"},
    ]
    outs = [n.outbound(f"proxy-{i}", flat) for i, n in enumerate(nodes, 1)]
    cfg = {"remarks": name, "log": {"loglevel": "warning"}, "inbounds": inbounds, "outbounds": outs}
    if probe:
        cfg["burstObservatory"] = {
            "subjectSelector": ["proxy-"],
            "pingConfig": {
                "destination": HEAD_URL if probe == HEAD_URL else probe + "/health",
                "connectivity": "",
                "interval": "15s",
                "sampling": 3,
                "timeout": "4s",
            },
        }
        cfg["routing"] = {
            "balancers": [
                {
                    "tag": "auto",
                    "selector": ["proxy-"],
                    "fallbackTag": "proxy-1",
                    "strategy": {"type": "leastPing"},
                }
            ],
            "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}],
        }
    return cfg


def render(nodes, probe):
    check(0 < len(nodes) <= 64 and len({(n.host, n.port) for n in nodes}) == len(nodes))
    labels = []
    for n in nodes:
        label = n.name
        index = 2
        while label.casefold() in {v.casefold() for v in labels}:
            label = f"{n.name[:90]} ({index})"
            index += 1
        labels.append(label)
    text = "".join(
        n.uri + "#" + quote(label, safe="") + "\n" for n, label in zip(nodes, labels)
    ).encode()
    header = b""
    auto_name = AUTO
    if probe == HEAD_URL:
        # TXT/Base64 cannot express a balancer. Preserve the original first-node alias.
        auto_name = HEAD_LABEL
        header = HEAD_HEADERS
        text = (nodes[0].uri + "#" + quote(auto_name, safe="") + "\n").encode() + text
    files = {"sub.txt": header + text, "sub_base64.txt": base64.b64encode(text) + b"\n"}
    for flat, key in enumerate(FORMATS[2:]):
        items = [config(nodes, auto_name, flat, probe)]
        items.extend(config([n], label, flat) for n, label in zip(nodes, labels))
        files[key] = encode(items)
    return files


def validate(files, probe):
    # Rebuild from the UTF-8 envelope, detecting omissions, injected fields, stale
    # Auto routes, duplicate endpoints and any disagreement between formats.
    check(set(files) == set(FORMATS))
    raw = files["sub.txt"]
    if probe == HEAD_URL:
        check(raw.startswith(HEAD_HEADERS))
        raw = raw[len(HEAD_HEADERS) :].partition(b"\n")[2]
    else:
        probe = origin_url(probe)
    nodes = [parse(line) for line in raw.decode().splitlines()]
    check(files == render(nodes, probe))
    return nodes
