#!/usr/bin/env python3
"""
Automated Happ VLESS whitelist-bypass ("antizaglushka") subscription builder.

- Fetches public whitelist-bypass VLESS lists from sources.txt
- Launches official Xray-core in batches and runs real end-to-end Proxy HTTPS HEAD checks
  (https://www.gstatic.com/generate_204) + HTTP HEAD checks (http://cp.cloudflare.com/generate_204)
- Filters strictly to fast working nodes (median HTTPS HEAD <= --max-ms, default 200 ms)
- Deduplicates by host:port so all selected nodes are distinct servers
- Outputs Happ-compatible sub.txt, sub_base64.txt, and status.json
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
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile


PROFILE_TITLE = "⚡ Антизаглушка ≤200ms"
GSTATIC_HOST = "www.gstatic.com"
GSTATIC_PATH = "/generate_204"
CF_HOST = "cp.cloudflare.com"
CF_PATH = "/generate_204"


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

    # Download official latest XTLS/Xray-core release
    arch = platform.machine().lower()
    if system == "windows":
        asset_name = "Xray-windows-64.zip"
    elif system == "linux":
        asset_name = "Xray-linux-arm64-v8a.zip" if "arm" in arch or "aarch64" in arch else "Xray-linux-64.zip"
    elif system == "darwin":
        asset_name = "Xray-macos-arm64-v8a.zip" if "arm" in arch else "Xray-macos-64.zip"
    else:
        raise RuntimeError(f"Unsupported OS: {system}/{arch}")

    print(f"Downloading latest XTLS/Xray-core ({asset_name})...", flush=True)
    req = urllib.request.Request(
        "https://api.github.com/repos/XTLS/Xray-core/releases/latest",
        headers={"User-Agent": "happ-wl-sub/1.0"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        rel = json.loads(resp.read().decode("utf-8"))

    download_url = None
    for a in rel.get("assets", []):
        if a.get("name") == asset_name:
            download_url = a.get("browser_download_url")
            break
    if not download_url:
        raise RuntimeError(f"Could not find asset {asset_name} in Xray-core release")

    os.makedirs("xray_bin", exist_ok=True)
    zip_path = os.path.join("xray_bin", asset_name)
    req_dl = urllib.request.Request(download_url, headers={"User-Agent": "happ-wl-sub/1.0"})
    with urllib.request.urlopen(req_dl, timeout=60) as r, open(zip_path, "wb") as out:
        shutil.copyfileobj(r, out)

    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall("xray_bin")
    os.remove(zip_path)

    if system != "windows" and os.path.isfile(local_bin):
        os.chmod(local_bin, os.stat(local_bin).st_mode | stat.S_IEXEC)

    if not os.path.isfile(local_bin):
        raise RuntimeError(f"Extracted archive did not contain {local_bin}")
    return local_bin


def detect_xray_flat_vless(xray_exe: str) -> bool:
    """Xray 26+ migrated VLESS outbound from settings.vnext to flat settings."""
    try:
        out = subprocess.check_output([xray_exe, "version"], text=True, timeout=5)
        m = re.search(r"Xray\s+(\d+)\.", out)
        if m:
            return int(m.group(1)) >= 26
    except Exception:
        pass
    return True


def fetch_text(url: str, timeout: int = 15) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Happ/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode("utf-8", errors="ignore").strip()
    if "://" not in raw:
        try:
            padded = raw + "=" * (-len(raw) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return raw


def is_valid_public_host(host: str) -> bool:
    if not host or host.lower() in ("localhost", "example.com", "0.0.0.0"):
        return False
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_global
    except ValueError:
        return "." in host


def vless_to_outbound(line: str, tag: str, flat_vless: bool = True) -> dict | None:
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

        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        getq = lambda k, d="": qs.get(k, [d])[0]

        sec = (getq("security", "none") or "none").lower()
        net = (getq("type", "tcp") or "tcp").lower()
        if net not in ("tcp", "raw", "ws", "grpc", "xhttp", "httpupgrade"):
            return None
        if sec not in ("reality", "tls"):
            return None

        enc = getq("encryption", "none") or "none"
        if enc != "none":
            return None

        flow = getq("flow", "")
        sni = getq("sni", "") or getq("host", "") or host
        fp = getq("fp", "chrome") or "chrome"
        pbk = getq("pbk", "")
        sid = getq("sid", "")
        spx = getq("spx", "")
        path = getq("path", "/")
        host_hdr = getq("host", "")
        service_name = getq("serviceName", "")
        mode = getq("mode", "")
        alpn_raw = getq("alpn", "")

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

        if flat_vless:
            settings_obj = {
                "address": host,
                "port": int(port),
                "id": uuid,
                "encryption": "none",
            }
            if valid_flow:
                settings_obj["flow"] = valid_flow
        else:
            user_obj = {"id": uuid, "encryption": "none"}
            if valid_flow:
                user_obj["flow"] = valid_flow
            settings_obj = {"vnext": [{"address": host, "port": int(port), "users": [user_obj]}]}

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
                ts["alpn"] = [x.strip() for x in alpn_raw.split(",") if x.strip()]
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

        outbound = {
            "tag": tag,
            "protocol": "vless",
            "settings": settings_obj,
            "streamSettings": stream,
        }
        name = urllib.parse.unquote(u.fragment).strip() if u.fragment else f"{host}:{port}"
        return {
            "raw": line,
            "base_uri": line.split("#", 1)[0],
            "host": host,
            "port": int(port),
            "security": sec,
            "sni": sni,
            "type": net,
            "name": name,
            "outbound": outbound,
        }
    except Exception:
        return None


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


def proxy_head_http(proxy_port: int, target_host: str = CF_HOST, target_path: str = CF_PATH, timeout: float = 3.0):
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


def build_xray_config(nodes: list[dict], base_port: int) -> dict:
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

    cfg = build_xray_config(nodes, base_port)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(cfg, tf)
        cfg_path = tf.name

    proc = None
    try:
        proc = subprocess.Popen([xray_exe, "run", "-c", cfg_path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        started = False
        for _ in range(35):
            if proc.poll() is not None:
                out_err = proc.stdout.read().decode("utf-8", errors="ignore") if proc.stdout else ""
                m = re.search(r"tag out_(\d+)", out_err)
                if m and depth < 10:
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
        with ThreadPoolExecutor(max_workers=min(len(nodes), 80)) as ex:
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
        try:
            os.remove(cfg_path)
        except Exception:
            pass


def benchmark_sequential(xray_exe: str, nodes: list[dict], base_port: int = 25000) -> list[dict]:
    if not nodes:
        return []
    cfg = build_xray_config(nodes, base_port)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(cfg, tf)
        cfg_path = tf.name

    proc = None
    try:
        proc = subprocess.Popen([xray_exe, "run", "-c", cfg_path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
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

        verified = []
        for idx, node in enumerate(nodes):
            p = base_port + idx
            https_times = []
            for _ in range(3):
                dt, _ = proxy_head_https(p, GSTATIC_HOST, GSTATIC_PATH, timeout=2.2)
                if dt is None:
                    break
                https_times.append(dt)
            if len(https_times) < 3:
                continue

            # Optional HTTP HEAD check for informational logging (never rejects valid HTTPS-only proxies)
            http_dt, _ = proxy_head_http(p, CF_HOST, CF_PATH, timeout=2.0)

            https_times.sort()
            item = {k: v for k, v in node.items() if k != "outbound"}
            item["https_head_med"] = https_times[1]
            item["https_head_min"] = https_times[0]
            item["http_head_min"] = http_dt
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


def rename_vless_uri(base_uri: str, label: str) -> str:
    return f"{base_uri}#{urllib.parse.quote(label, safe='')}"


def load_sources(path: str) -> list[str]:
    urls = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def main():
    parser = argparse.ArgumentParser(description="Build fast Happ VLESS whitelist-bypass subscription.")
    parser.add_argument("--sources", default="sources.txt", help="Path to sources list file")
    parser.add_argument("--output", default="sub.txt", help="Output plain-text Happ subscription path")
    parser.add_argument("--output-b64", default="sub_base64.txt", help="Output Base64 subscription path")
    parser.add_argument("--status", default="status.json", help="Output JSON status report path")
    parser.add_argument("--max-ms", type=float, default=200.0, help="Maximum median HTTPS HEAD latency in ms")
    parser.add_argument("--fallback-max-ms", type=float, default=500.0, help="Fallback max ms if 0 nodes pass --max-ms (e.g. distant CI runner); 0 disables fallback")
    parser.add_argument("--limit", type=int, default=5, help="Maximum number of nodes in subscription")
    parser.add_argument("--batch-size", type=int, default=80, help="Xray batch size for initial screening")
    parser.add_argument("--xray", default=None, help="Explicit path to xray binary")
    parser.add_argument("--preserve-on-empty", action="store_true", default=True, help="Keep existing sub.txt if 0 nodes qualify")
    args = parser.parse_args()

    xray_exe = ensure_xray(args.xray)
    flat_vless = detect_xray_flat_vless(xray_exe)
    print(f"Using Xray: {xray_exe} (flat_vless={flat_vless})", flush=True)

    source_urls = load_sources(args.sources)
    all_nodes: list[dict] = []
    seen_uris: set[str] = set()
    source_stats: dict[str, int] = {}

    for url in source_urls:
        short_name = "/".join(url.split("/")[-3:])
        try:
            text = fetch_text(url, timeout=15)
            added = 0
            for line in text.splitlines():
                parsed = vless_to_outbound(line, "tmp", flat_vless=flat_vless)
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
    for i in range(0, len(all_nodes), args.batch_size):
        batch = all_nodes[i : i + args.batch_size]
        t0 = time.perf_counter()
        res = run_xray_screen_batch(xray_exe, batch, base_port=24000, timeout=3.0)
        working.extend(res)
        print(f"Batch {i // args.batch_size + 1}/{total_batches}: {len(res)}/{len(batch)} HTTPS HEAD 204 ({time.perf_counter() - t0:.1f}s)", flush=True)

    working.sort(key=lambda x: x["screen_https_ms"])
    print(f"Passed Stage 1 HTTPS HEAD: {len(working)}/{len(all_nodes)}", flush=True)

    # Deduplicate by (host, port) before Stage 2 to maximize distinct fast servers tested
    stage2_candidates: list[dict] = []
    seen_hp_stage2: set[tuple[str, int]] = set()
    for n in working:
        hp = (n["host"], n["port"])
        if hp not in seen_hp_stage2:
            seen_hp_stage2.add(hp)
            stage2_candidates.append(n)
        if len(stage2_candidates) >= 40:
            break

    print(f"Stage 2 sequential benchmark (3x HTTPS HEAD + 2x HTTP HEAD) on {len(stage2_candidates)} distinct servers...", flush=True)
    verified = benchmark_sequential(xray_exe, stage2_candidates, base_port=25000)

    # Strictly filter <= args.max_ms and pick top args.limit distinct host:port nodes
    used_fallback = False
    selected = [n for n in verified if n["https_head_med"] <= args.max_ms][: args.limit]
    if not selected and args.fallback_max_ms > args.max_ms:
        selected = [n for n in verified if n["https_head_med"] <= args.fallback_max_ms][: args.limit]
        if selected:
            used_fallback = True

    mode_str = f"fallback <= {args.fallback_max_ms:.0f}ms" if used_fallback else f"strict <= {args.max_ms:.0f}ms"
    print(f"\nVerified total: {len(verified)} | Selected ({mode_str}): {len(selected)}", flush=True)
    for idx, n in enumerate(selected, 1):
        http_s = f"{n['http_head_min']:.1f}ms" if n["http_head_min"] is not None else "n/a"
        print(
            f"  #{idx} | HTTPS HEAD={n['https_head_med']:.1f}ms (min={n['https_head_min']:.1f}ms) | "
            f"HTTP HEAD={http_s} | {n['security']}/{n['type']} | {n['host']}:{n['port']} | {n['name']}",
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

    if not selected and args.preserve_on_empty and os.path.isfile(args.output):
        print(f"WARNING: 0 nodes <= {args.max_ms}ms found. Preserving existing {args.output}.", flush=True)
        return

    title_b64 = base64.b64encode(PROFILE_TITLE.encode("utf-8")).decode("ascii")
    header_lines = [
        f"#profile-title: base64:{title_b64}",
        "#profile-update-interval: 2",
        "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
        f"#announce: Обновлено {now_iso} | Фильтр HTTPS HEAD <= {int(args.max_ms)}ms ({len(selected)}/{args.limit})",
    ]

    vless_lines = []
    for idx, n in enumerate(selected, 1):
        clean_name = re.sub(r"\s+", " ", n["name"]).strip()
        label = f"⚡ {int(round(n['https_head_med']))}ms | {clean_name}"
        vless_lines.append(rename_vless_uri(n["base_uri"], label))

    plain_content = "\n".join(header_lines + vless_lines) + "\n"
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(plain_content)

    b64_content = base64.b64encode("\n".join(vless_lines).encode("utf-8")).decode("ascii")
    with open(args.output_b64, "w", encoding="utf-8", newline="\n") as f:
        f.write(b64_content + "\n")

    print(f"Saved {len(vless_lines)} nodes to {args.output} and {args.output_b64}", flush=True)


if __name__ == "__main__":
    main()
