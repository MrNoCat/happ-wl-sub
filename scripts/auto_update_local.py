#!/usr/bin/env python3
"""
Silent Windows/local auto-updater for happ-wl-sub (`vpn_sub` platform).

- Auto-detects active physical network interface (Ethernet / Wi-Fi) to bypass any active VPN TUN (e.g. happ-xray)
- Executes `python -m vpn_sub run` with strict <= 400ms HTTPS HEAD, speedtest, SQLite FSM, and 7-feed atomic publish
- Masks all secrets/keys in auto_update.log
- Commits & pushes updated subscription files + feeds/ + report.md through a temporary direct-interface freedom proxy
- Uses CREATE_NO_WINDOW so Windows Task Scheduler (`pythonw.exe`) never flashes console windows
"""

from datetime import datetime, timezone
import json
import os
import subprocess
import sys
import tempfile
import time

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from vpn_sub.security import mask_secrets

XRAY_EXE = os.path.join(REPO_DIR, "xray_bin", "xray.exe")
LOG_PATH = os.path.join(REPO_DIR, "auto_update.log")
LOCK_PATH = os.path.join(REPO_DIR, "auto_update.lock")
SUBPROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
VPN_IFACE_KEYWORDS = (
    "happ", "xray", "tun", "tap", "wintun", "wireguard", "vpn",
    "sing", "clash", "v2ray", "nekobox", "amnezia", "zerotier",
    "tailscale", "vethernet", "loopback", "radmin", "hamachi",
)
PUBLISH_PATHS = [
    "sub.txt",
    "sub_base64.txt",
    "sub_auto.json",
    "sub_auto_x26.json",
    "status.json",
    "report.md",
    "feeds",
]


def log(msg: str):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {mask_secrets(msg)}"
    try:
        if os.path.isfile(LOG_PATH) and os.path.getsize(LOG_PATH) > 300_000:
            with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as rf:
                tail = rf.read()[-100_000:]
            with open(LOG_PATH, "w", encoding="utf-8") as wf:
                wf.write(tail)
        with open(LOG_PATH, "a", encoding="utf-8") as wf:
            wf.write(line + "\n")
    except Exception:
        pass
    if sys.stdout:
        try:
            print(line, flush=True)
        except Exception:
            pass


def detect_physical_interface() -> str | None:
    """Detect the active physical IPv4 interface (ignoring VPN TUN/TAP adapters)."""
    ps_cmd = (
        "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue "
        "| Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } "
        "| Sort-Object { $_.RouteMetric + $_.InterfaceMetric } "
        "| ForEach-Object { $_.InterfaceAlias }"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=SUBPROCESS_FLAGS,
        )
        for line in res.stdout.splitlines():
            alias = line.strip()
            if alias and not any(kw in alias.lower() for kw in VPN_IFACE_KEYWORDS):
                return alias
    except Exception as e:
        log(f"Interface auto-detect warning: {e}")
    return None


def run_git(args: list[str], proxy_url: str | None = None, timeout: int = 45) -> subprocess.CompletedProcess:
    cmd = ["git", "-c", "http.sslBackend=openssl", "-c", "http.version=HTTP/1.1"]
    if proxy_url:
        cmd.extend(["-c", f"http.proxy={proxy_url}"])
    cmd.extend(args)
    return subprocess.run(
        cmd,
        cwd=REPO_DIR,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        timeout=timeout,
        creationflags=SUBPROCESS_FLAGS,
    )


def acquire_lock() -> bool:
    if os.path.isfile(LOCK_PATH):
        try:
            if time.time() - os.path.getmtime(LOCK_PATH) < 1200:
                return False
        except Exception:
            pass
    try:
        with open(LOCK_PATH, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))
        return True
    except Exception:
        return True


def release_lock():
    try:
        if os.path.isfile(LOCK_PATH):
            os.remove(LOCK_PATH)
    except Exception:
        pass


def main() -> int:
    if not acquire_lock():
        log("Skip: another update instance is already running.")
        return 0

    try:
        iface = detect_physical_interface()
        log(f"=== Starting scheduled vpn_sub update (interface={iface or 'default'}) ===")

        py_exe = sys.executable
        if py_exe.lower().endswith("pythonw.exe"):
            candidate = py_exe[: -len("pythonw.exe")] + "python.exe"
            if os.path.isfile(candidate):
                py_exe = candidate

        cmd = [
            py_exe,
            "-u",
            "-m",
            "vpn_sub",
            "--repo-dir",
            REPO_DIR,
            "run",
            "--max-ms",
            "400",
            "--network-type",
            "home",
        ]
        if os.path.isfile(XRAY_EXE):
            cmd.extend(["--xray", XRAY_EXE])
        if iface:
            cmd.extend(["--interface", iface])

        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"

        res = subprocess.run(
            cmd,
            cwd=REPO_DIR,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=420,
            env=env,
            creationflags=SUBPROCESS_FLAGS,
        )
        for line in res.stdout.splitlines():
            if any(k in line for k in ("[RUN", "[SOURCES]", "[STAGE1]", "[STAGE2]", "[DONE]", "  - ", "[WARN]", "ERROR")):
                log("  " + line)
        if res.returncode != 0:
            log(f"ERROR: vpn_sub exited with {res.returncode}: {res.stderr[-400:]}")
            return res.returncode

        existing_paths = [p for p in PUBLISH_PATHS if os.path.exists(os.path.join(REPO_DIR, p))]
        add_res = run_git(["add"] + existing_paths)
        if add_res.returncode != 0:
            log(f"ERROR: git add failed: {add_res.stderr.strip()}")
            return add_res.returncode

        diff_res = run_git(["diff", "--cached", "--quiet"])
        if diff_res.returncode == 0:
            log("No subscription changes to commit.")
            return 0

        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        commit_res = run_git(["commit", "-m", f"chore: auto-update RU-verified multi-feed sub ({now_utc})"])
        if commit_res.returncode != 0:
            log(f"ERROR: git commit failed: {commit_res.stderr.strip()} {commit_res.stdout.strip()}")
            return commit_res.returncode

        proxy_proc = None
        proxy_cfg_path = None
        proxy_url = None
        try:
            if iface and os.path.isfile(XRAY_EXE):
                proxy_port = 23998
                cfg = {
                    "log": {"loglevel": "none"},
                    "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": proxy_port, "protocol": "http"}],
                    "outbounds": [{
                        "tag": "out",
                        "protocol": "freedom",
                        "streamSettings": {"sockopt": {"interface": iface}},
                    }],
                    "routing": {"rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "out"}]},
                }
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                    json.dump(cfg, tf)
                    proxy_cfg_path = tf.name
                proxy_proc = subprocess.Popen(
                    [XRAY_EXE, "run", "-c", proxy_cfg_path],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=SUBPROCESS_FLAGS,
                )
                time.sleep(0.4)
                proxy_url = f"http://127.0.0.1:{proxy_port}"

            push_res = run_git(["push", "origin", "main"], proxy_url=proxy_url, timeout=45)
            if push_res.returncode != 0:
                log(f"Push attempt 1 failed ({push_res.stderr.strip()}), trying pull --rebase + push...")
                run_git(["pull", "--rebase", "origin", "main"], proxy_url=proxy_url, timeout=45)
                push_res = run_git(["push", "origin", "main"], proxy_url=proxy_url, timeout=45)
            if push_res.returncode != 0 and proxy_url:
                log("Retrying push without interface proxy...")
                push_res = run_git(["push", "origin", "main"], proxy_url=None, timeout=45)

            if push_res.returncode != 0:
                log(f"ERROR: git push failed: {push_res.stderr.strip()}")
                return push_res.returncode

            log(f"SUCCESS: pushed updated multi-feed subscription ({now_utc}).")
            return 0
        finally:
            if proxy_proc and proxy_proc.poll() is None:
                proxy_proc.terminate()
                try:
                    proxy_proc.wait(timeout=2)
                except Exception:
                    proxy_proc.kill()
            if proxy_cfg_path and os.path.exists(proxy_cfg_path):
                try:
                    os.remove(proxy_cfg_path)
                except Exception:
                    pass
    finally:
        release_lock()


if __name__ == "__main__":
    sys.exit(main())
