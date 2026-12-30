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
import time

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from vpn_sub.config import AppConfig
from vpn_sub.proc_manager import ManagedXrayProcess, SUBPROCESS_FLAGS, is_pid_alive
from vpn_sub.publisher import verify_published_integrity
from vpn_sub.security import audit_public_files_for_leaks, extract_private_secrets, mask_secrets

XRAY_EXE = os.path.join(REPO_DIR, "xray_bin", "xray.exe")
LOG_PATH = os.path.join(REPO_DIR, "auto_update.log")
LOCK_PATH = os.path.join(REPO_DIR, "auto_update.lock")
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
    "manifest.json",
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


def acquire_lock(lock_path: str = LOCK_PATH, stale_sec: int = 1200) -> bool:
    """
    Crash-safe & reboot-safe lock acquisition:
      - Stores JSON {"pid": ..., "ts": ...}
      - Immediately reclaims stale lock if owning PID is no longer alive (crash/Windows reboot)
        OR if lock exceeds stale_sec.
    """
    if os.path.isfile(lock_path):
        try:
            with open(lock_path, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read().strip()
            pid = 0
            ts = os.path.getmtime(lock_path)
            if raw.startswith("{"):
                data = json.loads(raw)
                pid = int(data.get("pid") or 0)
                ts = float(data.get("ts") or ts)
            elif raw.isdigit():
                pid = int(raw)
            age = time.time() - ts
            if age < stale_sec and pid > 0 and is_pid_alive(pid):
                return False
            log(f"Reclaiming stale lock (pid={pid}, alive={is_pid_alive(pid)}, age={age:.0f}s).")
        except Exception:
            pass
    try:
        tmp = lock_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"pid": os.getpid(), "ts": time.time()}, f)
        os.replace(tmp, lock_path)
        return True
    except Exception:
        return True


def release_lock(lock_path: str = LOCK_PATH):
    try:
        if os.path.isfile(lock_path):
            os.remove(lock_path)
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

        if os.path.isfile(os.path.join(REPO_DIR, "manifest.json")):
            ok_int, int_errs = verify_published_integrity(REPO_DIR)
            if not ok_int:
                log(f"ERROR: published file integrity check failed ({int_errs}); aborting git push.")
                return 2

        cfg_chk = AppConfig.load(repo_dir=REPO_DIR)
        priv_p = cfg_chk.private_sources_file if os.path.isabs(cfg_chk.private_sources_file) else os.path.join(REPO_DIR, cfg_chk.private_sources_file)
        leaks = audit_public_files_for_leaks(REPO_DIR, extract_private_secrets(priv_p))
        if leaks:
            log(f"ERROR: security leak audit blocked git push ({leaks}).")
            return 3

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

        proxy_mx: ManagedXrayProcess | None = None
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
                proxy_mx = ManagedXrayProcess(XRAY_EXE, cfg, ready_port=proxy_port, capture_log=False)
                proxy_mx.__enter__()
                if proxy_mx.started:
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
                log(f"ERROR: git push failed (local verified files preserved): {push_res.stderr.strip()}")
                return push_res.returncode

            log(f"SUCCESS: pushed updated multi-feed subscription ({now_utc}).")
            return 0
        finally:
            if proxy_mx is not None:
                proxy_mx.__exit__(None, None, None)
    finally:
        release_lock()


if __name__ == "__main__":
    sys.exit(main())
