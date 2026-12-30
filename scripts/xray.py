"""Use only digest-pinned official release archives, even on a cache hit."""

import hashlib
import io
import json
import logging
import os
import platform
import socket
import subprocess
import tempfile
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from .profiles import FORMATS

logger = logging.getLogger(__name__)

VERSIONS = {False: "26.11.9", True: "26.12.22"}
DIGESTS = {
    "windows": {
        "26.11.9": "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d",
        "26.12.22": "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d",
    },
    "linux": {
        "26.11.9": "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
        "26.12.22": "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e",
    },
}


def binary(version, cache, directory):
    system = platform.system().lower()
    if system not in DIGESTS or platform.machine().lower() not in ("amd64", "x86_64"):
        raise RuntimeError("Supported Xray platforms: Linux and Windows x64")
    want = DIGESTS[system][version]
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / f"{version}.zip"
    raw = path.read_bytes() if path.exists() and path.stat().st_size < 64 * 2**20 else b""
    if hashlib.sha256(raw).hexdigest() != want:
        url = f"https://github.com/XTLS/Xray-core/releases/download/v{version}/Xray-{system}-64.zip"
        for attempt in range(3):
            try:
                with urllib.request.urlopen(url, timeout=40) as response:
                    raw = response.read(64 * 2**20)
                if hashlib.sha256(raw).hexdigest() != want:
                    raise RuntimeError("Xray archive digest mismatch")
                with tempfile.NamedTemporaryFile(dir=cache, delete=False) as tmp:
                    tmp.write(raw)
                os.replace(tmp.name, path)
                break
            except OSError:
                if attempt == 2:
                    raise
                logger.warning("Xray %s download retry %d", version, attempt + 1)
                time.sleep(2**attempt)
    name = "xray.exe" if system == "windows" else "xray"
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        exe = Path(z.extract(name, directory / version))
    exe.chmod(0o700)
    info = subprocess.check_output([exe, "version"], timeout=10)
    if not info.startswith(f"Xray {version} ".encode()):
        raise RuntimeError("Unexpected core version")
    logger.info("Xray %s verified", version)
    return exe


@contextmanager
def cores(cache, quick=False):
    with tempfile.TemporaryDirectory() as d:
        yield {flat: binary(v, cache, Path(d)) for flat, v in VERSIONS.items() if flat or not quick}


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def verify(files, executables):
    def one(task):
        flat, index, cfg = task
        result = subprocess.run(
            [executables[flat], "run", "-test", "-c", "stdin:"],
            input=json.dumps(cfg).encode(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(f"Xray {VERSIONS[flat]} rejected entry {index}")

    tasks = [
        (bool(i), j, cfg)
        for i, name in enumerate(FORMATS[2:])
        for j, cfg in enumerate(json.loads(files[name]))
    ]
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(one, tasks))
    logger.info("Both cores accepted %d configurations", len(tasks))


@contextmanager
def running(exe, cfg, port):
    # The configuration contains IDs. Keep it out of command lines and logs.
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "config.json"
        path.write_text(json.dumps(cfg), encoding="utf-8")
        with subprocess.Popen(
            [exe, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ) as proc:
            try:
                end = time.monotonic() + 6
                while time.monotonic() < end:
                    if proc.poll() is not None:
                        raise RuntimeError("Local Xray exited during startup")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.04)
                else:
                    raise TimeoutError("Local Xray did not start")
                yield
                if proc.poll() is not None:
                    raise RuntimeError("Xray stopped during measurement")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
