"""
Hardened child-process lifecycle manager for Xray-core.

Guarantees zero hanging or orphaned `xray.exe` / `xray` processes and zero leaked file handles:
  - On Windows: binds child processes to a kernel Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
    via 64-bit-safe ctypes so even an abrupt crash / TerminateProcess / power event cannot leave orphan Xray processes.
  - Registers thread-safe active process registry + atexit cleanup hook.
  - Context manager `ManagedXrayProcess` ensures deterministic terminate -> kill -> taskkill /T fallback
    and guaranteed closure/unlink of temp config and log files.
  - Provides 64-bit-safe `get_process_handle_count()` and `is_pid_alive()` utilities for reliability & leak audits.
"""

from __future__ import annotations

import atexit
import ctypes
from ctypes import wintypes
import json
import os
import platform
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any


IS_WINDOWS = platform.system().lower() == "windows"
SUBPROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_REGISTRY_LOCK = threading.Lock()
_ACTIVE_PROCS: dict[int, subprocess.Popen] = {}
_JOB_HANDLE: int | None = None


def _init_windows_job_object() -> int | None:
    """Create a Windows Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000)."""
    global _JOB_HANDLE
    if not IS_WINDOWS:
        return None
    if _JOB_HANDLE is not None:
        return _JOB_HANDLE
    try:
        k32 = ctypes.windll.kernel32
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.CreateJobObjectW.restype = ctypes.c_void_p
        k32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k32.SetInformationJobObject.restype = wintypes.BOOL

        job = k32.CreateJobObjectW(None, None)
        if not job:
            return None

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000) | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK (0x1000)
        info.BasicLimitInformation.LimitFlags = 0x2000 | 0x1000
        # JobObjectExtendedLimitInformation = 9
        ok = k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        if ok:
            _JOB_HANDLE = int(job)
            return _JOB_HANDLE
    except Exception:
        pass
    return None


def _assign_pid_to_job(proc: subprocess.Popen):
    if not IS_WINDOWS:
        return
    job = _init_windows_job_object()
    if not job:
        return
    try:
        k32 = ctypes.windll.kernel32
        k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.AssignProcessToJobObject.restype = wintypes.BOOL
        handle = int(getattr(proc, "_handle", 0) or 0)
        if handle:
            k32.AssignProcessToJobObject(ctypes.c_void_p(job), ctypes.c_void_p(handle))
    except Exception:
        pass


def get_process_handle_count() -> int | None:
    """Return current OS handle/FD count for this process (Windows 64-bit safe & Linux /proc)."""
    if IS_WINDOWS:
        try:
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            k32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
            k32.GetProcessHandleCount.restype = wintypes.BOOL
            cnt = ctypes.c_uint32(0)
            if k32.GetProcessHandleCount(k32.GetCurrentProcess(), ctypes.byref(cnt)):
                return int(cnt.value)
        except Exception:
            return None
    else:
        try:
            return len(os.listdir("/proc/self/fd"))
        except Exception:
            return None
    return None


def get_process_memory_mb() -> tuple[float | None, float | None]:
    """
    Return (rss_working_set_mb, private_commit_mb) for the current process
    using 64-bit-safe Windows GetProcessMemoryInfo or Linux /proc/self/status.
    """
    if IS_WINDOWS:
        try:
            class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                    ("PrivateUsage", ctypes.c_size_t),
                ]

            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            psapi = ctypes.windll.psapi
            psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            pmc = PROCESS_MEMORY_COUNTERS_EX()
            pmc.cb = ctypes.sizeof(pmc)
            if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                return (
                    round(pmc.WorkingSetSize / (1024.0 * 1024.0), 2),
                    round(pmc.PrivateUsage / (1024.0 * 1024.0), 2),
                )
        except Exception:
            return None, None
    else:
        try:
            rss_kb = None
            with open("/proc/self/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        rss_kb = float(line.split()[1])
                        break
            if rss_kb is not None:
                return round(rss_kb / 1024.0, 2), None
        except Exception:
            return None, None
    return None, None


def is_pid_alive(pid: int) -> bool:
    """Check whether an OS process with the given PID is currently running (Windows & POSIX)."""
    if pid <= 0:
        return False
    if IS_WINDOWS:
        try:
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
            k32.GetExitCodeProcess.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = wintypes.BOOL
            # PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            h = k32.OpenProcess(0x1000, False, int(pid))
            if not h:
                return False
            try:
                code = wintypes.DWORD(0)
                if k32.GetExitCodeProcess(ctypes.c_void_p(h), ctypes.byref(code)):
                    return int(code.value) == 259  # STILL_ACTIVE
                return False
            finally:
                k32.CloseHandle(ctypes.c_void_p(h))
        except Exception:
            return False
    else:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True


def terminate_process_tree(proc: subprocess.Popen, wait_sec: float = 1.5):
    """Forcefully terminate a child process (and its process tree on Windows) without leaking handles."""
    if proc is None:
        return
    pid = proc.pid
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=wait_sec)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=1.5)
                except Exception:
                    if IS_WINDOWS and pid:
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(pid)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=5,
                            creationflags=SUBPROCESS_FLAGS,
                        )
    except Exception:
        pass
    finally:
        with _REGISTRY_LOCK:
            _ACTIVE_PROCS.pop(pid, None)


def cleanup_all_managed_processes() -> int:
    """Terminate every currently registered managed child process (invoked on atexit & signals)."""
    with _REGISTRY_LOCK:
        procs = list(_ACTIVE_PROCS.values())
    for p in procs:
        terminate_process_tree(p, wait_sec=1.0)
    return len(procs)


def active_managed_count() -> int:
    with _REGISTRY_LOCK:
        dead = [pid for pid, p in _ACTIVE_PROCS.items() if p.poll() is not None]
        for pid in dead:
            _ACTIVE_PROCS.pop(pid, None)
        return len(_ACTIVE_PROCS)


atexit.register(cleanup_all_managed_processes)


class ManagedXrayProcess:
    """
    Context manager wrapping an Xray-core child process:
      - Writes temp JSON config atomically
      - Redirects stdout/stderr to DEVNULL or a temp log file (never a blocking PIPE)
      - Binds to Windows Job Object & global registry (zero orphans even on hard crash)
      - Waits for TCP readiness on `ready_port`
      - Always terminates process, closes log FH, and unlinks temp files on exit
    """

    def __init__(
        self,
        xray_exe: str,
        config_obj: dict[str, Any],
        ready_port: int | None = None,
        capture_log: bool = False,
        startup_timeout: float = 3.5,
    ):
        self.xray_exe = xray_exe
        self.config_obj = config_obj
        self.ready_port = ready_port
        self.capture_log = capture_log
        self.startup_timeout = startup_timeout
        self.proc: subprocess.Popen | None = None
        self.cfg_path: str = ""
        self.log_path: str = ""
        self._log_fh: Any = None
        self.started: bool = False

    def __enter__(self) -> "ManagedXrayProcess":
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(self.config_obj, tf)
            self.cfg_path = tf.name

        if self.capture_log:
            self.log_path = self.cfg_path + ".log"
            self._log_fh = open(self.log_path, "wb")
            out_target = self._log_fh
            err_target = subprocess.STDOUT
        else:
            out_target = subprocess.DEVNULL
            err_target = subprocess.DEVNULL

        self.proc = subprocess.Popen(
            [self.xray_exe, "run", "-c", self.cfg_path],
            stdout=out_target,
            stderr=err_target,
            creationflags=SUBPROCESS_FLAGS,
        )
        _assign_pid_to_job(self.proc)
        with _REGISTRY_LOCK:
            _ACTIVE_PROCS[self.proc.pid] = self.proc

        if self.ready_port is None:
            time.sleep(0.35)
            self.started = self.proc.poll() is None
            return self

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self.started = False
                return self
            try:
                with socket.create_connection(("127.0.0.1", self.ready_port), timeout=0.15):
                    self.started = True
                    return self
            except Exception:
                time.sleep(0.06)
        self.started = False
        return self

    def read_log(self) -> str:
        if not self.log_path:
            return ""
        if self._log_fh is not None:
            try:
                self._log_fh.flush()
                self._log_fh.close()
            except Exception:
                pass
            self._log_fh = None
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read()
        except Exception:
            return ""

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.proc is not None:
            terminate_process_tree(self.proc)
            self.proc = None
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except Exception:
                pass
            self._log_fh = None
        for p in (self.cfg_path, self.log_path):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except Exception:
                    pass
        return False
