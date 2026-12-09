"""Cross-platform process limits for the emulator worker.

The emulator is not a security boundary.  These limits reduce the impact of a
bug or of a very large report; they do not make native malware execution safe.
"""
import math
import os
import signal
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import psutil

from .backend import SandboxOptions

CREATE_NEW_PROCESS_GROUP = 0x00000200

# Unicorn maps a 1 GiB translation buffer for every engine it creates, and
# Speakeasy keeps a probe engine alive next to the real one.  RLIMIT_AS counts
# those reservations, so the hard ceiling must leave room for at least two
# buffers plus the Python runtime; otherwise Unicorn aborts with
# "Could not allocate dynamic translator buffer".
MIN_VIRTUAL_MEMORY_BYTES = 8 * 1024 * 1024 * 1024


def virtual_memory_limit_bytes(memory_mb: int) -> int:
    """Return the RLIMIT_AS ceiling for one sandbox run."""
    return max(MIN_VIRTUAL_MEMORY_BYTES, memory_mb * 4 * 1024 * 1024)


@dataclass
class ProcessGuard:
    child: subprocess.Popen
    job: Optional[int] = None

    def terminate(self) -> None:
        if self.job is not None:
            _terminate_job(self.job)
        elif os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(self.child.pid)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, timeout=10, check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass
        else:
            try:
                os.killpg(os.getpgid(self.child.pid), signal.SIGKILL)
            except (OSError, ProcessLookupError):
                pass
        if self.child.poll() is None:
            try:
                self.child.kill()
            except OSError:
                pass

    def close(self) -> None:
        if self.job is not None:
            _close_handle(self.job)
            self.job = None


def _resource_module():
    try:
        import resource
    except ImportError:  # pragma: no cover - Windows
        return None
    return resource


def _preexec(options: SandboxOptions):
    resource = _resource_module()
    if resource is None:
        return None

    def configure() -> None:
        for name, value in (
            ("RLIMIT_CORE", 0),
            ("RLIMIT_CPU", int(math.ceil(options.timeout)) + 1),
            ("RLIMIT_FSIZE", options.max_raw_bytes + options.max_dropped_bytes + 16 * 1024 * 1024),
            ("RLIMIT_NOFILE", 128),
        ):
            limit = getattr(resource, name, None)
            if limit is None:
                continue
            try:
                resource.setrlimit(limit, (value, value))
            except (OSError, ValueError):
                pass
        if sys.platform.startswith("linux"):
            # A hard virtual-memory ceiling catches runaway mappings.  It must
            # stay above Unicorn's per-engine buffers, so the parent RSS
            # monitor remains the real memory limit.
            limit = getattr(resource, "RLIMIT_AS", None)
            if limit is not None:
                hard = virtual_memory_limit_bytes(options.memory_mb)
                try:
                    resource.setrlimit(limit, (hard, hard))
                except (OSError, ValueError):
                    pass

    return configure


def launch(command: List[str], cwd: str, options: SandboxOptions,
           stdout, stderr) -> ProcessGuard:
    """Start the worker with the strongest available local limits."""
    if os.name == "nt":
        job = _create_job(options)
        try:
            child = subprocess.Popen(
                command, cwd=cwd, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr,
                creationflags=CREATE_NEW_PROCESS_GROUP,
            )
        except Exception:
            if job is not None:
                _close_handle(job)
            raise
        if job is not None and not _assign_job(job, child):
            _close_handle(job)
            job = None
        return ProcessGuard(child=child, job=job)
    child = subprocess.Popen(
        command, cwd=cwd, stdin=subprocess.DEVNULL,
        stdout=stdout, stderr=stderr,
        start_new_session=True,
        preexec_fn=_preexec(options),
    )
    return ProcessGuard(child=child)


def rss_bytes(pid: int) -> int:
    """RSS of the worker and its descendants, in bytes."""
    try:
        process = psutil.Process(pid)
        total = process.memory_info().rss
        for child in process.children(recursive=True):
            try:
                total += child.memory_info().rss
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return total
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return 0


def isolation_info() -> Dict[str, Any]:
    """Describe the mechanisms available on this host."""
    mechanisms: List[str] = []
    optional: Dict[str, bool] = {}
    if os.name == "nt":
        mechanisms.append("job-object")
        mechanisms.append("taskkill-tree")
        optional["job-object"] = _job_available()
    else:
        mechanisms.extend(["rlimits", "process-group"])
        optional["bwrap"] = _which("bwrap")
        optional["sandbox-exec"] = _which("sandbox-exec")
    return {
        "platform": sys.platform,
        "mechanisms": mechanisms,
        "optional": optional,
        "memory_enforced_by": "parent RSS monitor" + (
            " + Job Object" if os.name == "nt" and optional.get("job-object") else ""
        ),
        "network": "emulated only; no host network is requested by the emulator",
    }


def _which(name: str) -> bool:
    from shutil import which
    return which(name) is not None


# --- Windows Job Object -----------------------------------------------------

JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


def _job_available() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes
        return hasattr(ctypes, "WinDLL")
    except ImportError:  # pragma: no cover
        return False


def _win_types():
    import ctypes
    from ctypes import wintypes

    class LargeInteger(ctypes.Union):
        _fields_ = [("QuadPart", ctypes.c_longlong)]

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", LargeInteger),
            ("PerJobUserTimeLimit", LargeInteger),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    return ctypes, wintypes, LargeInteger, BasicLimits, IoCounters, ExtendedLimits


def _create_job(options: SandboxOptions) -> Optional[int]:
    if os.name != "nt":
        return None
    try:
        ctypes, wintypes, LargeInteger, BasicLimits, IoCounters, ExtendedLimits = _win_types()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
        ]
        info = ExtendedLimits()
        info.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_PROCESS_TIME
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        )
        info.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart = int(
            options.timeout * 10_000_000
        )
        # A venv launcher can be a small redirector that starts the real
        # interpreter as a child.  A limit of 1 would break such installs, so
        # keep a small allowance while still preventing process fan-out.
        info.BasicLimitInformation.ActiveProcessLimit = 8
        limit = options.memory_mb * 1024 * 1024
        info.ProcessMemoryLimit = limit
        info.JobMemoryLimit = limit
        ok = kernel32.SetInformationJobObject(
            job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info), ctypes.sizeof(info),
        )
        if not ok:
            _close_handle(int(job))
            return None
        return int(job)
    except (OSError, AttributeError, ValueError):
        return None


def _assign_job(job: int, child: subprocess.Popen) -> bool:
    try:
        ctypes, wintypes, _, _, _, _ = _win_types()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        handle = getattr(child, "_handle", None)
        if handle is None:
            return False
        return bool(kernel32.AssignProcessToJobObject(
            wintypes.HANDLE(job), wintypes.HANDLE(handle)
        ))
    except (OSError, AttributeError, ValueError):
        return False


def _terminate_job(job: int) -> None:
    try:
        ctypes, wintypes, _, _, _, _ = _win_types()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject(job, 1)
    except (OSError, AttributeError, ValueError):
        pass


def _close_handle(handle: int) -> None:
    try:
        ctypes, wintypes, _, _, _, _ = _win_types()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle(handle)
    except (OSError, AttributeError, ValueError):
        pass
