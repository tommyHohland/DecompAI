"""Run one sample in Speakeasy and write a self-contained report tree."""
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .backend import (
    MAX_SAMPLE_BYTES, SandboxError, SandboxOptions, SandboxResult, clean_text,
)
from .isolation import isolation_info, launch, rss_bytes
from .normalize import build_summary, build_trace, normalize_report
from .report import copy_log, write_events, write_json, write_raw_gzip

MONITOR_GRACE_SECONDS = 10.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _speakeasy_version() -> Optional[str]:
    try:
        from importlib.metadata import version
        return version("speakeasy-emulator")
    except Exception:
        return None


def check_environment() -> Dict[str, Any]:
    """Return a JSON-friendly readiness report for the optional sandbox."""
    python_ok = sys.version_info >= (3, 10)
    spec = None
    import_error = None
    try:
        spec = importlib.util.find_spec("speakeasy")
    except Exception as exc:
        import_error = clean_text("%s: %s" % (type(exc).__name__, exc), 512)
    if spec is not None and python_ok:
        try:
            importlib.import_module("speakeasy")
        except Exception as exc:
            import_error = clean_text("%s: %s" % (type(exc).__name__, exc), 512)
    version = _speakeasy_version() if spec is not None else None
    ready = bool(python_ok and spec is not None and not import_error)
    notes = []
    if not python_ok:
        notes.append("Speakeasy требует Python 3.10 или новее.")
    if spec is None:
        notes.append("Установите optional extra: pip install -e \".[sandbox]\".")
    if import_error:
        notes.append("Пакет найден, но импорт не удался: " + import_error)
    if ready:
        notes.append("Песочница запускается только в эмуляторе; нативный код не исполняется.")
    return {
        "ready": ready,
        "python": {
            "version": "%d.%d.%d" % sys.version_info[:3],
            "supported": python_ok,
        },
        "speakeasy": {
            "installed": spec is not None,
            "version": version,
            "import_error": import_error,
        },
        "isolation": isolation_info(),
        "limits": SandboxOptions().as_dict(),
        "notes": notes,
    }


def _snapshot(source: Path, target: Path) -> Tuple[str, int]:
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_NOFOLLOW", 0))
    try:
        descriptor = os.open(str(source), flags)
    except OSError as exc:
        raise SandboxError("Не удалось открыть образец: " + clean_text(exc, 256)) from exc
    with os.fdopen(descriptor, "rb") as reader:
        info = os.fstat(reader.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise SandboxError("На входе ожидается обычный файл.")
        if info.st_size > MAX_SAMPLE_BYTES:
            raise SandboxError("Образец превышает лимит %d МиБ." % (MAX_SAMPLE_BYTES // 1024 // 1024))
        digest = hashlib.sha256()
        size = 0
        try:
            with target.open("xb") as writer:
                while True:
                    block = reader.read(256 * 1024)
                    if not block:
                        break
                    size += len(block)
                    if size > MAX_SAMPLE_BYTES:
                        raise SandboxError("Во время чтения превышен лимит образца.")
                    digest.update(block)
                    writer.write(block)
        except OSError as exc:
            raise SandboxError("Не удалось скопировать образец: " + clean_text(exc, 256)) from exc
    return digest.hexdigest(), size


def _read_json(path: Path, limit: int) -> Optional[Dict[str, Any]]:
    if not path.is_file():
        return None
    try:
        if path.stat().st_size > limit:
            raise ValueError("JSON превышает лимит %d байт." % limit)
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError("Не удалось прочитать " + path.name + ": " + clean_text(exc, 256)) from exc
    return value if isinstance(value, dict) else None


def _log_tail(path: Path, limit: int = 400) -> str:
    """Return the end of a worker log for a crash report."""
    try:
        if not path.is_file():
            return ""
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - limit))
            data = handle.read()
    except OSError:
        return ""
    return clean_text(data.decode("utf-8", "replace").strip(), limit)


def _read_manifest(path: Path) -> List[Dict[str, Any]]:
    value = _read_json(path, 1024 * 1024)
    if value is None:
        return []
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _worker_command(package_root: Path, sample: Path, raw: Path,
                    meta: Path, options: Path) -> List[str]:
    bootstrap = ("import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); "
                 "runpy.run_module('decompai.sandbox.worker',run_name='__main__',alter_sys=True)")
    return [
        sys.executable, "-I", "-X", "utf8", "-c", bootstrap,
        str(package_root), str(sample), str(raw), str(meta), str(options),
    ]


def _monitor(guard, options: SandboxOptions, started: float) -> Tuple[Optional[str], int]:
    deadline = started + options.timeout + MONITOR_GRACE_SECONDS
    memory_limit = options.memory_mb * 1024 * 1024
    peak = 0
    while guard.child.poll() is None:
        current = rss_bytes(guard.child.pid)
        peak = max(peak, current)
        if current > memory_limit:
            guard.terminate()
            return "memory_limit", peak
        if time.monotonic() >= deadline:
            guard.terminate()
            return "timeout", peak
        time.sleep(0.05)
    return None, peak


def _execute(path: Path, out: Path, options: SandboxOptions,
             run_id: str, created_at: str, staging: Path) -> SandboxResult:
    raw_dir = staging / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    dropped_dir = staging / "dropped"
    dropped_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="decompai-sandbox-") as temporary:
        work = Path(temporary)
        sample = work / "sample.exe"
        sha256, size = _snapshot(path, sample)
        options_path = work / "options.json"
        raw_path = work / "speakeasy.json"
        meta_path = work / "worker.json"
        stdout_path = work / "stdout.log"
        stderr_path = work / "stderr.log"
        write_json(options_path, options.as_dict())
        package_root = Path(__file__).resolve().parents[2]
        command = _worker_command(package_root, sample, raw_path, meta_path, options_path)
        started = time.monotonic()
        reason = None
        peak = 0
        with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
            guard = launch(command, str(work), options, stdout, stderr)
            try:
                reason, peak = _monitor(guard, options, started)
            finally:
                guard.close()
                if guard.child.poll() is None:
                    try:
                        guard.child.wait(timeout=10)
                    except Exception:
                        guard.terminate()
        wall_time = time.monotonic() - started
        try:
            meta = _read_json(meta_path, 1024 * 1024) or {}
        except ValueError as exc:
            meta = {"status": "error", "error": clean_text(exc, 512)}
        try:
            report = _read_json(raw_path, options.max_raw_bytes) or {}
        except ValueError as exc:
            report = {}
            meta.setdefault("status", "error")
            meta.setdefault("error", clean_text(exc, 512))
        dropped = _read_manifest(work / "dropped" / "manifest.json")
        if not dropped and isinstance(meta.get("dropped"), list):
            dropped = [item for item in meta["dropped"] if isinstance(item, dict)]
        if (work / "dropped").is_dir():
            for item in (work / "dropped").iterdir():
                if item.is_file() and item.name != "manifest.json":
                    shutil.copy2(item, dropped_dir / item.name)
        warnings: List[str] = []
        errors: List[Dict[str, Any]] = []
        if reason == "timeout":
            status = "timeout"
            errors.append({"type": "parent_timeout", "message": "Истекло время эмуляции."})
        elif reason == "memory_limit":
            status = "memory_limit"
            errors.append({"type": "parent_memory_limit",
                           "message": "Превышен лимит памяти %d МиБ." % options.memory_mb})
        elif meta.get("status") == "completed":
            status = "completed"
        elif meta.get("status") == "unavailable":
            status = "unavailable"
            errors.append({"type": "unavailable", "message": meta.get("error", "Speakeasy недоступен.")})
        else:
            status = "failed"
            if meta.get("error"):
                errors.append({"type": meta.get("status", "error"),
                               "message": meta.get("error")})
            else:
                detail = _log_tail(stderr_path)
                message = "Эмулятор завершился неожиданно"
                if guard.child.returncode is not None:
                    message += " (код %s)" % guard.child.returncode
                if detail:
                    message += ": " + detail
                errors.append({"type": "worker_failure", "message": message})
        if meta.get("warning"):
            warnings.append(clean_text(meta["warning"], 512))
        if guard.child.returncode not in (0, None) and status == "completed":
            warnings.append("Worker завершился с кодом %s." % guard.child.returncode)
        if raw_path.is_file():
            try:
                write_raw_gzip(raw_path, raw_dir / "speakeasy.json.gz")
            except OSError as exc:
                warnings.append("Не удалось сжать сырой отчёт: " + clean_text(exc, 256))
        if copy_log(stdout_path, raw_dir / "stdout.log"):
            warnings.append("stdout.log обрезан.")
        if copy_log(stderr_path, raw_dir / "stderr.log"):
            warnings.append("stderr.log обрезан.")
        write_json(raw_dir / "worker.json", meta)
        backend_version = meta.get("speakeasy_version") or _speakeasy_version() or "unknown"
        sandbox, events = normalize_report(
            report, options,
            sha256=sha256, filename=path.name, size=size, run_id=run_id,
            created_at=created_at, backend_version=backend_version, status=status,
            wall_time=wall_time, worker_meta=meta, dropped_manifest=dropped,
            isolation=isolation_info(), warnings=warnings, errors=errors,
        )
        sandbox["peak_rss_bytes"] = peak
        sandbox["worker_returncode"] = guard.child.returncode
        trace = build_trace(sha256, events, run_id, report=report)
        write_events(staging / "events.jsonl", events)
        write_json(staging / "trace.json", trace)
        (staging / "summary.txt").write_text(build_summary(sandbox, events),
                                             encoding="utf-8", errors="backslashreplace")
        write_json(staging / "sandbox.json", sandbox)
    destination = out / "sandbox" / run_id
    staging.rename(destination)
    return SandboxResult(run_id=run_id, directory=str(destination),
                         report=sandbox, events=events)


def _failure_report(path: Path, out: Path, options: SandboxOptions,
                    run_id: str, created_at: str, staging: Path,
                    exc: Exception) -> SandboxResult:
    message = clean_text("%s: %s" % (type(exc).__name__, exc), 1024)
    sandbox, events = normalize_report(
        {}, options, sha256="", filename=path.name, size=0, run_id=run_id,
        created_at=created_at, backend_version=_speakeasy_version() or "unknown",
        status="failed", wall_time=0.0,
        isolation=isolation_info(),
        warnings=["Песочница не смогла завершить запуск."],
        errors=[{"type": "sandbox_failure", "message": message}],
    )
    (staging / "raw").mkdir(parents=True, exist_ok=True)
    (staging / "dropped").mkdir(parents=True, exist_ok=True)
    write_events(staging / "events.jsonl", events)
    write_json(staging / "trace.json", build_trace("", events, run_id))
    (staging / "summary.txt").write_text(build_summary(sandbox, events),
                                         encoding="utf-8", errors="backslashreplace")
    write_json(staging / "sandbox.json", sandbox)
    destination = out / "sandbox" / run_id
    staging.rename(destination)
    return SandboxResult(run_id=run_id, directory=str(destination),
                         report=sandbox, events=events)


def run_sandbox(path, out="out", options: Optional[SandboxOptions] = None) -> SandboxResult:
    """Emulate one PE and write ``out/sandbox/<run_id>``."""
    options = (options or SandboxOptions()).validate()
    source = Path(path)
    if not source.is_file():
        raise SandboxError("Образец не найден: " + clean_text(source, 256))
    destination_root = Path(out)
    try:
        (destination_root / "sandbox").mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SandboxError("Не удалось создать каталог отчёта: " + clean_text(exc, 256)) from exc
    run_id = uuid.uuid4().hex
    created_at = _utc_now()
    staging = destination_root / "sandbox" / (".pending-" + run_id)
    try:
        staging.mkdir(mode=0o700)
    except OSError as exc:
        raise SandboxError("Не удалось создать временный каталог: " + clean_text(exc, 256)) from exc
    try:
        return _execute(source, destination_root, options, run_id, created_at, staging)
    except SandboxError:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    except Exception as exc:
        try:
            return _failure_report(source, destination_root, options, run_id,
                                   created_at, staging, exc)
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise SandboxError("Песочница завершилась ошибкой: " + clean_text(exc, 512)) from exc

