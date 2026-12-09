"""Private emulator worker.

The parent starts this module in an isolated interpreter.  It loads the sample
only into Speakeasy's emulated address space and writes a raw report; it never
executes the sample on the host.
"""
import base64
import hashlib
import json
import os
import sys
import time
import traceback
import zlib
from pathlib import Path

from .backend import SandboxOptions, clean_text
from .config import build_config

MAX_ARTIFACT_BYTES = 16 * 1024 * 1024


def _write_json(path: Path, value) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8", errors="backslashreplace",
    )
    os.replace(str(temporary), str(path))


def _decode_artifact(data, ref, limit):
    item = data.get(ref) if isinstance(data, dict) and isinstance(ref, str) else None
    if not isinstance(item, dict):
        return None, "нет встроенных данных"
    if item.get("compression") != "zlib" or item.get("encoding") != "base64":
        return None, "неизвестное кодирование"
    raw = item.get("data")
    if not isinstance(raw, str) or len(raw) > MAX_ARTIFACT_BYTES:
        return None, "слишком большой артефакт"
    try:
        compressed = base64.b64decode(raw, validate=True)
        unpack = zlib.decompressobj()
        payload = unpack.decompress(compressed, limit + 1)
        if len(payload) > limit or unpack.unconsumed_tail:
            return None, "превышен лимит распаковки"
        payload += unpack.flush()
    except (ValueError, zlib.error):
        return None, "ошибка распаковки"
    if len(payload) > limit:
        return None, "превышен лимит распаковки"
    return payload, ""


def extract_dropped(report, directory: Path, options: SandboxOptions):
    """Write dropped files under fixed .bin names, never their original names."""
    directory.mkdir(parents=True, exist_ok=True)
    data = report.get("data") if isinstance(report.get("data"), dict) else {}
    manifest = []
    total = 0
    count = 0
    seen = set()
    for run in report.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for item in run.get("dropped_files") or []:
            if not isinstance(item, dict):
                continue
            path = clean_text(item.get("path"), 512)
            sha256 = clean_text(item.get("sha256"), 64)
            key = (path, sha256)
            if key in seen:
                continue
            seen.add(key)
            count += 1
            size = item.get("size") if isinstance(item.get("size"), int) else 0
            entry = {
                "path": path,
                "size": size,
                "sha256": sha256,
                "stored": False,
                "stored_name": None,
                "reason": "",
            }
            if not options.keep_dropped:
                entry["reason"] = "сохранение отключено"
                manifest.append(entry)
                continue
            if len(manifest) >= options.max_dropped_files:
                entry["reason"] = "превышен лимит числа файлов"
                manifest.append(entry)
                continue
            if size <= 0:
                entry["reason"] = "пустой файл"
                manifest.append(entry)
                continue
            if size > options.max_dropped_file_bytes:
                entry["reason"] = "файл больше лимита"
                manifest.append(entry)
                continue
            if total + size > options.max_dropped_bytes:
                entry["reason"] = "превышен общий лимит"
                manifest.append(entry)
                continue
            payload, reason = _decode_artifact(data, item.get("data_ref"), size)
            if payload is None:
                entry["reason"] = reason
                manifest.append(entry)
                continue
            if hashlib.sha256(payload).hexdigest() != sha256.lower():
                entry["reason"] = "SHA-256 не совпал"
                manifest.append(entry)
                continue
            name = "drop-%04d.bin" % count
            (directory / name).write_bytes(payload)
            total += len(payload)
            entry.update(stored=True, stored_name=name)
            manifest.append(entry)
    _write_json(directory / "manifest.json", manifest)
    return manifest


def run(options_path: Path, sample_path: Path, raw_path: Path, meta_path: Path) -> int:
    started = time.monotonic()
    meta = {
        "status": "error",
        "error": "",
        "warning": "",
        "elapsed_seconds": 0.0,
        "raw_bytes": 0,
        "speakeasy_version": None,
        "dropped": [],
    }
    try:
        options = SandboxOptions(**json.loads(options_path.read_text(encoding="utf-8")))
        options.validate()
        try:
            import speakeasy
        except Exception as exc:
            meta["status"] = "unavailable"
            meta["error"] = "Speakeasy недоступен: " + clean_text(exc, 512)
            _write_json(meta_path, meta)
            return 2
        try:
            from importlib.metadata import version
            meta["speakeasy_version"] = version("speakeasy-emulator")
        except Exception:
            meta["speakeasy_version"] = "unknown"
        config = build_config(options, sample_path.name)
        emulator = speakeasy.Speakeasy(config=config, auto_mount=False)
        try:
            module = emulator.load_module(str(sample_path))
            emulator.run_module(module)
            payload = emulator.get_json_report()
            raw_size = len(payload.encode("utf-8"))
            meta["raw_bytes"] = raw_size
            if raw_size > options.max_raw_bytes:
                meta["status"] = "error"
                meta["error"] = "Сырой отчёт превышает лимит %d байт." % options.max_raw_bytes
                _write_json(raw_path, {"report_version": "unknown", "runs": [],
                                       "errors": [{"type": "raw_report_too_large",
                                                   "message": meta["error"]}]})
            else:
                raw_path.write_text(payload, encoding="utf-8", errors="backslashreplace")
                parsed = json.loads(payload)
                try:
                    manifest = extract_dropped(parsed, raw_path.parent / "dropped", options)
                except Exception as exc:
                    meta["warning"] = "Не удалось сохранить упавшие файлы: " + clean_text(exc, 512)
                    manifest = []
                meta["dropped"] = manifest
                meta["status"] = "completed"
        finally:
            try:
                emulator.shutdown()
            except Exception:
                pass
    except Exception as exc:
        meta["status"] = "error"
        meta["error"] = clean_text("%s: %s" % (type(exc).__name__, exc), 1024)
        meta["traceback"] = clean_text(traceback.format_exc(), 4096)
    meta["elapsed_seconds"] = round(time.monotonic() - started, 3)
    _write_json(meta_path, meta)
    return 0 if meta["status"] == "completed" else 3


def main() -> int:
    if len(sys.argv) != 5:
        print("usage: worker SAMPLE RAW META OPTIONS", file=sys.stderr)
        return 2
    sample, raw, meta, options = (Path(value) for value in sys.argv[1:])
    return run(options, sample, raw, meta)


if __name__ == "__main__":
    sys.exit(main())
