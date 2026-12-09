"""Write and read the on-disk sandbox report tree."""
import gzip
import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable

from .backend import MAX_LOG_BYTES


def _atomic_text(path: Path, text: str) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8", errors="backslashreplace")
    os.replace(str(temporary), str(path))


def write_json(path: Path, value: Any) -> None:
    _atomic_text(path, json.dumps(value, ensure_ascii=False, indent=2,
                                  sort_keys=True) + "\n")


def write_events(path: Path, events: Iterable[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", errors="backslashreplace", newline="\n") as stream:
        for event in events:
            stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":")))
            stream.write("\n")


def write_raw_gzip(source: Path, target: Path) -> None:
    with source.open("rb") as reader, gzip.open(target, "wb", compresslevel=6) as writer:
        while True:
            block = reader.read(256 * 1024)
            if not block:
                break
            writer.write(block)


def copy_log(source: Path, target: Path, limit: int = MAX_LOG_BYTES) -> bool:
    """Copy at most limit bytes; return True when the log was truncated."""
    target.parent.mkdir(parents=True, exist_ok=True)
    truncated = False
    written = 0
    with target.open("wb") as writer:
        if source.is_file():
            with source.open("rb") as reader:
                while written < limit:
                    block = reader.read(min(256 * 1024, limit - written))
                    if not block:
                        break
                    writer.write(block)
                    written += len(block)
                if reader.read(1):
                    truncated = True
    if truncated:
        with target.open("ab") as writer:
            writer.write(b"\n[DecompAI: log truncated]\n")
    return truncated


def read_sandbox_report(path: Path) -> Dict[str, Any]:
    if path.is_dir():
        path = path / "sandbox.json"
    if not path.is_file():
        raise ValueError("Файл sandbox.json не найден.")
    if path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("Файл sandbox.json превышает 8 МиБ.")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError("Не удалось прочитать sandbox.json.") from exc
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("Ожидается sandbox.json схемы 1.")
    return value
