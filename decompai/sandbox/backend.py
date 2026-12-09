"""Shared sandbox types and errors.

This module stays importable on Python 3.9: only the worker imports Speakeasy,
which needs Python 3.10 or newer.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

MAX_SAMPLE_BYTES = 64 * 1024 * 1024
MAX_RAW_BYTES = 32 * 1024 * 1024
MAX_DROPPED_BYTES = 32 * 1024 * 1024
MAX_DROPPED_FILE_BYTES = 10 * 1024 * 1024
MAX_DROPPED_FILES = 64
MAX_LOG_BYTES = 1024 * 1024


class SandboxError(Exception):
    """A sandbox run could not be completed."""


class SandboxUnavailable(SandboxError):
    """The optional emulator or a required platform feature is missing."""


class SandboxLimitExceeded(SandboxError):
    """The worker exceeded a wall-clock, memory or output limit."""


@dataclass(frozen=True)
class SandboxOptions:
    """Resource limits and report switches for one emulation run."""

    timeout: float = 30.0
    memory_mb: int = 512
    api_calls: int = 5000
    events: int = 5000
    deep: bool = False
    children: bool = False
    exports: bool = False
    keep_dropped: bool = True
    max_raw_bytes: int = MAX_RAW_BYTES
    max_dropped_bytes: int = MAX_DROPPED_BYTES
    max_dropped_file_bytes: int = MAX_DROPPED_FILE_BYTES
    max_dropped_files: int = MAX_DROPPED_FILES

    def validate(self) -> "SandboxOptions":
        if not 0 < self.timeout <= 600:
            raise ValueError("Тайм-аут песочницы должен быть от 1 до 600 секунд.")
        if not 64 <= self.memory_mb <= 8192:
            raise ValueError("Лимит памяти песочницы должен быть от 64 до 8192 МиБ.")
        if not 0 <= self.api_calls <= 1000000:
            raise ValueError("Лимит API-вызовов должен быть от 0 до 1 000 000.")
        if not 1 <= self.events <= 100000:
            raise ValueError("Лимит событий должен быть от 1 до 100 000.")
        if not 1 <= self.max_dropped_files <= 1024:
            raise ValueError("Лимит числа упавших файлов должен быть от 1 до 1024.")
        return self

    def as_dict(self) -> Dict[str, Any]:
        return {
            "timeout": self.timeout,
            "memory_mb": self.memory_mb,
            "api_calls": self.api_calls,
            "events": self.events,
            "deep": self.deep,
            "children": self.children,
            "exports": self.exports,
            "keep_dropped": self.keep_dropped,
        }


@dataclass
class SandboxResult:
    """In-memory result returned by a completed or failed run."""

    run_id: str
    directory: str
    report: Dict[str, Any]
    events: List[Dict[str, Any]] = field(default_factory=list)


def clean_text(value: Any, limit: int = 512) -> str:
    """Make untrusted report text printable and bounded."""
    if value is None:
        return ""
    text = str(value).replace("\x00", "\\0")
    text = "".join(ch if ch.isprintable() else "\\x%02x" % ord(ch) for ch in text)
    return text[:limit]


def as_int(value: Any, default: Optional[int] = None) -> Optional[int]:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return default
    return default
