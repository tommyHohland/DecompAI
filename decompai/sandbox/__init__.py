"""Optional emulation sandbox for DecompAI.

The sandbox is deliberately separate from the static pipeline: it has no web
UI, no database and no native execution.  Speakeasy is imported only by the
worker process, so the base DecompAI installation keeps working without it.
"""
from .backend import SandboxError, SandboxLimitExceeded, SandboxOptions, SandboxUnavailable
from .emulator import check_environment, run_sandbox
from .report import read_sandbox_report

__all__ = [
    "SandboxError",
    "SandboxLimitExceeded",
    "SandboxOptions",
    "SandboxUnavailable",
    "check_environment",
    "read_sandbox_report",
    "run_sandbox",
]
