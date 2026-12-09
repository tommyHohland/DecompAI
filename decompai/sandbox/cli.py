"""CLI commands for the optional emulation sandbox."""
import json
import sys
from pathlib import Path

from .backend import SandboxError, SandboxOptions
from .emulator import check_environment, run_sandbox
from .report import read_sandbox_report


def _print_check(info):
    print("Песочница DecompAI: " + ("готова" if info["ready"] else "не готова"))
    print("Python: %s (%s)" % (
        info["python"]["version"],
        "подходит" if info["python"]["supported"] else "нужен 3.10+",
    ))
    speakeasy = info["speakeasy"]
    print("Speakeasy: " + (
        "установлен " + (speakeasy["version"] or "неизвестной версии")
        if speakeasy["installed"] else "не установлен"
    ))
    if speakeasy.get("import_error"):
        print("Ошибка импорта: " + speakeasy["import_error"])
    isolation = info["isolation"]
    print("Изоляция: " + ", ".join(isolation.get("mechanisms") or ["нет"]))
    print("Память: " + isolation.get("memory_enforced_by", "неизвестно"))
    print("Сеть: " + isolation.get("network", "имитация"))
    for note in info.get("notes") or []:
        print("Примечание: " + note)


def _run(args):
    options = SandboxOptions(
        timeout=args.timeout,
        memory_mb=args.memory_mb,
        api_calls=args.api_calls,
        events=args.events,
        deep=args.deep,
        children=args.children,
        exports=args.exports,
        keep_dropped=not args.no_dropped,
    )
    try:
        result = run_sandbox(args.file, args.out, options)
    except (SandboxError, ValueError, OSError) as exc:
        print("Песочница: " + str(exc), file=sys.stderr)
        return 2
    directory = Path(result.directory)
    summary = directory / "summary.txt"
    if summary.is_file():
        print(summary.read_text(encoding="utf-8", errors="replace"), end="")
    else:
        print("Песочница: " + str(result.report.get("status", "unknown")))
    print("Каталог: " + str(directory))
    print("События: " + str(directory / "events.jsonl"))
    print("Trace: " + str(directory / "trace.json"))
    return 0 if result.report.get("status") == "completed" else 2


def _show(args):
    try:
        report = read_sandbox_report(args.run)
    except (ValueError, OSError) as exc:
        print("Не удалось прочитать отчёт: " + str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    path = args.run
    if path.is_dir():
        summary = path / "summary.txt"
        if summary.is_file():
            print(summary.read_text(encoding="utf-8", errors="replace"), end="")
            return 0
    anti = report.get("anti_analysis") or {}
    limit = report.get("execution_limit") or {}
    status = str(report.get("status", ""))
    if limit:
        status += " (остановлено по лимиту"
        if limit.get("type"):
            status += ": " + str(limit["type"])
        if limit.get("api"):
            status += ", последний API: " + str(limit["api"])
        status += "; результаты частичные)"
    elif report.get("partial"):
        status += " (результаты частичные)"
    print("Файл: " + str(report.get("filename", "")))
    print("SHA-256: " + str(report.get("sha256", "")))
    print("Статус: " + status)
    print("Событий: %s | API: %s" % (report.get("event_count", 0), report.get("api_calls", 0)))
    print("Анти-анализ: " + (
        "недостаточно данных"
        if anti.get("data_status") == "insufficient" else
        "возможно (%s)" % anti.get("confidence") if anti.get("suspected")
        else "не обнаружено"
    ))
    for item in anti.get("reasons") or []:
        print("  - " + str(item.get("message", "")))
    return 0


def sandbox_command(args):
    if args.sandbox_command == "check":
        info = check_environment()
        if args.json:
            print(json.dumps(info, ensure_ascii=False, indent=2))
        else:
            _print_check(info)
        return 0 if info["ready"] else 2
    if args.sandbox_command == "run":
        return _run(args)
    if args.sandbox_command == "show":
        return _show(args)
    raise SystemExit("Неизвестная команда песочницы.")
