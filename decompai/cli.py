"""Command-line entry point for DecompAI."""
import argparse
import json
import sys
from pathlib import Path

import psycopg

from . import database
from .pipeline import analyze
from .reporting import describe, safe
from .static_analysis.supervisor import MAX_BYTES


def main():
    parser = argparse.ArgumentParser(description="DecompAI — статический анализ Windows x86/x64 EXE")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("analyze", help="Проанализировать EXE и записать отчёты")
    scan.add_argument("file", type=Path)
    scan.add_argument("--out", type=Path, default=Path("out"))
    scan.add_argument("--static-only", action="store_true")
    scan.add_argument("--deep", action="store_true", help="Дополнить статику разбором Ghidra без запуска EXE")
    scan.add_argument("--trace", type=Path, help="Сопоставить адреса из нормализованной записи JSON с EXE")
    sandbox = commands.add_parser("sandbox", help="Изолированно эмулировать образец (без нативного запуска)")
    sandbox_commands = sandbox.add_subparsers(dest="sandbox_command", required=True)
    sandbox_check = sandbox_commands.add_parser("check", help="Проверить готовность песочницы")
    sandbox_check.add_argument("--json", action="store_true", help="Вывести результат в JSON")
    sandbox_run = sandbox_commands.add_parser("run", help="Запустить образец в эмуляторе")
    sandbox_run.add_argument("file", type=Path)
    sandbox_run.add_argument("--out", type=Path, default=Path("out"))
    sandbox_run.add_argument("--timeout", type=float, default=30.0,
                             help="Лимит эмуляции в секундах (по умолчанию 30)")
    sandbox_run.add_argument("--memory-mb", type=int, default=512,
                             help="Лимит RSS worker-процесса в МиБ (по умолчанию 512)")
    sandbox_run.add_argument("--api-calls", type=int, default=5000,
                             help="Лимит API-вызовов (по умолчанию 5000)")
    sandbox_run.add_argument("--events", type=int, default=5000,
                             help="Лимит событий в отчёте (по умолчанию 5000)")
    sandbox_run.add_argument("--deep", action="store_true",
                             help="Собирать память, покрытие и динамический код (медленнее)")
    sandbox_run.add_argument("--children", action="store_true",
                             help="Также эмулировать созданные процессы")
    sandbox_run.add_argument("--exports", action="store_true",
                             help="Также эмулировать экспорты PE")
    sandbox_run.add_argument("--no-dropped", action="store_true",
                             help="Не сохранять упавшие файлы")
    sandbox_show = sandbox_commands.add_parser("show", help="Показать сохранённый отчёт песочницы")
    sandbox_show.add_argument("run", type=Path, help="Каталог запуска или sandbox.json")
    sandbox_show.add_argument("--json", action="store_true", help="Вывести sandbox.json целиком")
    ui = commands.add_parser("ui", help="Открыть локальный интерфейс в браузере")
    ui.add_argument("--port", type=int, choices=range(0, 65536), metavar="PORT", default=8765)
    ui.add_argument("--out", type=Path, default=Path("out"))
    ui.add_argument("--no-browser", action="store_true", help="Только запустить локальный сервер")
    database.add_commands(commands)
    args = parser.parse_args()
    if args.command == "db":
        from .feeds import UpdateError
        try:
            print(json.dumps(database.command(args), ensure_ascii=False, indent=2))
        except UpdateError as exc:
            parser.exit(2, "Обновление баз не выполнено: " + safe(exc) + "\n")
        except (psycopg.Error, OSError, ValueError, KeyError) as exc:
            parser.exit(2, "Операция с базой завершилась ошибкой (" + type(exc).__name__ + ").\n")
        return 0
    if args.command == "sandbox":
        from .sandbox.cli import sandbox_command
        return sandbox_command(args)
    if args.command == "ui":
        from .ui import serve
        try:
            serve(args.port, args.out, not args.no_browser)
        except OSError as exc:
            parser.exit(2, "Не удалось запустить интерфейс: " + safe(exc) + "\n")
        return 0
    try:
        report, directory = analyze(args.file, args.out, args.static_only, args.trace, deep=args.deep)
    except OSError as exc:
        parser.exit(2, "Не удалось записать отчёт: " + safe(exc) + "\n")
    print(report["verdict"], "—", safe(report["reason"]))
    if report.get("classes"):
        print("Типы угроз (гипотезы): " + "; ".join(
            safe(item["name"]) + " — уверенность " + safe(item["confidence"]) for item in report["classes"]))
    else:
        print("Тип угрозы не установлен.")
    print(safe(directory / "report.json"))
    print(safe(directory / "findings.txt"))
    if "trace_error" in report:
        print("Запись событий пропущена: " + safe(report["trace_error"]), file=sys.stderr)
        return 2
    if report["stages"]["static"] == "failed":
        return 2
    return 0 if report["input_status"] == "supported" or report["route"] == "static_complete" else 2
