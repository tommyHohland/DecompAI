"""Loopback-only browser interface to the same analysis pipeline as the CLI."""
import json
import re
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .pipeline import analyze
from .sandbox.emulator import check_environment
from .static_analysis.supervisor import MAX_BYTES
from .ghidra import availability
from .ghidra.functions import decompile, load_request

WEB = Path(__file__).with_name("web")
ASSETS = {
    "/": ("index.html", "text/html"),
    "/app.css": ("app.css", "text/css"),
    "/call-graph.js": ("call-graph.js", "text/javascript"),
    "/app.js": ("app.js", "text/javascript"),
}
DOWNLOAD = re.compile(r"/reports/([a-f0-9]{32})/(report\.json|findings\.txt)")
SANDBOX_ASSET = re.compile(
    r"/sandbox/([a-f0-9]{32})/(sandbox\.json|events\.jsonl|summary\.txt|trace\.json"
    r"|raw/(?:worker\.json|stdout\.log|stderr\.log))"
)


def sandbox_mime(name):
    if name.endswith(".json"):
        return "application/json"
    if name == "events.jsonl":
        return "application/x-ndjson"
    return "text/plain"


class LocalServer(ThreadingHTTPServer):
    def __init__(self, port, out):
        super().__init__(("127.0.0.1", port), Handler)
        self.out = out.resolve()
        self.analysis_slot = threading.BoundedSemaphore(1)


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def reply(self, status, body, mime="application/json", download=None):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; "
                         "base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        self.end_headers()
        self.wfile.write(body)

    def error(self, status, message):
        self.reply(status, json.dumps({"error": message}, ensure_ascii=False).encode())

    def local_request(self):
        port = self.server.server_port
        host = self.headers.get("Host")
        if host not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            self.error(403, "Используйте локальный адрес, указанный при запуске.")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin != "http://" + host:
            self.error(403, "Запрос должен исходить из локального интерфейса.")
            return False
        return True

    def do_GET(self):
        if not self.local_request():
            return
        path = urlsplit(self.path).path
        if path in ASSETS:
            file, mime = ASSETS[path]
            self.reply(200, (WEB / file).read_bytes(), mime)
        elif path == "/api/engine":
            self.reply(200, json.dumps(availability(), ensure_ascii=False).encode())
        elif path == "/api/sandbox":
            self.reply(200, json.dumps(check_environment(), ensure_ascii=False).encode())
        else:
            match = DOWNLOAD.fullmatch(path)
            if match:
                run_id, name = match.groups()
                try:
                    body = (self.server.out / run_id / name).read_bytes()
                except OSError:
                    self.error(404, "Отчёт недоступен.")
                    return
                self.reply(200, body, "application/json" if name == "report.json" else "text/plain", name)
                return
            match = SANDBOX_ASSET.fullmatch(path)
            if match:
                run_id, name = match.groups()
                try:
                    body = (self.server.out / "sandbox" / run_id / name).read_bytes()
                except OSError:
                    self.error(404, "Отчёт песочницы недоступен.")
                    return
                self.reply(200, body, sandbox_mime(name))
                return
            self.error(404, "Страница не найдена.")

    def do_POST(self):
        if not self.local_request():
            return
        if self.path not in ("/api/analyze", "/api/decompile"):
            return self.error(404, "Неизвестная операция.")
        if self.headers.get("Content-Type") != "application/octet-stream":
            return self.error(415, "Ожидаются байты одного файла.")
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.error(411, "Не указан размер файла.")
        if size < 0 or self.headers.get("Transfer-Encoding"):
            return self.error(400, "Некорректный размер запроса.")
        if size > MAX_BYTES:
            return self.error(413, "Файл превышает лимит 32 МиБ.")
        function_request = self.path == "/api/decompile"
        if function_request:
            try:
                original, rva = load_request(self.server.out, self.headers.get("X-Report-Id", ""),
                                             self.headers.get("X-Function-RVA", ""))
            except FileNotFoundError:
                return self.error(404, "Исходный отчёт недоступен. Повторите углублённый анализ.")
            except (ValueError, OSError):
                return self.error(400, "Отчёт или RVA недоступны. Выберите внутреннюю функцию из углублённого отчёта.")
        if self.headers.get("X-Analysis-Profile", "standard") != "standard":
            return self.error(400, "Неизвестный профиль анализа.")
        mode = self.headers.get("X-Analysis-Mode", "quick")
        if mode not in ("quick", "deep"):
            return self.error(400, "Неизвестный режим анализа.")
        sandbox = self.headers.get("X-Sandbox", "0")
        if sandbox not in ("0", "1"):
            return self.error(400, "Некорректный параметр песочницы.")
        if sandbox == "1" and mode != "deep":
            return self.error(400, "Песочница доступна только вместе с углублённым анализом.")
        filename = unquote(self.headers.get("X-File-Name", "")).replace("\\", "/").split("/")[-1]
        if not function_request and (not filename or len(filename) > 255 or not filename.isprintable()):
            return self.error(400, "Некорректное имя файла.")
        if not self.server.analysis_slot.acquire(blocking=False):
            return self.error(409, "Идёт другой анализ. Повторите загрузку после его завершения.")
        try:
            with tempfile.TemporaryDirectory(prefix="decompai-upload-") as tmp:
                path = Path(tmp) / "upload.bin"
                with path.open("xb") as stream:
                    remaining = size
                    while remaining:
                        block = self.rfile.read(min(remaining, 256 * 1024))
                        if not block:
                            return self.error(400, "Загрузка файла прервана.")
                        stream.write(block)
                        remaining -= len(block)
                if function_request:
                    # Reload under the shared slot so concurrent requests cannot
                    # overwrite function code saved by an earlier request.
                    original, rva = load_request(self.server.out, self.headers.get("X-Report-Id", ""),
                                                 self.headers.get("X-Function-RVA", ""))
                    report = decompile(path, original, rva, Path(tmp), self.server.out)
                else:
                    report, _ = analyze(path, self.server.out, display_name=filename,
                                        deep=mode == "deep", sandbox=sandbox == "1")
        except ValueError as exc:
            return self.error(400, str(exc))
        except OSError:
            return self.error(500, "Не удалось прочитать загрузку или сохранить отчёт.")
        except Exception as exc:  # Unexpected analyzer failure must still answer the page.
            self.log_error("analysis failed: %s", type(exc).__name__)
            return self.error(500, "Внутренняя ошибка анализа.")
        finally:
            self.server.analysis_slot.release()
        self.reply(200, json.dumps(report, ensure_ascii=False).encode())


def serve(port, out, open_browser=True):
    with LocalServer(port, out) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        print(f"DecompAI · {url}  (Ctrl+C для остановки)", flush=True)
        if open_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
