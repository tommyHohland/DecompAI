"""Turn a Speakeasy report into bounded, traceable DecompAI events."""
import base64
import json
import zlib
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .backend import SandboxOptions, as_int, clean_text
from .describe import annotate_events

EVENT_TYPES = {
    "api": ("api", "call"),
    "process_create": ("process", "create"),
    "mem_alloc": ("memory", "alloc"),
    "mem_write": ("memory", "write"),
    "mem_read": ("memory", "read"),
    "mem_protect": ("memory", "protect"),
    "mem_free": ("memory", "free"),
    "module_load": ("module", "load"),
    "thread_create": ("thread", "create"),
    "thread_inject": ("thread", "inject"),
    "file_create": ("file", "create"),
    "file_open": ("file", "open"),
    "file_read": ("file", "read"),
    "file_write": ("file", "write"),
    "file_delete": ("file", "delete"),
    "directory_create": ("file", "directory_create"),
    "directory_delete": ("file", "directory_delete"),
    "reg_open_key": ("registry", "open_key"),
    "reg_create_key": ("registry", "create_key"),
    "reg_read_value": ("registry", "read_value"),
    "reg_write_value": ("registry", "write_value"),
    "reg_list_subkeys": ("registry", "list_subkeys"),
    "reg_delete_key": ("registry", "delete_key"),
    "reg_delete_value": ("registry", "delete_value"),
    "net_dns": ("network", "dns"),
    "net_traffic": ("network", "traffic"),
    "net_http": ("network", "http"),
    "exception": ("exception", "raise"),
}

TRACE_KINDS = {
    ("file", "create"): "file_change",
    ("file", "write"): "file_change",
    ("file", "delete"): "file_change",
    ("file", "directory_create"): "file_change",
    ("file", "directory_delete"): "file_change",
    ("file", "drop"): "file_change",
    ("registry", "create_key"): "registry_change",
    ("registry", "write_value"): "registry_change",
    ("registry", "delete_key"): "registry_change",
    ("registry", "delete_value"): "registry_change",
    ("process", "create"): "process_create",
    ("thread", "inject"): "process_access",
    ("memory", "write"): "process_access",
    ("memory", "read"): "process_access",
    ("network", "dns"): "network_connection",
    ("network", "traffic"): "network_connection",
    ("network", "http"): "network_connection",
}

TIMING_APIS = (
    "sleep", "ntdelayexecution", "gettickcount", "queryperformancecounter",
    "timegettime", "waitforsingleobject",
)
PROBING_APIS = (
    "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
    "outputdebugstring", "getsysteminfo", "globalmemorystatusex", "getversionex",
    "getcomputername", "getusername", "getadaptersinfo", "enumsystemfirmwaretables",
    "getsystemfirmwaretable", "createtoolhelp32snapshot", "findwindow",
    "getforegroundwindow", "getmodulefilename",
)
UNSUPPORTED_MARKERS = (
    "unsupported", "not supported", "unimplemented", "invalid instruction",
    "invalid_instruction", "unsupported_cpu_feature", "unknown api",
)
LIMIT_ERROR_TYPES = {
    "per_run_time_limit", "total_time_limit", "instruction_limit",
    "api_call_limit", "api_loop_limit", "memory_limit",
    "parent_timeout", "parent_memory_limit",
}
LIMIT_MARKERS = (
    "timeout", "per_run_time_limit", "total_time_limit", "api_call_limit",
    "api_loop_limit", "instruction_limit", "memory_limit",
)


def _text(value: Any, limit: int = 512) -> str:
    return clean_text(value, limit)


def _addr(value: Any) -> Optional[str]:
    number = as_int(value)
    if number is None or number < 0:
        return None
    return "0x%x" % number


def _artifact(data: Dict[str, Any], ref: Any, limit: int = 256) -> Dict[str, Any]:
    """Safely preview one compressed report artifact."""
    if not isinstance(ref, str) or ref not in data:
        return {}
    item = data.get(ref)
    if not isinstance(item, dict) or item.get("compression") != "zlib" \
            or item.get("encoding") != "base64":
        return {}
    raw = item.get("data")
    if not isinstance(raw, str) or len(raw) > 4 * 1024 * 1024:
        return {}
    try:
        compressed = base64.b64decode(raw, validate=True)
        unpack = zlib.decompressobj()
        head = unpack.decompress(compressed, limit + 1)
    except (ValueError, zlib.error):
        return {}
    head = head[:limit]
    if head and sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13)) >= len(head) * 0.8:
        preview = head.decode("utf-8", "replace")
    else:
        preview = head.hex(" ")
    size = as_int(item.get("size"), len(head)) or len(head)
    return {"data_size": size, "data_preview": _text(preview, limit)}


def _pos(ev: Dict[str, Any]) -> Dict[str, Any]:
    pos = ev.get("pos")
    if not isinstance(pos, dict):
        return {}
    result = {}
    for key in ("pid", "tid"):
        value = as_int(pos.get(key))
        if value is not None:
            result[key] = value
    pc = _addr(pos.get("pc"))
    if pc:
        result["pc"] = pc
    return result


def _details(ev: Dict[str, Any], data: Dict[str, Any]) -> Dict[str, Any]:
    details: Dict[str, Any] = {}
    name = ev.get("event")
    for key in (
        "handle", "size", "value_name", "permissions", "base", "proto", "server",
        "port", "method", "type", "exception_code", "address", "instruction",
        "pc_module", "pc_offset", "command_line", "path", "name", "sha256",
        "query", "response", "url",
    ):
        value = ev.get(key)
        if value is not None:
            details[key] = value if isinstance(value, (int, float, bool)) else _text(value, 512)
    for key in ("open_flags", "access_flags"):
        value = ev.get(key)
        if isinstance(value, list):
            details[key] = [_text(item, 64) for item in value[:16]]
    if name == "api":
        args = []
        for arg in (ev.get("args") or [])[:16]:
            if not isinstance(arg, dict):
                continue
            item = {
                "name": _text(arg.get("name"), 64),
                "type": _text(arg.get("type"), 32),
                "display": _text(arg.get("display"), 256),
            }
            value = as_int(arg.get("value"))
            if value is not None:
                item["value"] = value
            args.append(item)
        details["args"] = args
        for key in ("return_value", "return_address", "calls"):
            value = ev.get(key)
            if value is not None:
                details[key] = value
    for key in ("data_ref",):
        if ev.get(key):
            details.update(_artifact(data, ev[key]))
    return details


def normalize_event(run_index: int, ev: Dict[str, Any], seq: int,
                    data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(ev, dict):
        return None
    raw_type = ev.get("event")
    if not isinstance(raw_type, str):
        return None
    kind = EVENT_TYPES.get(raw_type)
    if kind is None:
        return None
    event_type, action = kind
    subject = ""
    if raw_type == "api":
        subject = _text(ev.get("api_name"), 256)
    elif raw_type in ("net_dns",):
        subject = _text(ev.get("query"), 256)
    elif raw_type in ("net_traffic", "net_http"):
        server = _text(ev.get("server"), 200)
        port = as_int(ev.get("port"))
        subject = server + (":" + str(port) if port is not None else "")
    elif raw_type == "exception":
        subject = _text(ev.get("exception_code"), 64)
    elif raw_type == "module_load":
        subject = _text(ev.get("name") or ev.get("path"), 256)
    else:
        subject = _text(ev.get("path"), 256)
    result = {
        "seq": seq,
        "run": run_index,
        "type": event_type,
        "action": action,
        "subject": subject,
    }
    result.update(_pos(ev))
    details = _details(ev, data)
    if details:
        result["details"] = details
    return result


def _run_events(report: Dict[str, Any]) -> Iterable[Tuple[int, Dict[str, Any]]]:
    runs = report.get("runs")
    if not isinstance(runs, list):
        return
    for index, run in enumerate(runs):
        if not isinstance(run, dict):
            continue
        for ev in run.get("events") or []:
            if isinstance(ev, dict):
                yield index, ev


def _error_items(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    result = []
    for item in report.get("errors") or []:
        if isinstance(item, dict):
            result.append(item)
    for run in report.get("runs") or []:
        if isinstance(run, dict) and isinstance(run.get("error"), dict):
            result.append(run["error"])
    return result


def _error_text(report: Dict[str, Any]) -> str:
    parts = []
    for item in _error_items(report):
        for key in ("type", "message", "api_name", "context_summary"):
            if item.get(key):
                parts.append(str(item[key]))
    return " ".join(parts).lower()


def _limit_error(report: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the first raw run error that stopped emulation at a limit."""
    for item in _error_items(report):
        kind = str(item.get("type") or "").strip().lower()
        if kind in LIMIT_ERROR_TYPES:
            return item
    return None


def _limit_text(item: Dict[str, Any]) -> str:
    kind = _text(item.get("type"), 128) or "execution_limit"
    parts = ["Эмуляция остановлена по лимиту " + kind]
    value = as_int(item.get("limit"))
    if value is not None:
        parts.append("значение %d" % value)
    api = _text(item.get("last_api") or item.get("api_name"), 256)
    if api:
        parts.append("последний API: " + api)
    return ", ".join(parts) + "."


def _execution_limit(report: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    item = _limit_error(report)
    if item is None:
        return None
    kind = _text(item.get("type"), 128).lower()
    return {
        "type": kind,
        "limit": as_int(item.get("limit")),
        "api": _text(item.get("last_api") or item.get("api_name"), 256) or None,
        "pc": _addr(item.get("pc")),
        "message": _text(item.get("message"), 512) or _limit_text(item),
    }


def _execution_started(report: Dict[str, Any]) -> bool:
    """Whether Speakeasy produced evidence that the program actually ran."""
    for run in report.get("runs") or []:
        if not isinstance(run, dict):
            continue
        events = run.get("events")
        if isinstance(events, list) and events:
            return True
        if as_int(run.get("api_call_count"), 0) or as_int(run.get("instruction_count"), 0):
            return True
        error = run.get("error")
        if isinstance(error, dict) \
                and str(error.get("type") or "").strip().lower() in LIMIT_ERROR_TYPES:
            return True
    return False


def _api_calls(report: Dict[str, Any]) -> int:
    total = 0
    for run in report.get("runs") or []:
        if isinstance(run, dict):
            value = as_int(run.get("api_call_count"), 0) or 0
            total += value
    return total


def _runtime(report: Dict[str, Any], fallback: float) -> float:
    value = report.get("emulation_total_runtime")
    if isinstance(value, (int, float)) and value >= 0:
        return float(value)
    return float(fallback)


def _counts(events: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = Counter(ev["type"] for ev in events)
    return {key: counts.get(key, 0) for key in (
        "api", "file", "registry", "process", "thread", "memory",
        "module", "network", "exception", "error",
    )}


def _interaction_count(counts: Dict[str, int]) -> int:
    return sum(counts.get(key, 0) for key in ("file", "registry", "process", "network"))


def _matching_apis(events: List[Dict[str, Any]], needles: Tuple[str, ...]) -> List[str]:
    found = set()
    for ev in events:
        if ev.get("type") != "api":
            continue
        name = str(ev.get("subject") or "").lower()
        if any(needle in name for needle in needles):
            found.add(name)
    return sorted(found)


def anti_analysis(report: Dict[str, Any], events: List[Dict[str, Any]],
                  counts: Dict[str, int], api_calls: int, runtime: float,
                  started: bool = True) -> Dict[str, Any]:
    interactions = _interaction_count(counts)
    timing = _matching_apis(events, TIMING_APIS)
    probing = _matching_apis(events, PROBING_APIS)
    error_text = _error_text(report)
    unsupported = any(marker in error_text for marker in UNSUPPORTED_MARKERS)
    limit_hit = any(marker in error_text for marker in LIMIT_MARKERS)
    caveats = [
        "Speakeasy — эмулятор, а не настоящая Windows; часть API, упаковщиков и инструкций не поддерживается.",
        "Отсутствие событий не доказывает безопасность: образец мог не запуститься или использовать неподдерживаемую функцию.",
        "Сеть имитируется: реальные DNS-запросы и соединения с интернетом не выполняются.",
    ]
    if unsupported:
        caveats.append("Ошибки unsupported_api и unsupported_cpu_feature относятся к ограничениям эмулятора, "
                       "а не обязательно к защите от анализа.")
    if limit_hit:
        caveats.append("Достигнутый лимит мог скрыть часть поведения; при необходимости увеличьте тайм-аут или лимит API.")

    # A missing emulator or a program that never started says nothing about the
    # sample's behaviour.  Keep that separate from an anti-analysis verdict.
    if not started:
        caveats.append("Speakeasy не запустила программу, поэтому поведение образца не наблюдалось.")
        return {
            "suspected": False,
            "confidence": "none",
            "data_status": "insufficient",
            "summary": "Недостаточно данных",
            "reasons": [{
                "code": "insufficient_data",
                "message": "Speakeasy не запустила программу; судить об анти-анализе нельзя.",
                "severity": "caveat",
            }],
            "caveats": caveats,
            "recommendation": "Проверить готовность песочницы и повторить запуск; "
                              "без выполнения программы поведение не оценено.",
            "metrics": {
                "started": False,
                "interactions": interactions,
                "api_calls": api_calls,
                "runtime_seconds": round(runtime, 3),
                "timing_apis": timing,
                "probing_apis": probing,
                "unsupported": unsupported,
                "limit_reached": limit_hit,
            },
        }

    reasons: List[Dict[str, str]] = []

    def reason(code: str, message: str, severity: str = "info") -> None:
        reasons.append({"code": code, "message": message, "severity": severity})

    if interactions == 0:
        reason(
            "no_system_interaction",
            "Не создано файловых, реестровых, сетевых и процессных событий.",
            "warning",
        )
    if runtime < 1.0:
        reason("short_runtime", "Программа завершилась почти сразу.", "info")
    if api_calls < 5:
        reason("few_api_calls", "Сделано очень мало API-вызовов.", "info")
    if timing:
        reason("timing_api", "Обнаружены API, связанные с задержками и таймерами: "
               + ", ".join(timing[:8]) + ".", "warning")
    if probing:
        reason("environment_probing", "Обнаружены API, которые часто используют для проверки окружения: "
               + ", ".join(probing[:8]) + ".", "warning")
    if unsupported:
        reason("unsupported_api", "В отчёте есть ошибки неподдерживаемых API или инструкций.", "caveat")
    if limit_hit:
        reason("execution_limit", "Эмуляция остановлена по лимиту времени, API или инструкций.", "caveat")

    # A limit explains the absence of interactions; it is not a sample signal.
    suspected = (interactions == 0 and not limit_hit) or bool(timing) or bool(probing)
    if suspected:
        if interactions == 0 and not limit_hit and api_calls >= 10 and runtime >= 1.0:
            confidence = "medium"
        elif timing and probing:
            confidence = "medium"
        else:
            confidence = "low"
    else:
        confidence = "none"

    return {
        "suspected": suspected,
        "confidence": confidence,
        "data_status": "sufficient",
        "summary": "возможно" if suspected else "не обнаружено",
        "reasons": reasons,
        "caveats": caveats,
        "recommendation": (
            "Повторить запуск во внешней одноразовой VM или на отдельной машине."
            if suspected else
            "Просмотреть events.jsonl и при необходимости повторить запуск с профилем --deep."
        ),
        "metrics": {
            "started": True,
            "interactions": interactions,
            "api_calls": api_calls,
            "runtime_seconds": round(runtime, 3),
            "timing_apis": timing,
            "probing_apis": probing,
            "unsupported": unsupported,
            "limit_reached": limit_hit,
        },
    }


def _unique(events: List[Dict[str, Any]], types: Tuple[str, ...],
            actions: Optional[Tuple[str, ...]] = None, limit: int = 8) -> List[str]:
    values = []
    seen = set()
    for ev in events:
        if ev.get("type") not in types:
            continue
        if actions and ev.get("action") not in actions:
            continue
        text = ev.get("description") or ev.get("subject")
        if not text or text in seen:
            continue
        seen.add(text)
        values.append(text)
        if len(values) >= limit:
            break
    return values


def _top_apis(events: List[Dict[str, Any]], limit: int = 8) -> List[Tuple[str, int]]:
    counts = Counter(ev.get("subject", "") for ev in events if ev.get("type") == "api")
    return [(name, count) for name, count in counts.most_common(limit) if name]


def build_summary(sandbox: Dict[str, Any], events: List[Dict[str, Any]]) -> str:
    anti = sandbox.get("anti_analysis") or {}
    counts = sandbox.get("counts") or {}
    status = _text(sandbox.get("status"))
    limit = sandbox.get("execution_limit") or {}
    if limit:
        status += " — эмуляция остановлена по лимиту " \
            + (_text(limit.get("type"), 128) or "execution_limit")
        if limit.get("limit") is not None:
            status += " (значение %s)" % limit.get("limit")
        if limit.get("api"):
            status += ", последний API: " + _text(limit.get("api"), 160)
        status += "; результаты частичные"
    elif sandbox.get("partial"):
        status += " — результаты частичные"
    elif sandbox.get("data_status") == "insufficient":
        status += " — данных о выполнении программы нет"
    lines = [
        "DecompAI | песочница (эмуляция)",
        "Файл: " + _text(sandbox.get("filename")),
        "SHA-256: " + _text(sandbox.get("sha256") or "не вычислен"),
        "Статус: " + status,
        "Backend: " + _text((sandbox.get("backend") or {}).get("name", "speakeasy"))
        + " (без нативного запуска)",
        "Время эмуляции: %.3f с" % float(sandbox.get("runtime_seconds") or 0),
        "API-вызовов: %s" % sandbox.get("api_calls", 0),
        "Событий: %s%s" % (
            sandbox.get("event_count", len(events)),
            " (обрезано)" if sandbox.get("events_truncated") else "",
        ),
        "Файлы: %s | реестр: %s | процессы: %s | сеть: %s" % (
            counts.get("file", 0), counts.get("registry", 0),
            counts.get("process", 0), counts.get("network", 0),
        ),
        "",
    ]
    apis = _top_apis(events)
    if apis:
        lines.append("Частые API:")
        lines.extend("  %s — %d" % (_text(name, 120), count) for name, count in apis)
    files = _unique(events, ("file",),
                    ("create", "write", "delete", "drop", "directory_create", "directory_delete"))
    if files:
        lines.append("Файловые изменения:")
        lines.extend("  " + _text(item, 200) for item in files)
    registry = _unique(events, ("registry",), ("create_key", "write_value", "delete_key", "delete_value"))
    if registry:
        lines.append("Изменения реестра:")
        lines.extend("  " + _text(item, 200) for item in registry)
    network = _unique(events, ("network",))
    if network:
        lines.append("Сеть (имитация):")
        lines.extend("  " + _text(item, 200) for item in network)
    processes = _unique(events, ("process",), ("create",))
    if processes:
        lines.append("Созданные процессы:")
        lines.extend("  " + _text(item, 200) for item in processes)
    dropped = sandbox.get("dropped_files") or []
    if dropped:
        lines.append("Упавшие файлы:")
        for item in dropped[:16]:
            lines.append("  %s | %s байт | %s" % (
                _text(item.get("path"), 160), item.get("size", 0),
                "сохранён" if item.get("stored") else "не сохранён",
            ))
    lines.append("")
    if anti.get("data_status") == "insufficient":
        lines.append("Предупреждение об анти-анализе: недостаточно данных.")
        for item in anti.get("reasons") or []:
            lines.append("  - " + _text(item.get("message"), 300))
    elif anti.get("suspected"):
        lines.append("Предупреждение об анти-анализе: возможно (уверенность: %s)."
                     % anti.get("confidence", "low"))
        for item in anti.get("reasons") or []:
            lines.append("  - " + _text(item.get("message"), 300))
    else:
        lines.append("Предупреждение об анти-анализе: не обнаружено.")
    for item in anti.get("caveats") or []:
        lines.append("  Примечание: " + _text(item, 300))
    lines.append("Рекомендация: " + _text(anti.get("recommendation"), 300))
    for warning in sandbox.get("warnings") or []:
        lines.append("Предупреждение: " + _text(warning, 300))
    for error in sandbox.get("errors") or []:
        message = error.get("message") or error.get("type") or "ошибка"
        lines.append("Ошибка: " + _text(message, 300))
    return "\n".join(lines) + "\n"


def _valid_sha(value: Any) -> str:
    text = _text(value, 64).lower()
    if len(text) == 64 and all(ch in "0123456789abcdef" for ch in text):
        return text
    return ""


def _trace_modules(report: Dict[str, Any], sha256: str) -> List[Dict[str, Any]]:
    """Map instruction PCs to the module that owned them during emulation."""
    modules: List[Dict[str, Any]] = []
    sample_sha = _valid_sha(sha256)
    image_base = as_int(report.get("image_base"))
    sample_path = _text(report.get("path"), 512).replace("/", "\\").lower()
    sample_name = sample_path.rsplit("\\", 1)[-1] if sample_path else ""
    for run in report.get("runs") or []:
        if not isinstance(run, dict):
            continue
        memory = run.get("memory")
        if not isinstance(memory, dict):
            continue
        for module in memory.get("modules") or []:
            if not isinstance(module, dict):
                continue
            base = as_int(module.get("base"))
            size = as_int(module.get("size"), 0) or 0
            if base is None or base < 0 or size < 0:
                continue
            name = _text(module.get("name"), 256)
            path = _text(module.get("path"), 512)
            is_sample = (
                (image_base is not None and base == image_base)
                or (bool(sample_name) and name.lower() == sample_name)
                or (bool(sample_path) and path.replace("/", "\\").lower() == sample_path)
            )
            modules.append({
                "base": base,
                "size": size,
                "sha256": sample_sha if is_sample else "",
            })
    if image_base is not None and image_base >= 0 \
            and not any(module["base"] == image_base for module in modules):
        modules.append({"base": image_base, "size": 0, "sha256": sample_sha})
    return modules


def _module_for_pc(modules: List[Dict[str, Any]], pc: int) -> Optional[Dict[str, Any]]:
    for module in modules:
        size = module["size"]
        if size > 0:
            if module["base"] <= pc < module["base"] + size:
                return module
        elif pc == module["base"]:
            return module
    return None


def build_trace(sha256: str, events: List[Dict[str, Any]], run_id: str,
                limit: int = 128, *, report: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    modules = _trace_modules(report or {}, sha256)
    selected = []
    for ev in events:
        kind = TRACE_KINDS.get((ev.get("type"), ev.get("action")))
        if kind is None:
            continue
        details = ev.get("details") or {}
        requested = ""
        for key in ("open_flags", "access_flags"):
            value = details.get(key)
            if isinstance(value, list) and value:
                requested = ", ".join(str(item) for item in value)
                break
        if not requested:
            requested = str(details.get("proto") or "")
        result = details.get("return_value")
        if result is None:
            result = details.get("size")
        if result is None:
            result = details.get("sha256")
        item = {
            "source": "speakeasy",
            "record_id": "SB-%05d" % ev.get("seq", 0),
            "kind": kind,
            "subject": _text(ev.get("subject") or kind, 256),
            "mode": _text(ev.get("action"), 64),
        }
        if requested:
            item["requested_access"] = _text(requested, 256)
        if result is not None:
            item["result"] = _text(result, 256)
        pc = ev.get("pc")
        if isinstance(pc, str):
            number = as_int(pc)
            if number is not None and 0 <= number < 2 ** 64:
                item["instruction_va"] = number
                module = _module_for_pc(modules, number)
                if module is not None:
                    item["module_base"] = module["base"]
                    if module["sha256"]:
                        item["module_sha256"] = module["sha256"]
        selected.append(item)
        if len(selected) >= limit:
            break
    return {
        "schema_version": 1,
        "sample_sha256": sha256,
        "backend": "speakeasy",
        "run_id": run_id,
        "events": selected,
    }


def _dropped_files(report: Dict[str, Any],
                   manifest: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    stored = {}
    stored_by_sha = {}
    for item in manifest or []:
        if isinstance(item, dict):
            stored[(item.get("sha256"), item.get("path"))] = item
            stored_by_sha[item.get("sha256")] = item
    result = []
    seen = set()
    for run in report.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for item in run.get("dropped_files") or []:
            if not isinstance(item, dict):
                continue
            path = _text(item.get("path"), 512)
            sha256 = _text(item.get("sha256"), 64)
            key = (sha256, path)
            if key in seen:
                continue
            seen.add(key)
            extra = stored.get(key) or stored_by_sha.get(sha256) or {}
            result.append({
                "path": path,
                "size": as_int(item.get("size"), 0) or 0,
                "sha256": sha256,
                "stored": bool(extra.get("stored")),
                "stored_name": _text(extra.get("stored_name"), 128) or None,
                "reason": _text(extra.get("reason"), 256) or None,
            })
    if not result:
        for item in manifest or []:
            if isinstance(item, dict):
                result.append({
                    "path": _text(item.get("path"), 512),
                    "size": as_int(item.get("size"), 0) or 0,
                    "sha256": _text(item.get("sha256"), 64),
                    "stored": bool(item.get("stored")),
                    "stored_name": _text(item.get("stored_name"), 128) or None,
                    "reason": _text(item.get("reason"), 256) or None,
                })
    return result


def _error_entry(item: Dict[str, Any]) -> Dict[str, Any]:
    kind = _text(item.get("type"), 128)
    message = _text(item.get("message"), 512)
    if not message and kind.lower() in LIMIT_ERROR_TYPES:
        message = _limit_text(item)
    return {
        "type": kind,
        "message": message,
        "api_name": _text(item.get("api_name"), 256) or None,
        "last_api": _text(item.get("last_api"), 256) or None,
        "limit": as_int(item.get("limit")),
        "pc": _addr(item.get("pc")),
        "pid": as_int(item.get("pid")),
        "tid": as_int(item.get("tid")),
    }


def _errors(report: Dict[str, Any],
            extra: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    result = []
    for item in _error_items(report):
        result.append(_error_entry(item))
    for item in extra or []:
        if isinstance(item, dict):
            result.append(_error_entry(item))
    return result


def normalize_report(report: Dict[str, Any], options: SandboxOptions, *,
                     sha256: str, filename: str, size: int, run_id: str,
                     created_at: str, backend_version: str, status: str,
                     wall_time: float, worker_meta: Optional[Dict[str, Any]] = None,
                     dropped_manifest: Optional[List[Dict[str, Any]]] = None,
                     isolation: Optional[Dict[str, Any]] = None,
                     warnings: Optional[List[str]] = None,
                     errors: Optional[List[Dict[str, Any]]] = None
                     ) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    report = report if isinstance(report, dict) else {}
    data = report.get("data") if isinstance(report.get("data"), dict) else {}
    events: List[Dict[str, Any]] = []
    truncated = False
    seq = 0
    for run_index, raw in _run_events(report):
        seq += 1
        if len(events) >= options.events:
            truncated = True
            break
        event = normalize_event(run_index, raw, seq, data)
        if event is not None:
            events.append(event)
    for item in _errors(report, errors):
        if len(events) >= options.events:
            truncated = True
            break
        seq += 1
        event = {
            "seq": seq,
            "run": -1,
            "type": "error",
            "action": "emulator",
            "subject": item.get("api_name") or item.get("type") or "error",
            "details": item,
        }
        events.append(event)
    dropped = _dropped_files(report, dropped_manifest)
    for item in dropped:
        if len(events) >= options.events:
            truncated = True
            break
        seq += 1
        events.append({
            "seq": seq,
            "run": -1,
            "type": "file",
            "action": "drop",
            "subject": item.get("path") or "dropped-file",
            "details": {
                "sha256": item.get("sha256"),
                "size": item.get("size"),
                "stored": item.get("stored"),
                "stored_name": item.get("stored_name"),
            },
        })
    annotate_events(events)
    counts = _counts(events)
    api_calls = _api_calls(report)
    if not api_calls:
        api_calls = counts.get("api", 0)
    runtime = _runtime(report, wall_time)
    started = _execution_started(report)
    limit = _execution_limit(report)
    if limit is not None and status in ("completed", "failed"):
        status = "limit"
    partial = status in ("limit", "timeout", "memory_limit", "partial")
    anti = anti_analysis(report, events, counts, api_calls, runtime, started=started)
    if status != "completed":
        anti["caveats"].append(
            "Эмуляция завершилась со статусом %s; выводы об анти-анализе ограничены." % status
        )
        if not events and anti.get("suspected"):
            anti["suspected"] = False
            anti["confidence"] = "none"
            anti["data_status"] = "insufficient"
            anti["summary"] = "Недостаточно данных"
            anti["reasons"].append({
                "code": "emulation_incomplete",
                "message": "Запуск не дал событий, поэтому предупреждение об анти-анализе не выставляется.",
                "severity": "caveat",
            })
    warning_list = list(warnings or [])
    if worker_meta and worker_meta.get("warning"):
        warning_list.append(_text(worker_meta["warning"], 512))
    if truncated:
        warning_list.append("Список событий обрезан по лимиту %d." % options.events)
    trace_count = sum(1 for ev in events
                      if (ev.get("type"), ev.get("action")) in TRACE_KINDS)
    sandbox = {
        "schema_version": 1,
        "run_id": run_id,
        "created_at": created_at,
        "filename": filename,
        "sha256": sha256,
        "size": size,
        "status": status,
        "partial": partial,
        "execution_started": started,
        "data_status": anti.get("data_status", "sufficient"),
        "execution_limit": limit,
        "backend": {
            "name": "speakeasy",
            "version": backend_version or "unknown",
            "mode": "emulation",
            "native_execution": False,
            "auto_mount": False,
            "volumes": [],
        },
        "limits": options.as_dict(),
        "isolation": isolation or {},
        "worker": {
            "status": _text((worker_meta or {}).get("status"), 64) or None,
            "elapsed_seconds": (worker_meta or {}).get("elapsed_seconds"),
            "speakeasy_version": _text((worker_meta or {}).get("speakeasy_version"), 64) or None,
        },
        "emulator": {
            "report_version": _text(report.get("report_version"), 64) or None,
            "arch": _text(report.get("arch"), 32) or None,
            "file_type": _text(report.get("file_type"), 64) or None,
            "image_base": _addr(report.get("image_base")),
            "pid": as_int(report.get("pid")),
        },
        "runtime_seconds": round(runtime, 3),
        "wall_time_seconds": round(wall_time, 3),
        "api_calls": api_calls,
        "event_count": len(events),
        "events_truncated": truncated,
        "interaction_count": _interaction_count(counts),
        "counts": counts,
        "dropped_files": dropped,
        "anti_analysis": anti,
        "warnings": warning_list,
        "errors": _errors(report, errors),
        "trace_event_count": trace_count,
        "artifacts": {
            "events": "events.jsonl",
            "summary": "summary.txt",
            "trace": "trace.json",
            "report": "sandbox.json",
            "raw": "raw/speakeasy.json.gz",
            "worker": "raw/worker.json",
            "stdout": "raw/stdout.log",
            "stderr": "raw/stderr.log",
            "dropped": "dropped/",
        },
    }
    return sandbox, events
