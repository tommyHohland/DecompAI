"""Format the analysis report and publish its files together."""
import json
import tempfile
from pathlib import Path


def safe(value):
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))


def asm_lines(ev):
    lines = []
    for site in ev.get("asm_sites", ()):
        lines.append("    " + safe(site["explanation"]))
        lines.append("      Секция    RVA         Смещение    Байты                                          ASM")
        for row in site["lines"]:
            mark = ">" if row["rva"] == site["rva"] else " "
            lines.append(f"    {mark} {safe(row['section']):8}  0x{row['rva']:08x}  0x{row['offset']:08x}"
                         f"  {safe(row['bytes']):45}  {safe(row['asm'])}")
    if ev.get("asm_reason"):
        lines.append("    " + safe(ev["asm_reason"]))
    elif "asm_sites" not in ev:  # Reports created before contextual disassembly.
        if "asm" in ev:
            lines.append(f"    {safe(ev['bytes'])}   {safe(ev['asm'])}")
        elif ev["type"] == "event":
            lines.append("    Адрес инструкции для события не установлен.")
    return lines


def describe(report):
    lines = ["DecompAI | статический анализ", "Файл: " + safe(report["filename"]),
             "SHA-256: " + (report["sha256"] or "не вычислен"),
             "Результат: " + report["verdict"],
             "Решение: " + report["route"] + " — " + safe(report["reason"]),
             "Покрытие: " + safe(report["input_reason"]),
             "Песочница: " + report["sandbox"]["reason"], ""]
    for cl in report.get("classes", []):
        lines.append(f"Тип угрозы (гипотеза): {cl['name']} | уверенность: {cl['confidence']} | "
                     f"{cl['basis']} | {', '.join(cl['finding_ids'])}")
        if cl.get("indicators"):
            lines.append("  Признаки: " + "; ".join(cl["indicators"]))
    if not report.get("classes"):
        lines.append("Тип угрозы не установлен.")
    classification = report.get("threat_classification")
    if classification:
        lines.append("Классификация типов: " + classification["status"] + " | правила v" + classification["version"])
        lines.append(classification.get("reason") or classification["note"])
    for family in report.get("families", []):
        lines.append(f"Семейство: {safe(family['name'])} | уверенность: {family['confidence']} | "
                     + ", ".join(family["finding_ids"]))
    db = report.get("database", {})
    if db:
        lines.append("База индикаторов: " + db.get("status", "disabled")
                     + " | сохранение: " + db.get("storage", "skipped"))
        registration = db.get("hash_registration")
        if registration:
            lines.append("Регистрация SHA-256: " + registration["status"]
                         + " | порог: " + str(registration["threshold"])
                         + " | источник: " + registration.get("source", "—"))
    for cert in report.get("certificates", []):
        lines.extend(["Сертификат: " + safe(cert["subject"]),
                      "Издатель: " + safe(cert["issuer"]), "Отпечаток SHA-256: " + cert["sha256"]])
    if report.get("certificates") and not report.get("signature_check"):
        lines.append("Криптографическая проверка подписи файла не выполнялась.")
    if report.get("properties"):
        lines.extend(["", "Статические свойства содержимого",
                      json.dumps(report["properties"], ensure_ascii=False, indent=2)])
    if report.get("signature_check"):
        lines.extend(["Проверка подписи", json.dumps(report["signature_check"], ensure_ascii=False, indent=2)])
    sandbox = report.get("sandbox") or {}
    if sandbox.get("run_id"):
        anti = sandbox.get("anti_analysis") or {}
        status = safe(sandbox.get("status", "unknown"))
        if sandbox.get("execution_limit"):
            limit = sandbox["execution_limit"]
            status += " — остановлено по лимиту"
            if limit.get("type"):
                status += " " + safe(limit["type"])
            if limit.get("api"):
                status += ", последний API: " + safe(limit["api"])
            status += "; результаты частичные"
        elif sandbox.get("partial"):
            status += " — результаты частичные"
        elif sandbox.get("data_status") == "insufficient":
            status += " — данных о выполнении нет"
        lines.extend([
            "", "Песочница Speakeasy",
            "Статус: " + status,
            "Время эмуляции: %.3f с" % float(sandbox.get("runtime_seconds") or 0),
            "События: %s | API-вызовы: %s" % (
                sandbox.get("event_count", 0), sandbox.get("api_calls", 0)),
            "Анти-анализ: " + (
                "недостаточно данных"
                if anti.get("data_status") == "insufficient" else
                "возможно (%s)" % safe(anti.get("confidence", "low"))
                if anti.get("suspected") else "не обнаружено"),
        ])
        for item in anti.get("reasons") or []:
            lines.append("  - " + safe(item.get("message", "")))
        for warning in sandbox.get("warnings") or []:
            lines.append("Предупреждение песочницы: " + safe(warning))
        for error in sandbox.get("errors") or []:
            message = (error.get("message") or error.get("type") or "") if isinstance(error, dict) else error
            lines.append("Ошибка песочницы: " + safe(message))
    for field, title in (("heuristic", "Эвристический рейтинг"), ("ghidra", "Углублённый анализ Ghidra")):
        if field in report:
            lines.extend(["", title, json.dumps(report[field], ensure_ascii=False, indent=2)])
    coverage = report["pe"].get("disassembly")
    if coverage is not None:
        lines.append(f"Декодировано инструкций: {coverage['instruction_count']}. "
                     "Упаковка и вычисляемые адреса могут ограничивать статическое покрытие.")
    if "trace_error" in report:
        lines.append("Запись событий пропущена: " + safe(report["trace_error"]))
    evidence = {e["id"]: e for e in report["evidence"]}
    for finding in report["findings"]:
        lines.extend(["", f"{finding['id']}  {safe(finding['rule'])}  {safe(finding['description'])}"])
        original = finding.get("metadata", {}).get("description")
        if original and original != finding["description"]:
            lines.append("Описание автора правила: " + safe(original))
        labels = [f"{cl['name']} ({cl['confidence']})" for cl in report["classes"]
                  if finding["id"] in cl["finding_ids"]]
        lines.append("Класс по находке: " + (", ".join(labels) or "не установлен")
                     + ". Сила доказательств: " + finding["strength"] + ".")
        if finding.get("source"):
            lines.append("Источник: " + safe(finding["source"]))
        if finding["rule"] in ("IMPORT_OpenProcess", "IMPORT_ReadProcessMemory", "IMPORT_WriteProcessMemory"):
            lines.append("Целевой процесс, фактически запрошенные права и результат операции по статике не установлены.")
        for ref in finding["evidence_ids"]:
            ev = evidence[ref]
            coords = []
            for key in ("rva", "offset"):
                if ev.get(key) is not None:
                    coords.append(f"{key}=0x{ev[key]:x}")
            if ev.get("length") is not None:
                coords.append(f"длина={ev['length']}")
            if ev.get("section"):
                coords.append("секция=" + safe(ev["section"]))
            if ev.get("record_id"):
                coords.append("событие=" + safe(ev["record_id"]))
            lines.append(f"  {ref}  {safe(ev['fact'])}  {' '.join(coords)}".rstrip())
            if ev["type"] == "event":
                for key, label in (("subject", "Объект"), ("requested_access", "Запрошенный доступ"),
                                   ("result", "Результат по журналу"), ("mode", "Режим записи")):
                    lines.append("    " + label + ": " + safe(ev.get(key, "не указан")))
            lines.extend(asm_lines(ev))
    for warning in report["warnings"] + report["limits"] + report["pe"].get("parser_warnings", []):
        lines.append("Примечание: " + safe(warning))
    return "\n".join(lines) + "\n"


def save(report, out):
    out.mkdir(parents=True, exist_ok=True)
    destination = out / report["run_id"]
    with tempfile.TemporaryDirectory(dir=out, prefix=".pending-") as scratch:
        staging = Path(scratch) / "report"
        staging.mkdir(mode=0o700)
        (staging / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                            encoding="utf-8", errors="backslashreplace")
        (staging / "findings.txt").write_text(describe(report), encoding="utf-8")
        staging.rename(destination)
    return destination
