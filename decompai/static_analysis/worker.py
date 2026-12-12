"""Private parser subprocess. All input is treated as data."""
import json
import sys
from pathlib import Path

import pefile
import yara

from ..classifier import add_evidence, add_finding
from .disasm import CodeIndex, MAX_INSTRUCTIONS, MAX_SITES
from .pe import InputError, extract_strings, locate, mapped_section, parse_headers, read_imports, sections_of
from ..correlation.trace import attach_trace
from .certificates import extract_certificates, verify_signature
from .context_checks import inspect_strings
from .properties import inspect_properties
from .yara_descriptions import describe_rule
from . import threats, code_features

INFORMATION_RULE_FILES = {
    "packer_compiler_signatures.yar", "peid.yar", "crypto_signatures.yar",
    "capabilities.yar", "packer.yar", "antidebug_antivm.yar",
}
API_HINTS = {
    "ReadProcessMemory": "возможность чтения памяти процесса",
    "WriteProcessMemory": "возможность записи в память процесса",
    "OpenProcess": "возможность запроса доступа к процессу",
    "NtLoadDriver": "возможность загрузки драйвера",
}


def record_matches(data, report, matches, external):
    sections = report["pe"]["sections"]
    locations = {}
    for match in matches[:100]:
        if len(report["evidence"]) >= 1000:
            report["limits"].append("Достигнут предел 1000 доказательств внешних YARA.")
            break
        refs = []
        for string in match.strings:
            for instance in string.instances[:8]:
                if len(report["evidence"]) >= 1000:
                    break
                key = (instance.offset, instance.matched_length)
                if key not in locations:
                    raw = data[key[0]:key[0] + min(48, key[1])]
                    wide = len(raw) >= 2 and not len(raw) % 2 and not any(raw[1::2])
                    encoding = "utf-16le" if wide else "ascii"
                    try:
                        value = raw.decode(encoding)
                    except UnicodeError:
                        value = ""
                    fact = "Совпадение: " + (value if value and value.isprintable() else raw.hex(" "))
                    locations[key] = add_evidence(report, "yara", fact, type="data",
                                                  length=key[1], **locate(key[0], sections))
                refs.append(locations[key])
            if len(string.instances) > 8:
                report["limits"].append(f"{match.rule}/{string.identifier}: показаны первые 8 совпадений.")
        # Third-party metadata cannot promote a string rule to an exact hash verdict.
        metadata = dict(match.meta)
        fields = dict(source=str(metadata.get("reference") or external.get(match.namespace, match.namespace)),
                      scope="whole-file", namespace=match.namespace, metadata=metadata)
        family = metadata.get("malware_family") or metadata.get("family") or metadata.get("malfamily")
        if isinstance(family, str) and family.strip():
            fields["family"] = family.strip()
        rule_file = external.get(match.namespace, match.namespace)
        kind = "information" if Path(rule_file).name in INFORMATION_RULE_FILES else "heuristic"
        fields["rule_file"] = rule_file
        description = describe_rule(match.rule, metadata, rule_file)
        if not refs:
            refs.append(add_evidence(report, "yara", "Условие правила " + match.rule + " выполнено.",
                                     type="file", asm_reason="Правило сработало по свойствам файла."))
        add_finding(report, match.rule, kind, description, refs, **fields)


def static_facts(report):
    info = report["pe"]
    for sec in info["sections"]:
        if "W" in sec["rights"] and "X" in sec["rights"]:
            ref = add_evidence(report, "pe.section", "Секция имеет права записи и исполнения.",
                               type="header", section=sec["name"], offset=sec["header_offset"] + 36)
            add_finding(report, "PE_WX_SECTION", "heuristic", "Секция с правами W+X.", [ref])
    entry = info["entry_rva"]
    sec = mapped_section(entry, info["sections"])
    if sec is None or "X" not in sec["rights"]:
        ref = add_evidence(report, "pe.entry", "Точка входа вне файловых байтов исполняемой секции.",
                           type="header", rva=entry, offset=info["entry_field_offset"])
        add_finding(report, "PE_ENTRY_LOCATION", "heuristic", "Необычное расположение точки входа.", [ref])
    calls = {}
    for call in info["import_calls"]:
        calls.setdefault(call["iat_rva"], []).append(call)
    for imp in info["imports"]:
        name = imp["name"]
        dll = imp["dll"].lower()
        if dll not in ("kernel32.dll", "kernelbase.dll", "ntdll.dll") and not dll.startswith("api-ms-win-"):
            continue
        if name not in API_HINTS:
            continue
        refs = [add_evidence(report, "pe.import", imp["dll"] + "!" + name, type="data",
                             rva=imp["iat_rva"], offset=imp["offset"])]
        sites = calls.get(imp["iat_rva"], [])
        if len(sites) > MAX_SITES:
            report["limits"].append(f"{name}: показаны первые {MAX_SITES} из {len(sites)} обращений.")
        for call in sites[:MAX_SITES]:
            refs.append(add_evidence(report, "capstone", "Ссылка из кода на импорт " + name,
                                     type="instruction", **call))
        add_finding(report, "IMPORT_" + name, "heuristic",
                    "Импорт указывает на " + API_HINTS[name] + ". Выполнение не наблюдалось.", refs)


def inspect(path, digest, checkpoint=None, trace=None):
    result = dict(sha256=digest, input_status="invalid", input_reason="", pe={},
                  warnings=[], limits=[], evidence=[], findings=[], stages={})
    data = path.read_bytes()
    result["pe"]["sections"] = []
    string_limits = []
    strings = extract_strings(data, [], string_limits)
    result["limits"].extend(string_limits)
    result["stages"]["strings"] = "partial" if string_limits else "completed"
    if string_limits:
        result["warnings"].append("Проверка строк ограничена лимитами; часть содержимого не проверена.")
    pe = inspect_properties(data, path, result, strings)
    inspect_strings(result, strings, complete=not string_limits)
    threats.inspect_strings(result, strings, complete=not string_limits)
    extract_certificates(data, result, pe)
    verify_signature(path, result, pe)
    external = path.with_name("external.yarc")
    if external.exists():
        try:
            manifest = json.loads(path.with_name("external.json").read_text(encoding="utf-8"))
            matches = yara.load(str(external)).match(data=data, timeout=6)
            record_matches(data, result, matches, manifest["namespaces"])
            status = "completed"
            if len(matches) > 100 or manifest["errors"] or len(result["evidence"]) >= 1000:
                result["warnings"].append("Внешние YARA: часть правил отключена или достигнут предел вывода совпадений.")
                status = "partial"
            result["stages"]["external_yara"] = status
        except (yara.Error, ValueError, OSError) as exc:
            result["warnings"].append("Внешние YARA: " + str(exc))
            result["stages"]["external_yara"] = "failed"
    if trace is not None:
        attach_trace(result, trace)
    try:
        pe = parse_headers(data, pe)
        info = result["pe"]
        arch = "AMD64" if pe.FILE_HEADER.Machine == 0x8664 else "x86"
        kind = "DLL" if pe.FILE_HEADER.Characteristics & 0x2000 else "EXE"
        info.update(architecture=arch, image_kind=kind, image_base=pe.OPTIONAL_HEADER.ImageBase,
                    entry_rva=pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                    entry_field_offset=pe.OPTIONAL_HEADER.get_field_absolute_offset("AddressOfEntryPoint"))
        info["sections"] = sections_of(pe, len(data))
        for ev in result["evidence"]:
            if ev.get("offset") is not None:
                ev.update(locate(ev["offset"], info["sections"]))
        entry = info["entry_rva"]
        if entry >= pe.OPTIONAL_HEADER.SizeOfImage or (
            entry >= pe.OPTIONAL_HEADER.SizeOfHeaders and not mapped_section(entry, info["sections"])
        ):
            raise InputError("Точка входа не указывает на байты внутри образа.")
    except InputError as exc:
        result.update(input_status=exc.status, input_reason=str(exc))
        result["stages"]["headers"] = "failed" if exc.status == "invalid" else "skipped"
        return result
    result.update(input_status="supported", input_reason=f"Нативный Windows {arch} {kind}.")
    result["stages"]["headers"] = "completed"
    limited = kind == "DLL"
    if limited:
        reason = f"{arch} {kind}: доступны заголовки, SHA-256 и загруженные YARA. Разбор кода поддерживает x86/x64 EXE."
        result.update(input_status="unsupported", input_reason=reason)
        result["limits"].append(reason)
        result["stages"]["static"] = "partial"
    elif checkpoint is not None:
        temp = checkpoint.with_suffix(".tmp")
        temp.write_text(json.dumps(info), encoding="utf-8")
        temp.replace(checkpoint)
    if limited:
        for ev in result["evidence"]:
            ev["asm_reason"] = "Дизассемблирование недоступно для этого типа PE."
        return result
    info.update(imports=[], strings=[], import_calls=[])
    try:
        before = len(result["warnings"])
        info["imports"] = read_imports(pe, info["sections"], result["warnings"])
        result["stages"]["imports"] = "partial" if len(result["warnings"]) > before else "completed"
    except (pefile.PEFormatError, ValueError, IndexError, OverflowError) as exc:
        result["warnings"].append(f"Таблица импортов: {exc}")
        result["stages"]["imports"] = "partial"
    known_warnings = set(result["warnings"])
    info["parser_warnings"] = [w for w in pe.get_warnings()[:32] if w not in known_warnings]
    for row in result["properties"]["strings"]:
        row.update(locate(row["offset"], info["sections"]))
    info["strings"] = result["properties"]["strings"]
    code = CodeIndex(data, pe, info)
    info["import_calls"] = code.import_calls
    info["disassembly"] = dict(instruction_count=len(code.instructions), max_instructions=MAX_INSTRUCTIONS,
                               gaps=dict(code.gaps))
    gap_messages = {
        "instruction_limit": f"Достигнут предел обхода ({MAX_INSTRUCTIONS} инструкций)",
        "indirect": "Неразрешённые косвенные переходы или вызовы",
        "overlap": "Исключены неоднозначные границы инструкций",
        "unmapped": "Цели обхода вне отображённых исполняемых байтов",
        "undecodable": "Декодирование остановлено на неполных или неизвестных инструкциях",
        "invalid_metadata": "Повреждённые записи таблиц функций или TLS",
        "function_table_limit": "Таблица функций обработана частично",
        "tls_callback_limit": "Предел обхода TLS-callbacks достигнут",
    }
    for key, count in sorted(code.gaps.items()):
        result["limits"].append(f"{gap_messages[key]} ({count}).")
    status = "partial" if code.gaps else "completed"
    result["stages"].update(import_calls=status, disassembly=status)
    static_facts(result)
    code.annotate(result)
    code_features.inspect(data, result)
    threats.inspect_strings(result, result["code_features"]["strings"],
                            complete=result["stages"]["threat_strings"] == "completed",
                            append=True)
    return result


def main():
    sample, sha256, dest, *extra = sys.argv[1:]
    trace = json.loads(Path(extra[0]).read_text(encoding="utf-8")) if extra else None
    result = inspect(Path(sample), sha256, Path(dest).with_name("headers.json"), trace)
    Path(dest).write_text(json.dumps(result, ensure_ascii=True), encoding="utf-8")


if __name__ == "__main__":
    main()
