"""Bounded static properties and passive indicators for arbitrary file contents."""
import hashlib
import ipaddress
import math
import os
import re
from pathlib import Path
import subprocess
from collections import Counter
from datetime import datetime, timezone

import pefile

from .pe import extract_strings, read_imports, sections_of, string_previews, string_value

PATTERNS = {
    "url": re.compile(r"(?:https?|ftp)://[^\s<>\x00\"']{1,500}", re.I),
    "domain": re.compile(r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w.-])", re.I),
    "ip": re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I),
    "path": re.compile(r"(?:[a-z]:\\|\\\\|/(?:usr|etc|tmp|var|home|opt)/)[^\x00\r\n\"<>|]{1,240}", re.I),
}


def entropy(data):
    if not data:
        return 0.0
    return round(-sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values()), 4)


def indicators(strings):
    result, seen = [], set()
    for row in strings:
        for kind, pattern in PATTERNS.items():
            for match in pattern.finditer(row["text"]):
                value = match.group()
                if kind == "ip":
                    try:
                        ipaddress.ip_address(value)
                    except ValueError:
                        continue
                key = kind, value
                if key in seen:
                    continue
                seen.add(key)
                scale = 2 if row["encoding"] == "UTF-16LE" else 1
                result.append(dict(type=kind, value=value, offset=row["offset"] + match.start() * scale,
                                   encoding=row["encoding"]))
                if len(result) >= 200:
                    return result
    return result


def inspect_properties(data, path, report, strings=None):
    """Describe arbitrary content and return the fast-load PE object when present."""
    details = dict(hashes={name: hashlib.new(name, data).hexdigest() for name in ("sha256", "sha1", "md5")},
                   size=len(data), content_type="Не определён", pe=None)
    report["properties"] = details
    file_tool = Path("/usr/bin/file")
    if os.name == "posix" and file_tool.is_file():
        try:
            details["content_type"] = subprocess.run(
                [str(file_tool), "-b", "--", str(path)], capture_output=True,
                text=True, errors="replace", timeout=2, check=True).stdout.strip()[:1000]
        except (OSError, subprocess.SubprocessError):
            report["warnings"].append("Определение типа содержимого утилитой file недоступно.")
    strings = strings if strings is not None else extract_strings(data, [], report["limits"])
    details["strings"] = string_previews(strings)
    details["string_count"] = len(strings)
    details["strings_displayed"] = len(details["strings"])
    details["indicators"] = indicators(strings)
    details["indicator_scope"] = ("Индикаторы извлечены из проверенных строк, включая текст за пределами "
                                  "показанных фрагментов. Совпадения требуют проверки контекста.")
    if len(details["indicators"]) == 200:
        report["limits"].append("Показаны первые 200 потенциальных индикаторов.")
    report["stages"]["properties"] = "completed"
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except (pefile.PEFormatError, ValueError, IndexError, OverflowError) as exc:
        if data.startswith(b"MZ"):
            report["warnings"].append("Структура PE: " + str(exc))
        return None
    info = dict(machine=pe.FILE_HEADER.Machine, architecture=pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, "unknown"),
                subsystem=pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, "unknown"),
                entry_rva=pe.OPTIONAL_HEADER.AddressOfEntryPoint, image_base=pe.OPTIONAL_HEADER.ImageBase,
                image_kind="DLL" if pe.FILE_HEADER.Characteristics & 0x2000 else "EXE",
                timestamp_raw=pe.FILE_HEADER.TimeDateStamp,
                timestamp_utc=datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, timezone.utc).isoformat(),
                timestamp_note="Значение PE-заголовка задаётся создателем файла и может быть изменено.",
                sections=[], imports=[], exports=[], resources=[])
    if details["content_type"] == "Не определён":
        details["content_type"] = f"Windows PE {info['image_kind']} ({info['architecture']})"
    details["pe"] = info
    for section in pe.sections:
        raw = data[section.PointerToRawData:section.PointerToRawData + section.SizeOfRawData]
        info["sections"].append(dict(name=string_value(section.Name.rstrip(b"\0")), rva=section.VirtualAddress,
                                    virtual_size=section.Misc_VirtualSize, raw_size=section.SizeOfRawData,
                                    offset=section.PointerToRawData, entropy=entropy(raw),
                                    rights="".join(ch for flag, ch in ((0x40000000,"R"),(0x80000000,"W"),(0x20000000,"X")) if section.Characteristics & flag)))
    try:
        sections = sections_of(pe, len(data))
        info["imports"] = read_imports(pe, sections, report["warnings"])
    except (ValueError, pefile.PEFormatError, IndexError, OverflowError) as exc:
        report["warnings"].append("Структура/импорты PE: " + str(exc))
    try:
        pe.parse_data_directories(directories=[0, 2])
        exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        info["export_count"] = exports.struct.NumberOfFunctions if exports else 0
        for symbol in exports.symbols[:512] if exports else []:
            info["exports"].append(dict(name=string_value(symbol.name), ordinal=symbol.ordinal,
                                       rva=symbol.address, forwarder=string_value(symbol.forwarder)))
        if exports and len(exports.symbols) > 512:
            report["limits"].append("Показаны первые 512 экспортов.")
        root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        for typ in root.entries if root else []:
            for name in getattr(getattr(typ, "directory", None), "entries", []):
                for lang in getattr(getattr(name, "directory", None), "entries", []):
                    entry = getattr(lang, "data", None)
                    if entry is None:
                        continue
                    if len(info["resources"]) >= 512:
                        report["limits"].append("Показаны первые 512 ресурсов.")
                        break
                    rva, size = entry.struct.OffsetToData, entry.struct.Size
                    try:
                        offset = pe.get_offset_from_rva(rva)
                    except pefile.PEFormatError:
                        offset = -1
                    binary_resource = typ.id == 10 or typ.name is not None or (typ.id or 0) >= 256
                    entropy_bytes = min(size, 64 * 1024) if binary_resource and 0 <= offset <= len(data) - size else 0
                    resource_entropy = entropy(data[offset:offset + entropy_bytes]) if entropy_bytes else None
                    info["resources"].append(dict(type=str(typ.name) if typ.name else pefile.RESOURCE_TYPE.get(typ.id, str(typ.id)),
                        name=str(name.name) if name.name else str(name.id), language=lang.id,
                        rva=rva, size=size, offset=offset if offset >= 0 else None,
                        entropy=resource_entropy, entropy_bytes=entropy_bytes,
                        opaque=bool(binary_resource and entropy_bytes >= 128 and resource_entropy >= 7.0)))
    except (ValueError, pefile.PEFormatError, IndexError, OverflowError) as exc:
        report["warnings"].append("Экспорты/ресурсы PE: " + str(exc))
    end = max([pe.OPTIONAL_HEADER.SizeOfHeaders] + [
        s.PointerToRawData + s.SizeOfRawData for s in pe.sections if s.SizeOfRawData])
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    signed = len(directories) > 4 and bool(directories[4].VirtualAddress or directories[4].Size)
    info["overlay"] = dict(offset=end, size=max(0, len(data) - end),
                           entropy=entropy(data[end:]), includes_certificate_table=signed)
    expected = max([pe.OPTIONAL_HEADER.SizeOfHeaders] + [
        s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) for s in pe.sections])
    if expected > pe.OPTIONAL_HEADER.SizeOfImage:
        report["warnings"].append("Диапазоны секций превышают SizeOfImage.")
    report["warnings"].extend(pe.get_warnings()[:32])
    return pe
