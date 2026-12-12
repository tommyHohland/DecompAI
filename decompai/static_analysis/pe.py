"""PE validation and bounded extraction. All offsets refer to the input snapshot."""
import re
import struct

import pefile

MAX_IMPORTS = 2048
MAX_STRINGS = 400
MAX_STRING_BYTES = 256
MAX_ANALYSIS_STRING_BYTES = 64 * 1024
MAX_ANALYSIS_STRINGS = 100000
MAX_ANALYSIS_TEXT_BYTES = 16 * 1024 * 1024


class InputError(ValueError):
    def __init__(self, message, status="invalid"):
        super().__init__(message)
        self.status = status


def parse_headers(data, pe=None):
    if len(data) < 64 or data[:2] != b"MZ":
        raise InputError("Отсутствует полный DOS-заголовок MZ.")
    nt = struct.unpack_from("<I", data, 0x3c)[0]
    if nt < 64 or nt + 24 > len(data) or data[nt:nt+4] != b"PE\0\0":
        raise InputError("Повреждена сигнатура PE или смещение PE-заголовка.")
    machine, count, _, _, _, opt_size, flags = struct.unpack_from("<HHIIIHH", data, nt + 4)
    opt = nt + 24
    table = opt + opt_size
    if not 1 <= count <= 96 or opt_size < 2 or table + 40 * count > len(data):
        raise InputError("Усечён заголовок или некорректна таблица секций.")
    if not flags & 2:
        raise InputError("Файл не помечен как исполняемый образ PE.")
    magic = struct.unpack_from("<H", data, opt)[0]
    if (machine, magic) not in ((0x8664, 0x20b), (0x14c, 0x10b)):
        raise InputError(f"Неподдерживаемая архитектура PE. Machine=0x{machine:04x}.", "unsupported")
    dir_offset = 112 if magic == 0x20b else 96
    if opt_size < dir_offset:
        raise InputError("Опциональный заголовок PE усечён.")
    dirs = struct.unpack_from("<I", data, opt + dir_offset - 4)[0]
    if dirs > (opt_size - dir_offset) // 8:
        raise InputError("Каталоги данных выходят за границы опционального заголовка.")
    try:
        if pe is None:
            pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as exc:
        raise InputError(f"Ошибка структуры PE: {exc}") from exc
    if pe.OPTIONAL_HEADER.Subsystem not in (2, 3) or flags & 0x1000:
        raise InputError("Системный образ, драйвер или неподдерживаемая подсистема.", "unsupported")
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(directories) > 14 and (directories[14].VirtualAddress or directories[14].Size):
        raise InputError(".NET/CLR требует анализатора IL.", "unsupported")
    if len(pe.sections) != count:
        raise InputError("Не удалось прочитать все заголовки секций.")
    header_size = pe.OPTIONAL_HEADER.SizeOfHeaders
    if not table + 40 * count <= header_size <= len(data):
        raise InputError("Размер заголовков PE выходит за допустимые границы.")
    if not pe.OPTIONAL_HEADER.FileAlignment or not pe.OPTIONAL_HEADER.SectionAlignment:
        raise InputError("Нулевое выравнивание файла или секций.")
    return pe


def string_value(raw):
    return raw.decode("ascii", "backslashreplace") if raw else ""


def sections_of(pe, size):
    sections = []
    for sec in pe.sections:
        off, length = sec.PointerToRawData, sec.SizeOfRawData
        span = max(sec.Misc_VirtualSize, length)
        if span and (sec.VirtualAddress < pe.OPTIONAL_HEADER.SizeOfHeaders
                     or sec.VirtualAddress + span > pe.OPTIONAL_HEADER.SizeOfImage):
            raise InputError("Виртуальный диапазон секции выходит за границы образа.")
        if length and (off < pe.OPTIONAL_HEADER.SizeOfHeaders or off + length > size):
            raise InputError("Прочитаны заголовки PE, но данные секции отсутствуют или усечены.")
        rights = "".join(ch for bit, ch in [(0x40000000,"R"), (0x80000000,"W"), (0x20000000,"X")]
                         if sec.Characteristics & bit)
        sections.append(dict(name=string_value(sec.Name.rstrip(b"\0")), offset=off,
                             raw_size=length, rva=sec.VirtualAddress,
                             virtual_size=sec.Misc_VirtualSize, rights=rights,
                             header_offset=sec.get_file_offset()))
    for coord, length_key in (("rva", "virtual_size"), ("offset", "raw_size")):
        end = 0
        for sec in sorted(sections, key=lambda s: s[coord]):
            span = sec[length_key]
            if coord == "rva":
                span = max(span, sec["raw_size"])
            if span and sec[coord] < end:
                raise InputError("Обнаружено перекрытие секций: неоднозначные адреса.")
            if span:
                end = sec[coord] + span
    return sections


def mapped_size(section):
    """Bytes present both in the file and in this section's virtual image."""
    return min(section["raw_size"], section["virtual_size"] or section["raw_size"])


def mapped_section(rva, sections, length=1):
    return next((s for s in sections if length > 0 and
                 0 <= rva - s["rva"] <= mapped_size(s) - length), None)


def locate(offset, sections):
    for sec in sections:
        delta = offset - sec["offset"]
        if 0 <= delta < sec["raw_size"]:
            rva = sec["rva"] + delta if delta < mapped_size(sec) else None
            return dict(offset=offset, rva=rva, section=sec["name"])
    return dict(offset=offset, rva=None, section=None)


def extract_strings(data, sections, limits):
    """Separate analysis coverage from the much smaller display budget."""
    result = []
    inspected_bytes = 0
    for label, pattern in (("ASCII", rb"[ -~]{5,}"), ("UTF-16LE", rb"(?:[ -~]\x00){5,}")):
        for m in re.finditer(pattern, data):
            if len(result) >= MAX_ANALYSIS_STRINGS or inspected_bytes >= MAX_ANALYSIS_TEXT_BYTES:
                limits.append("Достигнут общий лимит анализа строк "
                              f"({MAX_ANALYSIS_STRINGS} строк / {MAX_ANALYSIS_TEXT_BYTES} байт); "
                              "оставшееся содержимое не проверено.")
                return sorted(result, key=lambda s: s["offset"])
            length = m.end() - m.start()
            checked = min(length, MAX_ANALYSIS_STRING_BYTES, MAX_ANALYSIS_TEXT_BYTES - inspected_bytes)
            if label == "UTF-16LE":
                checked -= checked % 2
            if not checked:
                limits.append("Исчерпан общий лимит байтов анализа строк; оставшееся содержимое не проверено.")
                return sorted(result, key=lambda s: s["offset"])
            snippet = data[m.start():m.start()+checked]
            inspected_bytes += checked
            if length > checked:
                limits.append(f"{label}: строка по смещению 0x{m.start():x} проверена только "
                              f"в пределах первых {checked} байт.")
            result.append(dict(encoding=label, text=snippet.decode(label), length=length,
                               **locate(m.start(), sections)))
    return sorted(result, key=lambda s: s["offset"])


def string_previews(strings):
    result = []
    counts = {}
    for row in strings:
        label = row["encoding"]
        counts[label] = counts.get(label, 0) + 1
        if counts[label] > MAX_STRINGS // 2:
            continue
        scale = 2 if row["encoding"] == "UTF-16LE" else 1
        text = row["text"][:MAX_STRING_BYTES // scale]
        result.append(dict(row, text=text, truncated=len(text) * scale < row["length"]))
    return result


def read_imports(pe, sections, warnings):
    imports = []
    pointer_size = 4 if pe.OPTIONAL_HEADER.Magic == 0x10b else 8
    for index, attr in ((1, "DIRECTORY_ENTRY_IMPORT"), (13, "DIRECTORY_ENTRY_DELAY_IMPORT")):
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if index >= len(dirs) or not dirs[index].VirtualAddress:
            continue
        previous = len(pe.get_warnings())
        pe.parse_data_directories(directories=[index])
        if len(pe.get_warnings()) > previous:
            warnings.append("Парсер сообщил о проблеме при обработке " + attr)
        if not getattr(pe, attr, None):
            warnings.append("Не удалось полностью прочитать " + attr)
        for lib in getattr(pe, attr, []):
            for entry in lib.imports:
                if len(imports) >= MAX_IMPORTS:
                    warnings.append("Достигнут предел извлечения импортов.")
                    return imports
                rva = entry.address - pe.OPTIONAL_HEADER.ImageBase
                section = mapped_section(rva, sections, pointer_size)
                off = section["offset"] + rva - section["rva"] if section else None
                imports.append(dict(dll=string_value(lib.dll), name=string_value(entry.name),
                                    ordinal=entry.ordinal, iat_rva=rva, offset=off,
                                    delayed=index == 13))
    return imports
