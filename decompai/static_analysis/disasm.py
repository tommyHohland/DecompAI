"""Bounded, read-only x86/x64 disassembly and evidence localization."""
import struct
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Optional

import capstone
from capstone import x86_const as x86

from .pe import mapped_section, mapped_size

MAX_INSTRUCTIONS = 4096
MAX_SITES = 8
MAX_TLS_CALLBACKS = 128
CONTEXT = 2


def tls_callbacks(pe, data, sections, gaps):
    """Read bounded x86/x64 TLS callback VAs without loading the image."""
    header = pe.OPTIONAL_HEADER
    directories = header.DATA_DIRECTORY
    if len(directories) <= 9:
        return []
    table = directories[9]
    if not (table.VirtualAddress or table.Size):
        return []
    pointer_size = 4 if header.Magic == 0x10b else 8
    directory_size = 24 if pointer_size == 4 else 40
    unpack_pointer = "<I" if pointer_size == 4 else "<Q"

    def offset(rva, size):
        if 0 <= rva and rva + size <= min(header.SizeOfHeaders, len(data)):
            return rva
        sec = mapped_section(rva, sections, size)
        if sec is not None:
            pos = sec["offset"] + rva - sec["rva"]
            if 0 <= pos <= len(data) - size:
                return pos
        return None

    start = offset(table.VirtualAddress, directory_size)
    if not table.VirtualAddress or table.Size < directory_size or start is None:
        gaps["invalid_metadata"] += 1
        return []
    callbacks, = struct.unpack_from(unpack_pointer, data, start + 3 * pointer_size)
    if callbacks == 0:
        return []
    roots = []
    for index in range(MAX_TLS_CALLBACKS + 1):
        pos = offset(callbacks - header.ImageBase + index * pointer_size, pointer_size)
        if pos is None:
            gaps["invalid_metadata"] += 1
            break
        address, = struct.unpack_from(unpack_pointer, data, pos)
        if address == 0:
            break
        if index == MAX_TLS_CALLBACKS:
            gaps["tls_callback_limit"] += 1
            break
        rva = address - header.ImageBase
        sec = mapped_section(rva, sections)
        if sec is None or "X" not in sec["rights"]:
            gaps["invalid_metadata"] += 1
        else:
            roots.append(rva)
    return roots


def function_bounds(pe, data, sections, gaps):
    """Read runtime functions, executable exports and TLS entry points."""
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    roots = set()
    ends = set()

    def offset(rva, size):
        sec = mapped_section(rva, sections, size)
        return None if sec is None else sec["offset"] + rva - sec["rva"]

    if getattr(pe.OPTIONAL_HEADER, "Magic", 0x20b) == 0x20b and len(directories) > 3 and directories[3].Size:
        table = directories[3]
        start = offset(table.VirtualAddress, table.Size)
        if start is None or table.Size % 12:
            gaps["invalid_metadata"] += 1
        else:
            count = table.Size // 12
            if count > MAX_INSTRUCTIONS:
                gaps["function_table_limit"] += 1
            for i in range(min(count, MAX_INSTRUCTIONS)):
                begin, end, unwind = struct.unpack_from("<III", data, start + 12*i)
                sec = mapped_section(begin, sections, end - begin)
                if sec and "X" in sec["rights"] and offset(unwind, 4) is not None:
                    roots.add(begin)
                    ends.add(end)
                else:
                    gaps["invalid_metadata"] += 1
    if directories and directories[0].Size:
        table = directories[0]
        start = offset(table.VirtualAddress, 40) if table.Size >= 40 else None
        if start is None:
            gaps["invalid_metadata"] += 1
        else:
            count, _, functions = struct.unpack_from("<III", data, start + 20)
            addr = offset(functions, 4 * count)
            if count and addr is None:
                gaps["invalid_metadata"] += 1
            elif count:
                if count > MAX_INSTRUCTIONS:
                    gaps["function_table_limit"] += 1
                for i in range(min(count, MAX_INSTRUCTIONS)):
                    target, = struct.unpack_from("<I", data, addr + 4*i)
                    if table.VirtualAddress <= target < table.VirtualAddress + table.Size:
                        continue
                    sec = mapped_section(target, sections)
                    if sec and "X" in sec["rights"]:
                        roots.add(target)
    roots.update(tls_callbacks(pe, data, sections, gaps))
    return sorted(roots), ends


@dataclass
class Instruction:
    row: dict
    size: int
    target: Optional[int]       # direct branch/call destination, in RVA space
    reference: Optional[int]    # statically addressable memory operand
    transfer: bool
    unconditional_jump: bool
    fallthrough: bool
    ends_block: bool


def decode(decoder, data, section, rva, image_base=0):
    delta = rva - section["rva"]
    offset = section["offset"] + delta
    raw = data[offset:offset + min(15, mapped_size(section) - delta)]
    ins = next(decoder.disasm(raw, rva, count=1), None)
    if ins is None:
        return None
    operands = ins.operands
    jump = ins.group(capstone.CS_GRP_JUMP) or ins.id in (
        x86.X86_INS_LOOP, x86.X86_INS_LOOPE, x86.X86_INS_LOOPNE)
    call = ins.group(capstone.CS_GRP_CALL)
    direct = operands[0].imm if (jump or call) and len(operands) == 1 and operands[0].type == x86.X86_OP_IMM else None
    reference = None
    for operand in operands:
        if operand.type == x86.X86_OP_MEM:
            mem = operand.mem
            if mem.base == x86.X86_REG_RIP and not mem.segment and not mem.index:
                reference = rva + ins.size + mem.disp
                break
            if decoder.mode == capstone.CS_MODE_32 and not (mem.base or mem.index or mem.segment):
                # x86 absolute operands contain preferred VAs, whereas all
                # index coordinates and direct relative branches use RVAs.
                reference = (mem.disp & 0xffffffff) - image_base
                break
    unconditional = ins.id in (x86.X86_INS_JMP, x86.X86_INS_LJMP)
    stop = (unconditional or ins.group(capstone.CS_GRP_RET) or ins.group(capstone.CS_GRP_IRET)
            or ins.group(capstone.CS_GRP_INT) or ins.id in (x86.X86_INS_HLT, x86.X86_INS_UD2))
    row = dict(rva=rva, offset=offset, section=section["name"], bytes=bytes(ins.bytes).hex(" "),
               asm=(ins.mnemonic + " " + ins.op_str).rstrip())
    return Instruction(row, ins.size, direct, reference, jump or call, unconditional,
                       not stop, stop or jump or call)


class CodeIndex:
    """One decode per input, shared by import, signature, data and trace lookups."""

    def __init__(self, data, pe, info):
        self.sections = info["sections"]
        self.instructions = {}
        self.owners = {}
        self.gaps = Counter()
        self.references = defaultdict(list)
        self.blocks = {}
        self.import_calls = []
        is_x86 = info.get("architecture") == "x86"
        mode = capstone.CS_MODE_32 if is_x86 else capstone.CS_MODE_64
        decoder = capstone.Cs(capstone.CS_ARCH_X86, mode)
        decoder.detail = True
        roots, function_ends = function_bounds(pe, data, self.sections, self.gaps)
        entry = info["entry_rva"]
        pending = deque(dict.fromkeys([entry] + roots))
        leaders = set(pending).union(function_ends)
        ambiguous = set()
        attempted = set()
        while pending:
            rva = pending.popleft()
            while rva not in attempted:
                if len(attempted) >= MAX_INSTRUCTIONS:
                    self.gaps["instruction_limit"] = 1
                    pending.clear()
                    break
                attempted.add(rva)
                sec = mapped_section(rva, self.sections)
                if sec is None or "X" not in sec["rights"]:
                    self.gaps["unmapped"] += 1
                    break
                if rva in self.owners:
                    ambiguous.add(self.owners[rva])
                    break
                try:
                    ins = decode(decoder, data, sec, rva, info.get("image_base", 0))
                except capstone.CsError:
                    ins = None
                if ins is None:
                    self.gaps["undecodable"] += 1
                    break
                span = range(rva, rva + ins.size)
                conflicts = {self.owners[b] for b in span if b in self.owners}
                if conflicts:
                    ambiguous.update(conflicts)
                    break
                self.instructions[rva] = ins
                self.owners.update(dict.fromkeys(span, rva))
                if ins.target is not None:
                    leaders.add(ins.target)
                    pending.appendleft(ins.target)
                elif ins.transfer and ins.reference is None:
                    self.gaps["indirect"] += 1
                if not ins.fallthrough:
                    break
                rva += ins.size
                if ins.ends_block:
                    leaders.add(rva)
                if rva in function_ends or rva >= sec["rva"] + mapped_size(sec):
                    break
        for rva in ambiguous:
            self.instructions.pop(rva)
        if ambiguous:
            self.gaps["overlap"] = len(ambiguous)
        self.instruction_rvas = sorted(self.instructions)
        self._index_sites(leaders, info["imports"])
        self.reference_rvas = sorted(self.references)

    def _index_sites(self, leaders, imports):
        iat = {imp["iat_rva"]: imp for imp in imports if imp["offset"] is not None}
        previous_end = None
        block = []
        for rva in self.instruction_rvas:
            ins = self.instructions[rva]
            if rva in leaders or rva != previous_end:
                block = []
            self.blocks[rva] = (block, len(block))
            block.append(rva)
            previous_end = None if ins.ends_block else rva + ins.size
            if ins.reference is not None:
                self.references[ins.reference].append(rva)
            if not ins.transfer:
                continue
            target = ins.reference
            thunk = self.instructions.get(ins.target)
            via = None
            if thunk and thunk.unconditional_jump and thunk.reference in iat:
                target, via = thunk.reference, ins.target
            if target in iat:
                imp = iat[target]
                self.import_calls.append(dict(ins.row, name=imp["name"], dll=imp["dll"],
                                              iat_rva=target, via_thunk_rva=via))
            elif ins.reference is not None:
                self.gaps["indirect"] += 1

    def site(self, rva, relation, explanation):
        block, i = self.blocks[rva]
        context = block[max(0, i-CONTEXT):i+CONTEXT+1]
        return dict(rva=rva, relation=relation, explanation=explanation,
                    lines=[self.instructions[x].row for x in context])

    def signature_sites(self, ev):
        start, length = ev["rva"], ev["length"]
        if start is None or not mapped_section(start, self.sections, length):
            return [], "Совпадение выходит за отображённые байты секции."
        end = start + length
        first = max(0, bisect_right(self.instruction_rvas, start) - 1)
        last = bisect_left(self.instruction_rvas, end)
        owners = []
        covered = start
        for rva in self.instruction_rvas[first:last]:
            ins_end = rva + self.instructions[rva].size
            if ins_end <= start:
                continue
            if rva > covered:
                break
            owners.append(rva)
            covered = ins_end
        sites = []
        if covered >= end:
            for rva in owners:
                sites.append(self.site(rva, "signature", "Байты сигнатуры пересекают эту инструкцию."))
        first = bisect_left(self.reference_rvas, start)
        last = bisect_left(self.reference_rvas, end)
        for addr in self.reference_rvas[first:last]:
            for rva in self.references.get(addr, ()):
                sites.append(self.site(rva, "data_reference",
                                       f"Операнд указывает на байты совпадения по RVA 0x{addr:x}."))
        return sites, "В восстановленном коде нет подтверждённой инструкции или ссылки на эти байты."

    def trace_site(self, ev, digest):
        va, base = ev.get("instruction_va"), ev.get("module_base")
        if va is None:
            return [], "У события отсутствует адрес инструкции."
        if not digest or ev.get("module_sha256") != digest:
            return [], "SHA-256 загруженного модуля не совпал с SHA-256 образца или отсутствует."
        if base is None or va < base:
            return [], "Загрузочная база модуля отсутствует или превышает VA инструкции."
        rva = va - base
        if rva not in self.instructions:
            return [], "VA не соответствует восстановленному началу инструкции в файле."
        return [self.site(rva, "trace_ip", f"Модуль совпал по SHA-256. VA 0x{va:x} − база 0x{base:x} = RVA 0x{rva:x}.")], ""

    def annotate(self, report):
        """Attach bounded contexts to evidence without multiplying classifier inputs."""
        import_counts = Counter(c["iat_rva"] for c in self.import_calls)
        for ev in report["evidence"]:
            if ev["source"] == "static.context":
                continue
            sites = []
            if ev["source"] == "yara" and ev["type"] == "data":
                sites, reason = self.signature_sites(ev)
            elif ev["type"] == "instruction" and ev["rva"] in self.instructions:
                via = ev.get("via_thunk_rva")
                meaning = f"Операнд указывает на IAT по RVA 0x{ev['iat_rva']:x}."
                if via is not None:
                    meaning = f"Переход через thunk по RVA 0x{via:x} ведёт к IAT по RVA 0x{ev['iat_rva']:x}."
                sites = [self.site(ev["rva"], "import", meaning)]
                reason = ""
            elif ev["source"] == "pe.import" and ev["type"] == "data":
                reason = ("Связанные инструкции указаны отдельными доказательствами."
                          if import_counts[ev["rva"]] else "Импорт присутствует, место вызова не установлено.")
            elif ev["type"] == "event":
                sites, reason = self.trace_site(ev, report["sha256"])
            elif ev["type"] == "file":
                reason = "Сигнатура идентифицирует файл целиком."
            else:
                reason = "Доказательство описывает метаданные файла."
            sites.sort(key=lambda item: (item["rva"], item["relation"]))
            ev["asm_sites"] = sites[:MAX_SITES]
            if len(sites) > MAX_SITES:
                report["limits"].append(f"{ev['id']}: показаны первые {MAX_SITES} из {len(sites)} мест.")
            if not sites:
                ev["asm_reason"] = reason
