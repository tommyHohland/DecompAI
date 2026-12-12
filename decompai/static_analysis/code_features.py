"""Bounded constant propagation over disassembled straight-line instructions.

This never executes the sample, follows branches, invokes APIs or dereferences
host addresses. Reconstructed strings/call arguments are static candidates;
unsupported operations invalidate values rather than inventing them.
"""
import re
from collections import defaultdict

import capstone
from capstone import x86_const as x86

from .pe import mapped_size

MAX_INSTRUCTIONS = 100000
MAX_CODE_BYTES = 2 * 1024 * 1024
MAX_MEMORY = 8192
MAX_STRINGS = 256
MAX_CALLS = 128
RAW_DEVICE = re.compile(r"^\\\\\.\\(?:PhysicalDrive[0-9]+|[A-Z]:)$", re.I)


def inspect(data, report):
    info = report["pe"]
    wide = info["architecture"] == "AMD64"
    pointer = 8 if wide else 4
    base = info["image_base"]
    imports = {base + row["iat_rva"]: ("api", row["dll"], row["name"])
               for row in info.get("imports", []) if row["name"]}
    thunks = {row["via_thunk_rva"]: imports.get(base + row["iat_rva"])
              for row in info.get("import_calls", []) if row.get("via_thunk_rva") is not None}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if wide else capstone.CS_MODE_32)
    decoder.detail = True
    decoder.skipdata = True
    result = dict(status="completed", instructions=0, strings=[], calls=[], signals=[], limits=[])
    regs, memory, pushes = {}, {}, []
    seen = set()

    def reset():
        regs.clear()
        regs.update({"rbp" if wide else "ebp": ("frame", 0), "rsp" if wide else "esp": ("stack", 0)})
        memory.clear()
        pushes.clear()

    def canonical(name):
        for stem in ("a", "b", "c", "d"):
            if name in (stem + "l", stem + "h", stem + "x", "e" + stem + "x", "r" + stem + "x"):
                return ("r" if wide else "e") + stem + "x"
        if wide and name.startswith("e"):
            return "r" + name[1:]
        return name.rstrip("dwb") if wide and re.fullmatch(r"r(?:[89]|1[0-5])[dwb]", name) else name

    def register(reg):
        name = decoder.reg_name(reg)
        value = regs.get(canonical(name))
        if isinstance(value, int):
            if name in ("ah", "bh", "ch", "dh"):
                return (value >> 8) & 255
            bits = 8 if name.endswith(("l", "b")) else 16 if len(name) == 2 or name.endswith("w") else 32 if name.startswith("e") or name.endswith("d") else 64
            return value & ((1 << bits) - 1)
        return value

    def plus(left, right):
        if not isinstance(right, int):
            return None
        if isinstance(left, int):
            return left + right
        if isinstance(left, tuple) and len(left) == 2 and left[0] in ("frame", "stack"):
            return (left[0], left[1] + right)
        return None

    def address(mem, instruction):
        if mem.segment:
            return None
        left = instruction.address + instruction.size + base if mem.base == x86.X86_REG_RIP else register(mem.base) if mem.base else 0
        index = register(mem.index) if mem.index else 0
        return plus(left, index * mem.scale + mem.disp) if isinstance(index, int) else None

    def read(address_, size):
        if address_ is None:
            return None
        if address_ in imports and size == pointer:
            return imports[address_]
        values = [memory.get(plus(address_, i)) for i in range(size)]
        if all(v is not None for v in values):
            return sum(v[0] << (8 * i) for i, v in enumerate(values))
        if isinstance(address_, int) and not any(v is not None for v in values):
            rva = address_ - base
            for section in info["sections"]:
                delta = rva - section["rva"]
                if 0 <= delta and delta + size <= mapped_size(section):
                    offset = section["offset"] + delta
                    return int.from_bytes(data[offset:offset + size], "little")
        return None

    def value(operand, instruction):
        if operand.type == x86.X86_OP_IMM:
            return operand.imm
        if operand.type == x86.X86_OP_REG:
            return register(operand.reg)
        if operand.type == x86.X86_OP_MEM:
            return read(address(operand.mem, instruction), operand.size)
        return None

    def text_at(addr, wide_text=False):
        if not isinstance(addr, (int, tuple)):
            return None
        chars = []
        for index in range(256):
            code = read(plus(addr, index * (2 if wide_text else 1)), 2 if wide_text else 1)
            if code == 0:
                return "".join(chars) if chars else None
            if not isinstance(code, int) or not 32 <= code < 127:
                return None
            chars.append(chr(code))
        return None

    def flush():
        groups = defaultdict(list)
        for addr, (byte, rva) in memory.items():
            kind, offset = ("image", addr) if isinstance(addr, int) else addr
            groups[kind].append((offset, byte, rva))
        for entries in groups.values():
            runs = []
            for entry in sorted(entries):
                if not runs or runs[-1][-1][0] + 1 != entry[0]:
                    runs.append([])
                runs[-1].append(entry)
            for run in runs:
                raw = bytes(entry[1] for entry in run)
                for encoding, pattern in (("ASCII", rb"[ -~]{5,}"), ("UTF-16LE", rb"(?:[ -~]\x00){5,}")):
                    for match in re.finditer(pattern, raw):
                        text = match.group().decode(encoding)
                        key = (text, run[match.start()][0])
                        if key in seen:
                            continue
                        seen.add(key)
                        if len(result["strings"]) >= MAX_STRINGS:
                            if "strings" not in result["limits"]:
                                result["limits"].append("strings")
                            return
                        rvas = list(dict.fromkeys(entry[2] for entry in run[match.start():match.end()]))
                        section = next(s for s in info["sections"] if s["rva"] <= rvas[0] < s["rva"] + mapped_size(s))
                        result["strings"].append(dict(text=text[:2048], length=len(match.group()), encoding=encoding,
                            constructed=True, instruction_rvas=rvas[:16], rva=rvas[0],
                            offset=section["offset"] + rvas[0] - section["rva"], section=section["name"]))

    consumed = 0
    stop = False
    ranges = []
    entry = info["entry_rva"]
    for section in info["sections"]:
        if "X" in section["rights"]:
            size = mapped_size(section)
            delta = entry - section["rva"]
            if 0 <= delta < size:
                # Large libraries/filler before the entry point must not consume
                # the entire budget before startup code is inspected.
                ranges.insert(0, (section, delta, size))
                if delta:
                    ranges.append((section, 0, delta))
            else:
                ranges.append((section, 0, size))
    for section, begin, end in ranges:
        reset()
        count = min(end - begin, MAX_CODE_BYTES - consumed)
        if count < end - begin:
            result["limits"].append("code_bytes")
        consumed += count
        code = data[section["offset"] + begin:section["offset"] + begin + count]
        for ins in decoder.disasm(code, section["rva"] + begin):
            if result["instructions"] >= MAX_INSTRUCTIONS:
                result["limits"].append("instructions")
                stop = True
                break
            result["instructions"] += 1
            if not ins.id:
                if "decode_gaps" not in result["limits"]:
                    result["limits"].append("decode_gaps")
                flush(); reset()
                continue
            operands = ins.operands
            mnemonic = ins.mnemonic
            if ins.group(capstone.CS_GRP_CALL):
                target = value(operands[0], ins) if operands else None
                if operands and operands[0].type == x86.X86_OP_IMM:
                    target = thunks.get(operands[0].imm)
                if isinstance(target, tuple) and target[0] == "api":
                    dll, name = target[1:]
                    args = [regs.get(r) for r in ("rcx", "rdx", "r8", "r9")] if wide else list(reversed(pushes[-12:]))
                    decoded = [text_at(v, name.endswith("W")) for v in args]
                    call = dict(name=name, dll=dll, rva=ins.address,
                                offset=section["offset"] + ins.address - section["rva"],
                                args=[v if isinstance(v, int) else None for v in args], strings=decoded)
                    trusted = dll.lower() in ("kernel32.dll", "kernelbase.dll") or dll.lower().startswith("api-ms-win-core-")
                    signals = []
                    if trusted and name in ("CreateFileA", "CreateFileW") and len(args) > 1:
                        if decoded[0] and RAW_DEVICE.fullmatch(decoded[0]) and isinstance(args[1], int) and args[1] & 0x50000000:
                            signals.append("raw_disk_write")
                    protection_index = {"VirtualAlloc": 3, "VirtualAllocEx": 4, "VirtualProtect": 2, "VirtualProtectEx": 3}.get(name)
                    if trusted and protection_index is not None and len(args) > protection_index:
                        flags = args[protection_index]
                        if isinstance(flags, int) and flags & 0xff in (0x10, 0x20, 0x40, 0x80):
                            signals.append("executable_memory")
                    if trusted and name == "HeapCreate" and args and isinstance(args[0], int) and args[0] & 0x40000:
                        signals.append("executable_memory")
                    if signals or trusted and name == "GetProcAddress" and len(decoded) > 1 and decoded[1]:
                        if len(result["calls"]) < MAX_CALLS:
                            result["calls"].append(call)
                            for feature in signals:
                                result["signals"].append(dict(feature=feature, source="static.code", type="instruction",
                                    fact=name + ": " + (decoded[0] if feature == "raw_disk_write" else "исполняемая защита памяти"),
                                    rva=ins.address, offset=call["offset"]))
                        elif "calls" not in result["limits"]:
                            result["limits"].append("calls")
                flush()
                for reg in (("rax", "rcx", "rdx", "r8", "r9", "r10", "r11") if wide else ("eax", "ecx", "edx")):
                    regs.pop(reg, None)
                pushes.clear()
                continue
            if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_RET) or mnemonic in ("int3", "int", "syscall", "sysenter"):
                flush(); reset()
                continue
            if mnemonic == "push" and operands:
                pushes.append(value(operands[0], ins))
                pushes[:] = pushes[-16:]
                continue
            if mnemonic == "pop" and operands and operands[0].type == x86.X86_OP_REG:
                regs[canonical(decoder.reg_name(operands[0].reg))] = pushes.pop() if pushes else None
                continue
            computed = None
            handled = False
            if len(operands) == 2:
                dest, source = operands
                if mnemonic in ("mov", "movabs", "movzx", "movsx", "movsxd"):
                    computed = value(source, ins)
                    if mnemonic in ("movsx", "movsxd") and isinstance(computed, int) and computed & (1 << (source.size * 8 - 1)):
                        computed -= 1 << (source.size * 8)
                    handled = True
                elif mnemonic == "lea" and source.type == x86.X86_OP_MEM:
                    computed = address(source.mem, ins)
                    handled = True
                elif mnemonic in ("add", "sub", "xor", "and", "or", "shl", "shr"):
                    left, right = value(dest, ins), value(source, ins)
                    if mnemonic == "xor" and dest.type == source.type == x86.X86_OP_REG and dest.reg == source.reg:
                        computed = 0
                    elif isinstance(right, int):
                        if mnemonic in ("add", "sub"):
                            computed = plus(left, right if mnemonic == "add" else -right)
                        elif isinstance(left, int):
                            computed = {"xor": lambda: left ^ right, "and": lambda: left & right,
                                        "or": lambda: left | right, "shl": lambda: left << (right & 63),
                                        "shr": lambda: left >> (right & 63)}[mnemonic]()
                    handled = True
                if handled and dest.type == x86.X86_OP_REG:
                    name = decoder.reg_name(dest.reg)
                    key = canonical(name)
                    if dest.size < 4:
                        previous = regs.get(key)
                        shift = 8 if name in ("ah", "bh", "ch", "dh") else 0
                        mask = ((1 << (dest.size * 8)) - 1) << shift
                        regs[key] = ((previous & ~mask) | ((computed << shift) & mask)
                                     if isinstance(previous, int) and isinstance(computed, int) else None)
                    else:
                        regs[key] = computed if not isinstance(computed, int) else computed & ((1 << (dest.size * 8)) - 1)
                elif handled and dest.type == x86.X86_OP_MEM:
                    addr = address(dest.mem, ins)
                    if addr is not None:
                        for i in range(dest.size):
                            pos = plus(addr, i)
                            if isinstance(computed, int):
                                memory[pos] = ((computed >> (8 * i)) & 255, ins.address)
                            else:
                                memory.pop(pos, None)
                    else:
                        # An unknown store may alias a previously tracked byte.
                        flush()
                        memory.clear()
            if not handled:
                for reg in ins.regs_access()[1]:
                    regs.pop(canonical(decoder.reg_name(reg)), None)
                if operands and operands[0].type == x86.X86_OP_MEM and operands[0].access & capstone.CS_AC_WRITE:
                    addr = address(operands[0].mem, ins)
                    for i in range(operands[0].size):
                        memory.pop(plus(addr, i), None)
            if len(memory) > MAX_MEMORY:
                flush(); reset()
                if "memory" not in result["limits"]:
                    result["limits"].append("memory")
        flush()
        if stop or consumed >= MAX_CODE_BYTES:
            break
    if result["limits"]:
        result["status"] = "partial"
    result["note"] = "Линейный статический разбор констант; достижимость, выполнение и значения на других путях не подтверждены."
    report["code_features"] = result
    report["stages"]["code_features"] = result["status"]
