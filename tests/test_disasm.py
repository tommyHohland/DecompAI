import hashlib
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yara
import pefile

from decompai.cli import analyze
from decompai.static_analysis.disasm import CodeIndex
from decompai.static_analysis.pe import locate, mapped_section
from decompai.static_analysis.worker import inspect
from decompai.static_analysis.supervisor import parse_in_worker

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def directory(rva=0, size=0):
    return SimpleNamespace(VirtualAddress=rva, Size=size)


def synthetic(code, directories=(), extra=b"", raw_size=None):
    # Two sections with disjoint file and memory addresses. Code is only inspected.
    raw_size = raw_size or len(code)
    sections = [
        dict(name=".text", rva=0x1000, virtual_size=len(code), offset=0,
             raw_size=raw_size, rights="RX"),
        dict(name=".rdata", rva=0x2000, virtual_size=len(extra), offset=raw_size,
             raw_size=len(extra), rights="R"),
    ]
    pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(DATA_DIRECTORY=directories))
    info = dict(sections=sections, entry_rva=0x1000, imports=[])
    return CodeIndex(code.ljust(raw_size, b"\x90") + extra, pe, info)


class AddressTests(unittest.TestCase):
    def test_section_edges_and_padding(self):
        sec = dict(name=".text", rva=0x1000, offset=0x400, raw_size=4, virtual_size=6)
        self.assertIs(mapped_section(0x1003, [sec]), sec)
        self.assertIsNone(mapped_section(0x1003, [sec], 2))
        self.assertIsNone(mapped_section(0x1004, [sec]))
        self.assertIsNone(locate(0x404, [sec])["rva"])
        sec.update(raw_size=8, virtual_size=4)
        self.assertIsNone(locate(0x404, [sec])["rva"])
        self.assertIsNone(mapped_section(0x1004, [sec]))
        self.assertIsNone(mapped_section(0xfff, [sec]))
        # A truncated multi-byte instruction cannot consume file alignment padding.
        index = synthetic(b"\x90\x0f", raw_size=16)
        self.assertEqual(set(index.instructions), {0x1000})
        self.assertEqual(index.gaps["undecodable"], 1)

    def test_roots_and_forwarded_export(self):
        data = bytearray(160)
        struct.pack_into("<III", data, 0, 0x1010, 0x1012, 0x2030)
        struct.pack_into("<III", data, 64+20, 2, 0, 0x2080)
        struct.pack_into("<II", data, 128, 0x1020, 0x2044)
        code = bytearray(b"\xcc" * 64)
        code[0] = 0xc3
        for start in (16, 32):
            code[start:start+2] = b"\x90\xc3"
        dirs = [directory(0x2040, 48), directory(), directory(), directory(0x2000, 12)]
        index = synthetic(code, dirs, extra=data)
        self.assertEqual(set(index.instructions), {0x1000, 0x1010, 0x1011, 0x1020, 0x1021})

    def test_signature_inside_instructions_and_branch_boundaries(self):
        # mov eax, 1 / nop / je +2 / nop / nop / nop / ret
        index = synthetic(bytes.fromhex("b801000000 90 7402 90 90 90 c3"))
        sites, _ = index.signature_sites(dict(rva=0x1003, length=3))
        self.assertEqual([s["rva"] for s in sites], [0x1000, 0x1005])
        self.assertEqual([row["rva"] for row in index.site(0x1008, "", "")["lines"]],
                         [0x1008, 0x1009])
        self.assertEqual([row["rva"] for row in index.site(0x100a, "", "")["lines"]],
                         [0x100a, 0x100b])

    def test_overlapping_targets_loops_and_budget(self):
        # A branch into the interior of mov eax,imm32 makes its boundary ambiguous.
        index = synthetic(bytes.fromhex("75 01 b8 01 00 00 00 c3"))
        self.assertNotIn(0x1002, index.instructions)
        self.assertFalse(index.signature_sites(dict(rva=0x1003, length=2))[0])
        loop = synthetic(bytes.fromhex("e2 02 c3 cc 90 c3"))
        self.assertIn(0x1004, loop.instructions)
        with patch("decompai.static_analysis.disasm.MAX_INSTRUCTIONS", 2):
            short = synthetic(b"\x90"*8)
        self.assertEqual(len(short.instructions), 2)
        self.assertEqual(short.gaps["instruction_limit"], 1)

    def test_data_match_preserves_references_without_claiming_code(self):
        # lea rax,[rip+0xff9] references the beginning of .rdata.
        index = synthetic(bytes.fromhex("488d05f90f0000 c3"), extra=b"test-data")
        sites, _ = index.signature_sites(dict(rva=0x2000, length=9))
        self.assertEqual([(site["relation"], site["rva"]) for site in sites],
                         [("data_reference", 0x1000)])


class TLSTests(unittest.TestCase):
    def fixture(self, name):
        data = bytearray((EXAMPLES / name).read_bytes())
        pe = pefile.PE(data=bytes(data))
        base = pe.OPTIONAL_HEADER.ImageBase
        x86 = pe.OPTIONAL_HEADER.Magic == 0x10b
        pointer = "<I" if x86 else "<Q"
        width = 4 if x86 else 8
        imports = {item.name: item.address for lib in pe.DIRECTORY_ENTRY_IMPORT for item in lib.imports}
        callback = 0x1010
        code = (b"\xff\x15" + struct.pack("<I", imports[b"GetCurrentProcessId"]) + b"\xc2\x0c\x00"
                if x86 else b"\xff\x15" + struct.pack("<i", imports[b"GetCurrentProcessId"] - base - callback - 6) + b"\xc3")
        data[pe.get_offset_from_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint)] = 0xc3
        callback_offset = pe.get_offset_from_rva(callback)
        data[callback_offset:callback_offset + len(code)] = code
        # No exports/runtime roots: the callback must be discovered through TLS.
        for index in (0, 3):
            struct.pack_into("<II", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[index].get_file_offset(), 0, 0)
        section = next(s for s in reversed(pe.sections) if s.SizeOfRawData)
        struct.pack_into("<I", data, section.get_file_offset() + 8, 0x190)
        struct.pack_into("<I", data, section.get_file_offset() + 36, 0xc0000040)
        tls = section.PointerToRawData + 0x100
        callbacks = section.PointerToRawData + 0x140
        directory_size = 24 if x86 else 40
        data[tls:tls + directory_size] = b"\0" * directory_size
        struct.pack_into(pointer, data, tls + 2 * width, base + section.VirtualAddress + 0x180)
        struct.pack_into(pointer, data, tls + 3 * width, base + section.VirtualAddress + 0x140)
        struct.pack_into(pointer, data, callbacks, base + callback)
        struct.pack_into(pointer, data, callbacks + width, 0)
        struct.pack_into("<II", data, pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].get_file_offset(),
                         section.VirtualAddress + 0x100, directory_size)
        return data, dict(pointer=pointer, width=width, base=base, tls=tls, callbacks=callbacks,
                          section_rva=section.VirtualAddress)

    def scan(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tls.exe"
            path.write_bytes(data)
            return inspect(path, hashlib.sha256(data).hexdigest())

    def test_tls_only_import_call_is_found_for_both_architectures(self):
        for name in ("pid-x86.exe", "pid.exe"):
            with self.subTest(name=name):
                data, _ = self.fixture(name)
                report = self.scan(data)
                self.assertEqual(report["input_status"], "supported")
                self.assertEqual(report["stages"]["disassembly"], "completed")
                self.assertEqual([(call["rva"], call["name"]) for call in report["pe"]["import_calls"]],
                                 [(0x1010, "GetCurrentProcessId")])

    def test_bad_tls_addresses_and_unterminated_arrays_are_partial(self):
        for name in ("pid-x86.exe", "pid.exe"):
            for case in ("bad_array", "bad_callback", "unterminated"):
                with self.subTest(name=name, case=case):
                    data, info = self.fixture(name)
                    if case == "bad_array":
                        struct.pack_into(info["pointer"], data, info["tls"] + 3 * info["width"], info["base"] - 1)
                    elif case == "bad_callback":
                        struct.pack_into(info["pointer"], data, info["callbacks"], info["base"] + 0x2000)
                    else:
                        struct.pack_into(info["pointer"], data, info["tls"] + 3 * info["width"],
                                         info["base"] + info["section_rva"] + 0x190 - info["width"])
                        struct.pack_into(info["pointer"], data, info["tls"] + 0x90 - info["width"],
                                         info["base"] + 0x1010)
                    report = self.scan(data)
                    self.assertEqual(report["stages"]["disassembly"], "partial")
                    self.assertGreater(report["pe"]["disassembly"]["gaps"]["invalid_metadata"], 0)

    def test_tls_callback_limit_keeps_discovered_code(self):
        data, info = self.fixture("pid-x86.exe")
        with patch("decompai.static_analysis.disasm.MAX_TLS_CALLBACKS", 1):
            self.assertEqual(self.scan(data)["stages"]["disassembly"], "completed")
            struct.pack_into(info["pointer"], data, info["callbacks"] + info["width"], info["base"] + 0x1010)
            report = self.scan(data)
        self.assertEqual(report["stages"]["disassembly"], "partial")
        self.assertEqual(report["pe"]["disassembly"]["gaps"]["tls_callback_limit"], 1)
        self.assertTrue(report["pe"]["import_calls"])


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.out = Path(self.temp.name)
        self.pid = EXAMPLES / "pid.exe"
        self.sha = hashlib.sha256(self.pid.read_bytes()).hexdigest()

    def test_import_thunk_all_callers_and_unreferenced_import(self):
        data = bytearray(self.pid.read_bytes())
        # Two harmless calls to the same GetCurrentProcessId import thunk.
        body = bytes.fromhex("e80b000000 e806000000 c3").ljust(16, b"\xcc")
        body += bytes.fromhex("ff258a100000")   # RVA 0x1010 -> IAT 0x20a0
        data[0x400:0x400+len(body)] = body
        path = self.out / "fixture.exe"
        path.write_bytes(data)
        report = inspect(path, hashlib.sha256(data).hexdigest())
        sites = [c for c in report["pe"]["import_calls"] if c["name"] == "GetCurrentProcessId"]
        self.assertEqual([c["rva"] for c in sites], [0x1000, 0x1005, 0x1010])
        self.assertEqual([c["via_thunk_rva"] for c in sites], [0x1010, 0x1010, None])
        self.assertTrue(all(e["asm_sites"] for e in report["evidence"] if e["type"] == "instruction"))
        data[0x400] = 0xc3
        path.write_bytes(data)
        report, _ = analyze(path, self.out)
        self.assertFalse(report["pe"]["import_calls"])

    def test_yara_match_starting_inside_a_decoded_instruction(self):
        # An inert signature crosses the end of sub rsp,0x28 and the following call.
        rules = yara.compile(source='''
            rule fixture_code {
                meta:
                    kind = "test"
                    description = "Контрольное совпадение в коде"
                strings:
                    $bytes = { ec 28 ff 15 96 10 }
                condition:
                    $bytes
            }
        ''')
        sample = self.out / "sample.bin"
        sample.write_bytes(self.pid.read_bytes())
        rules.save(str(self.out / "external.yarc"))
        (self.out / "external.json").write_text(json.dumps({
            "namespaces": {"default": "fixture"}, "errors": []
        }))
        report = inspect(sample, self.sha)
        ev = next(e for e in report["evidence"] if e["source"] == "yara")
        self.assertEqual(ev["rva"], 0x1002)
        self.assertEqual([(s["relation"], s["rva"]) for s in ev["asm_sites"]],
                         [("signature", 0x1000), ("signature", 0x1004)])

    def test_large_yara_ranges_finish_in_worker_and_preserve_findings(self):
        data = bytearray((EXAMPLES / "pid-x86.exe").read_bytes())
        pe = pefile.PE(data=bytes(data))
        section = pe.sections[-1]
        span = 24 * 1024 * 1024
        data.extend(b"\0" * (section.PointerToRawData + span - len(data)))
        struct.pack_into("<I", data, section.get_file_offset() + 8, span)
        struct.pack_into("<I", data, section.get_file_offset() + 16, span)
        struct.pack_into("<I", data, pe.OPTIONAL_HEADER.get_field_absolute_offset("SizeOfImage"),
                         section.VirtualAddress + span)
        data[section.PointerToRawData:section.PointerToRawData + 8] = b"ABCDEFGH"
        data[-1] = 0x7f
        strings = " ".join("$s%d = {%02x [%d] 7f}" % (i, 65 + i, span - i - 2)
                           for i in range(8))
        rules = yara.compile(source="rule long_span { strings: " + strings + " condition: any of them }")
        rules.save(str(self.out / "external.yarc"))
        (self.out / "external.json").write_text(json.dumps({
            "namespaces": {"default": "fixture.yar"}, "errors": []
        }))
        sample = self.out / "sample.bin"
        sample.write_bytes(data)
        report = parse_in_worker(sample, hashlib.sha256(data).hexdigest(), self.out)
        self.assertEqual([finding["rule"] for finding in report["findings"]], ["long_span"])
        self.assertEqual(report["stages"]["external_yara"], "completed")
        self.assertEqual(len([ev for ev in report["evidence"] if ev["source"] == "yara"]), 8)

    def trace(self, events, digest=None):
        path = self.out / "events.json"
        path.write_text(json.dumps(dict(sample_sha256=digest or self.sha, events=events)))
        report, folder = analyze(self.pid, self.out, trace_path=path)
        return report, (folder / "findings.txt").read_text(encoding="utf-8")

    def test_relocated_trace_and_event_without_address(self):
        first = dict(source="test sensor", record_id="1", kind="process_access", mode="test",
                     subject="self", requested_access="query", module_sha256=self.sha,
                     module_base="0x140000000", instruction_va="0x140001004")
        report, text = self.trace([first, dict(source="log\nname", record_id="2", kind="file_change")])
        ev, no_ip = [e for e in report["evidence"] if e["type"] == "event"]
        self.assertEqual(ev["asm_sites"][0]["rva"], 0x1004)
        self.assertEqual(ev["asm_sites"][0]["lines"][-1]["offset"], 0x404)
        self.assertEqual(no_ip["asm_sites"], [])
        self.assertIn("У события отсутствует адрес инструкции", text)
        self.assertIn("Результат по журналу: не указан", text)
        self.assertIn("log\\nname", text)
        self.assertNotIn("log\nname", text)
        self.assertEqual(report["classes"], [])
        self.assertEqual(report["route"], "needs_sandbox")

    def test_trace_mismatches_and_noninstruction_addresses(self):
        event = dict(source="yara", record_id="test", kind="process_access",
                     instruction_va=0x180001004, module_base=0x180000000, module_sha256=self.sha)
        events = [dict(event, module_sha256="a"*64), dict(event, instruction_va=0x180001005),
                  dict(event, instruction_va=0x180002000), dict(event, module_base=None)]
        report, _ = self.trace(events)
        self.assertFalse(any(e["asm_sites"] for e in report["evidence"]))
        self.assertIn("SHA-256", report["evidence"][0]["asm_reason"])
        for records, sha in (([event], "b"*64), ([dict(event, module_base=-1)], self.sha)):
            report, _ = self.trace(records, sha)
            self.assertIn("trace_error", report)
            self.assertFalse(any(e["type"] == "event" for e in report["evidence"]))
