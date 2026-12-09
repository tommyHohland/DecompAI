"""Architecture regressions using a compiled benign x86 fixture and inert bytes."""
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import capstone

from decompai.cli import analyze
from decompai.static_analysis.disasm import decode, function_bounds
from collections import Counter

FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "pid-x86.exe"


class X86Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": ""})
        env.start()
        self.addCleanup(env.stop)
        self.out = Path(temp.name)

    def test_compiled_pe32_through_public_pipeline(self):
        report, _ = analyze(FIXTURE, self.out)
        self.assertEqual(report["input_status"], "supported")
        self.assertEqual(report["pe"]["architecture"], "x86")
        self.assertEqual(report["stages"]["imports"], "completed")
        call = next(c for c in report["pe"]["import_calls"] if c["name"] == "GetCurrentProcessId")
        # Independently verified with LLVM objdump on this source-built fixture.
        self.assertEqual((call["rva"], call["offset"], call["iat_rva"]), (0x1000, 0x400, 0x2050))
        self.assertEqual(call["bytes"], "ff 15 50 20 40 00")
        self.assertEqual(call["asm"], "call dword ptr [0x402050]")
        for call in report["pe"]["import_calls"]:
            raw = bytes.fromhex(call["bytes"])
            self.assertEqual(FIXTURE.read_bytes()[call["offset"]:][:len(raw)], raw)

    def test_x86_import_thunk(self):
        data = bytearray(FIXTURE.read_bytes())
        # call RVA 1010, ret, then jmp [preferred VA 402050].
        body = bytes.fromhex("e80b000000 c3").ljust(16, b"\xcc") + bytes.fromhex("ff2550204000")
        data[0x400:0x400 + len(body)] = body
        path = self.out / "thunk.exe"
        path.write_bytes(data)
        report, _ = analyze(path, self.out)
        calls = report["pe"]["import_calls"]
        self.assertEqual([c["rva"] for c in calls], [0x1000, 0x1010])
        self.assertEqual([c["via_thunk_rva"] for c in calls], [0x1010, None])
        self.assertEqual(report["route"], "needs_sandbox")
        self.assertEqual(report["classes"], [])

    def test_absolute_address_signed_displacement_and_dynamic_operands(self):
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        decoder.detail = True
        for raw, base, expected in [
            ("ff1550204000", 0x400000, 0x2050),
            ("ff1550204080", 0x80400000, 0x2050),
            ("64ff1550204000", 0x400000, None),  # FS-relative
            ("ff148550204000", 0x400000, None),  # indexed by EAX
        ]:
            with self.subTest(raw=raw):
                code = bytes.fromhex(raw)
                section = dict(rva=0x1000, offset=0, raw_size=len(code),
                               virtual_size=len(code), name=".text")
                ins = decode(decoder, code, section, 0x1000, base)
                self.assertEqual(ins.reference, expected)

    def test_x86_does_not_interpret_exception_data_as_x64_functions(self):
        directories = [SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(4)]
        directories[3] = SimpleNamespace(VirtualAddress=0x2000, Size=7)
        pe = SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(Magic=0x10b, DATA_DIRECTORY=directories))
        gaps = Counter()
        self.assertEqual(function_bounds(pe, b"", [], gaps), ([], set()))
        self.assertFalse(gaps)
