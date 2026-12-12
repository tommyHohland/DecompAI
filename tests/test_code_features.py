"""Static constant analysis on inert instruction bytes; nothing is executed."""
import struct
import unittest
from unittest.mock import patch

from decompai import heuristics
from decompai.static_analysis import code_features, threats
from decompai.static_analysis.pe import extract_strings, string_previews
from test_threats import make_report, evaluate


def fixture(code, name="GetProcAddress", strings=b"", architecture="x86", entry=0x1000):
    raw = code.ljust(0x1000, b"\0") + b"\0" * 32 + strings
    report = make_report({"kernel32.dll": [name]})
    report["pe"].update(architecture=architecture, image_base=0x400000, entry_rva=entry,
        sections=[dict(name=".text", rva=0x1000, offset=0, raw_size=len(code), virtual_size=len(code), rights="RX"),
                  dict(name=".rdata", rva=0x3000, offset=0x1000, raw_size=len(raw)-0x1000, virtual_size=len(raw)-0x1000, rights="R")],
        imports=[dict(dll="kernel32.dll", name=name, iat_rva=0x3000, offset=0x1000)], import_calls=[])
    code_features.inspect(raw, report)
    return report


def built_string(text, wide=False):
    data = text.encode("utf-16le" if wide else "ascii") + b"\0\0"
    data = data.ljust((len(data) + 3) // 4 * 4, b"\0")
    code = bytes.fromhex("55 89e5 83ec60")
    for offset in range(0, len(data), 4):
        code += b"\xc7\x45" + bytes([(offset - 64) & 255]) + data[offset:offset+4]
    return code


class CodeFeatureTests(unittest.TestCase):
    def test_api_name_recovered_from_local_constants_and_call_arguments(self):
        code = built_string("CryptEncrypt") + bytes.fromhex("8d45c0 50 6834120000 ff1500304000 c3")
        report = fixture(code)
        self.assertIn("CryptEncrypt", [s["text"] for s in report["code_features"]["strings"]])
        call, = report["code_features"]["calls"]
        self.assertEqual(call["strings"][1], "CryptEncrypt")
        self.assertTrue(threats._api_features(report)["encrypt"])
        self.assertFalse(evaluate(report))  # A single crypto capability is not a type.
        self.assertIn("constructed_apis", [x["key"] for x in heuristics.score(report)["contributions"]])

    def test_wide_constants_have_instruction_provenance(self):
        code = built_string("cmd.exe /c", wide=True) + b"\xc3"
        report = fixture(code)
        row = next(s for s in report["code_features"]["strings"] if s["text"] == "cmd.exe /c")
        self.assertEqual(row["encoding"], "UTF-16LE")
        self.assertGreater(len(row["instruction_rvas"]), 1)
        threats.inspect_strings(report, [row], append=True)
        signal, = [s for s in report["threat_signals"] if s["feature"] == "shell"]
        self.assertEqual(signal["offset"], row["offset"])
        self.assertTrue(signal["constructed"])

    def test_writable_raw_device_and_read_only_counterexample(self):
        for access, expected in ((0xC0000000, True), (0x80000000, False)):
            code = b"".join(b"\x68" + struct.pack("<I", v) for v in (0, 0, 3, 0, 3, access, 0x403020))
            code += bytes.fromhex("ff1500304000 c3")
            report = fixture(code, name="CreateFileA", strings=b"\\\\.\\PhysicalDrive7\0")
            self.assertEqual(bool(report["code_features"]["signals"]), expected)
        code = bytes.fromhex("ff1500304000 c3")  # The string is present, but not passed as an argument.
        self.assertFalse(fixture(code, name="CreateFileA", strings=b"\\\\.\\PhysicalDrive7\0")["code_features"]["signals"])

    def test_x64_executable_allocation_and_unknown_partial_register(self):
        code = bytes.fromhex("31c9 ba00100000 41b800300000 41b940000000")
        call_rva = 0x1000 + len(code)
        code += b"\xff\x15" + struct.pack("<i", 0x3000-call_rva-6) + b"\xc3"
        report = fixture(code, name="VirtualAlloc", architecture="AMD64")
        self.assertEqual(report["code_features"]["signals"][0]["feature"], "executable_memory")
        # AL=0x40 does not make the rest of an unknown EAX known.
        code = bytes.fromhex("b040 50 6800300000 6800100000 6a00 ff1500304000 c3")
        self.assertFalse(fixture(code, name="VirtualAlloc")["code_features"]["signals"])

    def test_entry_point_is_scanned_before_large_prefix_and_limits_are_explicit(self):
        code = b"\x90" * 500 + built_string("CryptEncrypt") + bytes.fromhex("8d45c0 50 6834120000 ff1500304000 c3")
        with patch.object(code_features, "MAX_INSTRUCTIONS", 30):
            report = fixture(code, entry=0x1000+500)
        self.assertEqual(report["code_features"]["status"], "partial")
        self.assertIn("CryptEncrypt", [s["text"] for s in report["code_features"]["strings"]])

    def test_control_flow_does_not_merge_incompatible_constants(self):
        code = bytes.fromhex("b840000000 7500 50 6800300000 6800100000 6a00 ff1500304000 c3")
        self.assertFalse(fixture(code, name="VirtualAlloc")["code_features"]["signals"])


class CoverageAndCapabilityTests(unittest.TestCase):
    def test_analysis_and_display_budgets_are_independent(self):
        data = b"noise\0" * 2000 + b"cmd.exe\0\0" + "wide-late-string".encode("utf-16le")
        limits = []
        rows = extract_strings(data, [], limits)
        self.assertFalse(limits)
        self.assertIn("cmd.exe", [s["text"] for s in rows])
        self.assertIn("wide-late-string", [s["text"] for s in rows])
        self.assertLessEqual(len(string_previews(rows)), 400)
        with patch("decompai.static_analysis.pe.MAX_ANALYSIS_STRINGS", 10):
            limits = []
            self.assertEqual(len(extract_strings(data, [], limits)), 10)
            self.assertTrue(limits)
        with patch("decompai.static_analysis.pe.MAX_ANALYSIS_TEXT_BYTES", 9):
            limits = []
            rows = extract_strings(data, [], limits)
            self.assertLessEqual(sum(len(s["text"]) for s in rows), 9)
            self.assertTrue(limits)

    def test_broad_capabilities_score_without_forcing_a_malware_type(self):
        report = make_report({"kernel32.dll": ["OpenProcess", "ReadProcessMemory", "VirtualAlloc", "CreateThread", "GetProcAddress"]})
        self.assertFalse(evaluate(report))
        self.assertEqual(heuristics.score(report)["score"], 23)
        self.assertIn("не дают достаточных оснований", report["threat_classification"]["reason"])
        # A stronger memory-loader capability replaces its weaker overlapping bucket.
        report = make_report({"kernel32.dll": ["VirtualAlloc", "VirtualProtect", "CreateThread", "GetProcAddress"]})
        evaluate(report)
        self.assertEqual(heuristics.score(report)["score"], 20)

    def test_resource_content_is_required_and_filenames_do_not_classify(self):
        apis = {"kernel32.dll": ["LoadResource", "WriteFile", "GetProcAddress", "CreateProcessW"]}
        for name in ("application.exe", "ransomware-worm-trojan.exe"):
            report = make_report(apis, filename=name)
            self.assertFalse(evaluate(report))
            resource = dict(type="RT_RCDATA", rva=0x8000, offset=0x6000, size=512, entropy=7.8, opaque=True)
            report = make_report(apis, filename=name, properties={"pe": {"resources": [resource]}})
            self.assertEqual(evaluate(report), {"dropper"})
            self.assertEqual(heuristics.score(report)["score"], 45)

    def test_no_evidence_with_incomplete_coverage_is_not_zero_risk(self):
        report = make_report()
        report["stages"]["static"] = "partial"
        evaluate(report)
        self.assertIsNone(heuristics.score(report)["score"])
        report["stages"]["static"] = "completed"
        self.assertEqual(heuristics.score(report)["score"], 0)
