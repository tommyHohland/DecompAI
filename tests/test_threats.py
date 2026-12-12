"""General capability profiles, benign counterexamples and inert PE integration."""
import copy
import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from decompai import heuristics
from decompai.classifier import add_finding, classify
from decompai.cli import main
from decompai.database.analysis import save_analysis
from decompai.pipeline import analyze
from decompai.static_analysis import context_checks, threats
from decompai.static_analysis.pe import MAX_ANALYSIS_STRING_BYTES

ROOT = Path(__file__).resolve().parents[1]
NOTE = "Your files are encrypted. Pay bitcoin to recover your files."
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
CRYPTO = {"kernel32.dll": ["FindFirstFileW", "ReadFile", "WriteFile"], "advapi32.dll": ["CryptEncrypt"]}
SHELL = {"kernel32.dll": ["CreateProcessW", "CreatePipe"], "ws2_32.dll": ["connect", "recv", "send"]}
STEAL = {"kernel32.dll": ["ReadFile"], "crypt32.dll": ["CryptUnprotectData"], "ws2_32.dll": ["connect", "send"]}


def make_report(apis=None, strings=(), filename="sample.exe", **extra):
    imports = [dict(dll=dll, name=name, iat_rva=0x2000 + index * 8, offset=0x600 + index * 8)
               for index, (dll, name) in enumerate((dll, name) for dll, names in (apis or {}).items() for name in names)]
    report = dict(sha256="a" * 64, filename=filename, input_status="supported", input_reason="Native PE",
                  evidence=[], findings=[], warnings=[], limits=[], stages={"imports": "completed"},
                  pe={"imports": imports}, database={"status": "disabled"})
    report.update(extra)
    rows = [dict(text=text, encoding="ASCII", offset=0x800 + i * 0x1000) for i, text in enumerate(strings)]
    threats.inspect_strings(report, rows)
    context_checks.inspect(report)
    return report


def evaluate(report):
    threats.inspect(report)
    classify(report)
    return {item["category"] for item in report["classes"]}


def inert_pe(apis):
    """Append a real import directory to a benign PE; its entry point is RET.

    The listed APIs are never called, and no fixture is executed in these tests.
    This tests the import parser/worker boundary without shipping malware.
    """
    data = bytearray((ROOT / "examples/empty.exe").read_bytes())
    nt = struct.unpack_from("<I", data, 60)[0]
    opt = nt + 24
    count = struct.unpack_from("<H", data, nt + 6)[0]
    table = opt + struct.unpack_from("<H", data, nt + 20)[0]
    raw_offset, rva = len(data), 0x4000
    block = bytearray(20 * (len(apis) + 1))

    def append(blob, alignment=1):
        block.extend(b"\0" * (-len(block) % alignment))
        address = rva + len(block)
        block.extend(blob)
        return address

    for index, (dll, names) in enumerate(apis.items()):
        library = append(dll.encode() + b"\0")
        hints = [append(b"\0\0" + name.encode() + b"\0", 2) for name in names]
        lookup = b"".join(struct.pack("<Q", hint) for hint in hints) + b"\0" * 8
        original, iat = append(lookup, 8), append(lookup, 8)
        struct.pack_into("<IIIII", block, index * 20, original, 0, 0, library, iat)
    struct.pack_into("<H", data, nt + 6, count + 1)
    struct.pack_into("<I", data, opt + 56, 0x5000)
    struct.pack_into("<II", data, opt + 112 + 8, rva, 20 * (len(apis) + 1))
    struct.pack_into("<II", data, opt + 112 + 12 * 8, 0, 0)
    struct.pack_into("<8sIIIIIIHHI", data, table + count * 40,
                     b".check", 0x1000, rva, 0x1000, raw_offset, 0, 0, 0, 0, 0x40000040)
    data[0x400] = 0xC3
    return bytes(data) + bytes(block).ljust(0x1000, b"\0")


class ProfileTests(unittest.TestCase):
    def test_independent_profiles_and_traceable_evidence(self):
        cases = [
            (CRYPTO, [NOTE], "sample.exe", {"encryptor", "ransomware"}),
            (SHELL, ["cmd.exe /c"], "sample.exe", {"backdoor"}),
            ({"kernel32.dll": ["WriteProcessMemory", "CreateRemoteThread"]}, [], "invoice.pdf.exe", {"trojan"}),
            ({"urlmon.dll": ["URLDownloadToFileW"], "kernel32.dll": ["CreateProcessW"],
              "advapi32.dll": ["RegSetValueExW"]}, [RUN_KEY], "sample.exe", {"downloader"}),
            (STEAL, [r"Chrome\User Data\Default\Login Data"], "sample.exe", {"spyware"}),
            ({"user32.dll": ["GetAsyncKeyState"], "kernel32.dll": ["WriteFile"],
              "ws2_32.dll": ["connect", "send"], "advapi32.dll": ["RegSetValueExW"]}, [RUN_KEY], "sample.exe", {"keylogger"}),
            ({"kernel32.dll": ["GetModuleFileNameW", "CopyFileW"], "netapi32.dll": ["NetShareEnum"],
              "advapi32.dll": ["OpenSCManagerW", "CreateServiceW", "StartServiceW"]},
             [r"\\host\ADMIN$\copy.exe"], "sample.exe", {"worm"}),
            ({"kernel32.dll": ["GetModuleFileNameW", "CopyFileW", "GetLogicalDrives", "WriteFile"]},
             ["autorun.inf", "open=copy.exe"], "sample.exe", {"worm"}),
            ({"kernel32.dll": ["CreateFileW", "WriteFile", "SetFilePointerEx", "CreateProcessW"]},
             [r"\\.\PhysicalDrive0", "vssadmin delete shadows /all /quiet"], "sample.exe", {"wiper"}),
            ({"user32.dll": ["BlockInput", "SetWindowPos"]}, ["Your computer is locked. Pay a ransom."],
             "sample.exe", {"ransomware"}),
        ]
        for apis, strings, name, expected in cases:
            with self.subTest(expected=expected, name=name):
                report = make_report(apis, strings, name)
                self.assertEqual(evaluate(report), expected)
                evidence = {ev["id"] for ev in report["evidence"]}
                for item in report["classes"]:
                    self.assertEqual(item["confidence"], "низкая")
                    self.assertGreaterEqual(len(item["indicators"]), 3)
                findings = [f for f in report["findings"] if f.get("classification_method")]
                for finding in findings:
                    self.assertTrue(set(finding["evidence_ids"]) <= evidence)
                    self.assertGreaterEqual(len(finding["evidence_ids"]), 3)
                # Several related types count as one triage contribution.
                bucket, = [c for c in heuristics.score(report)["contributions"] if c["key"] == "threat_type"]
                self.assertEqual(bucket["points"], 25)

    def test_encryptor_without_payment_and_multi_type_downloader_trojan(self):
        apis = copy.deepcopy(CRYPTO)
        apis["kernel32.dll"].append("CreateProcessA")
        self.assertEqual(evaluate(make_report(apis, ["wmic shadowcopy delete"])), {"encryptor"})
        downloader = {"urlmon.dll": ["URLDownloadToFileA"], "kernel32.dll": ["CreateProcessA"]}
        self.assertEqual(evaluate(make_report(downloader, filename="document.pdf.exe")), {"downloader", "trojan"})
        self.assertEqual(evaluate(make_report(SHELL, ["cmd.exe"], "photo.jpg.exe")), {"backdoor", "trojan"})

    def test_benign_capabilities_and_strings_are_not_types(self):
        cases = [
            make_report(CRYPTO),  # Encryption/backup software without extortion/sabotage.
            make_report(strings=[NOTE, "Petya WannaCry trojan worm backdoor", RUN_KEY]),
            make_report({"kernel32.dll": ["CreateFileW", "WriteFile", "CreateProcessW"]}),
            make_report({"urlmon.dll": ["URLDownloadToFileW"], "kernel32.dll": ["CreateProcessW"]}),
            make_report({"user32.dll": ["GetAsyncKeyState"]}),
            make_report({"kernel32.dll": ["GetModuleFileNameW", "CopyFileW"]}),
            make_report(filename="invoice.pdf.exe"),
            make_report(SHELL),  # No shell content or other command context.
            make_report({"kernel32.dll": ["LoadLibraryW", "GetProcAddress", "NtLoadDriver"]}),
            make_report({"ws2_32.dll": ["connect", "recv", "send"]}, ["https://example.test"]),
            make_report({"custom.dll": sum(CRYPTO.values(), [])}, [NOTE]),
        ]
        for report in cases:
            with self.subTest(imports=report["pe"]["imports"], filename=report["filename"]):
                self.assertFalse(evaluate(report))

    def test_each_encryption_capability_is_required(self):
        for dll, names in CRYPTO.items():
            for name in names:
                apis = copy.deepcopy(CRYPTO)
                apis[dll].remove(name)
                with self.subTest(missing=name):
                    self.assertFalse(evaluate(make_report(apis, [NOTE])))

    def test_families_hashes_and_yara_metadata_do_not_assign_types(self):
        report = make_report(strings=["Petya WannaCry ransomware"])
        add_finding(report, "Petya_Ransomware", "known_sample", "hash match", [], family="Petya",
                    metadata={"category": "ransomware", "type": "worm", "score": 100})
        self.assertFalse(evaluate(report))
        self.assertEqual(report["families"][0]["name"], "Petya")
        self.assertEqual(report["families"][0]["confidence"], "высокая")

    def test_resolved_external_calls_and_decorated_x86_names(self):
        report = make_report(strings=[NOTE])
        calls = [dict(external=True, library=dll.upper(), name="_" + name + "@16", rva=0x1000 + i * 6)
                 for i, (dll, name) in enumerate((dll, n) for dll, names in CRYPTO.items() for n in names)]
        report["ghidra"] = dict(status="partial", functions=[dict(rva=0x1000, calls=calls)])
        self.assertEqual(evaluate(report), {"encryptor", "ransomware"})
        self.assertTrue(any(e.get("function_rva") == 0x1000 for e in report["evidence"]))
        report = make_report(strings=[NOTE], ghidra=dict(status="completed", functions=[
            dict(rva=0x1000, calls=[dict(c, external=False) for c in calls])]))
        self.assertFalse(evaluate(report))

    def test_partial_unsupported_and_failed_inputs(self):
        report = make_report(CRYPTO, [NOTE])
        report["stages"]["imports"] = "partial"
        self.assertEqual(evaluate(report), {"encryptor", "ransomware"})
        self.assertEqual(report["threat_classification"]["status"], "partial")
        for status in ("invalid", "unsupported", "unread"):
            report = make_report(CRYPTO, [NOTE], input_status=status)
            self.assertFalse(evaluate(report))
            self.assertEqual(report["threat_classification"]["status"], "skipped")

    def test_utf16_coordinates_limits_and_duplicate_hints(self):
        report = make_report(CRYPTO)
        prefix = "A" * 300 + " "
        text = prefix + NOTE
        row = dict(text=text, offset=99, encoding="UTF-16LE", length=2 * len(text))
        threats.inspect_strings(report, [row] * 100)
        self.assertEqual(evaluate(report), {"encryptor", "ransomware"})
        signals = report["threat_signals"]
        self.assertLessEqual(len(signals), threats.MAX_EXAMPLES)
        # Match begins with "files", after "Your ".
        self.assertEqual(signals[0]["offset"], 99 + 2 * (len(prefix) + 5))
        self.assertTrue(all(c["confidence"] == "низкая" for c in report["classes"]))
        limited = make_report(CRYPTO)
        threats.inspect_strings(limited, [dict(row, length=2 * len(text) + 20)])
        evaluate(limited)
        self.assertEqual(limited["threat_classification"]["status"], "partial")


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        env = patch.dict(os.environ, DECOMPAI_DB_CONFIG="")
        env.start()
        self.addCleanup(env.stop)

    def test_real_worker_long_strings_exports_cli_and_jsonb_storage(self):
        data = inert_pe(CRYPTO)
        for encoding, scale in (("ascii", 1), ("utf-16le", 2)):
            with self.subTest(encoding=encoding):
                path = self.root / "inert.exe"
                prefix = "A" * 300 + " "
                path.write_bytes(data + b"\0" + (prefix + NOTE).encode(encoding))
                report, directory = analyze(path, self.root / "out", static_only=True)
                self.assertEqual({c["category"] for c in report["classes"]}, {"encryptor", "ransomware"})
                self.assertEqual(report["threat_classification"]["status"], "completed")
                self.assertEqual(report["verdict"], "требует проверки")
                self.assertEqual(report["heuristic"]["score"], 40)
                signal, = report["threat_signals"]
                self.assertEqual(signal["offset"], len(data) + 1 + (len(prefix) + 5) * scale)
                self.assertEqual(json.loads((directory / "report.json").read_text()), report)
                txt = (directory / "findings.txt").read_text()
                self.assertIn("Тип угрозы (гипотеза): вымогатель", txt)
                self.assertIn("Тип угрозы (гипотеза): шифровальщик", txt)
                self.assertIn("Признаки: обход файлов", txt)

        # The existing JSONB report column persists all classification fields.
        conn = MagicMock()
        with patch("decompai.database.analysis.configuration", return_value={}), \
             patch("decompai.database.analysis.connect") as connect, \
             patch("decompai.database.analysis.register_heuristic_hash", return_value={"status": "below_threshold"}):
            connect.return_value.__enter__.return_value = conn
            save_analysis(report)
        insert = next(c for c in conn.execute.call_args_list if "INSERT INTO analysis_runs" in c.args[0])
        saved = insert.args[1][2].obj
        self.assertEqual(json.loads(json.dumps(saved)), report)
        self.assertEqual(saved["database"]["storage"], "saved")

        stdout = io.StringIO()
        with patch("sys.argv", ["decompai", "analyze", str(path), "--static-only", "--out", str(self.root / "cli")]), redirect_stdout(stdout):
            self.assertEqual(main(), 0)
        self.assertIn("Типы угроз (гипотезы):", stdout.getvalue())
        self.assertIn("вымогатель — уверенность низкая", stdout.getvalue())

    def test_missing_and_truncated_data_remain_explicit(self):
        path = self.root / "inert.exe"
        path.write_bytes(inert_pe(CRYPTO) + b"\0" + b"A" * (MAX_ANALYSIS_STRING_BYTES + 1) + NOTE.encode())
        report, _ = analyze(path, self.root / "out", static_only=True)
        self.assertFalse(report["classes"])
        self.assertEqual(report["threat_classification"]["status"], "partial")
        report, _ = analyze(self.root / "missing", self.root / "out")
        self.assertFalse(report["classes"])
        self.assertEqual(report["threat_classification"]["status"], "skipped")
