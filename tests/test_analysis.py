import hashlib
import json
import os
import struct
import tempfile
import unittest
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from decompai import __version__
from decompai.classifier import BEHAVIOR_RULES, add_behavior_findings, classify, decide
from decompai.pipeline import analyze, dependency_versions
from decompai.static_analysis.supervisor import MAX_BYTES
from decompai.static_analysis.worker import inspect

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class StaticTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.base = Path(self.tmp.name)
        self.out = self.base / "out"
        self.control = (EXAMPLES / "empty.exe").read_bytes()

    def scan(self, data):
        path = self.base / "input.bin"
        path.write_bytes(data)
        report = inspect(path, hashlib.sha256(data).hexdigest())
        classify(report)
        return report

    def test_clean_controls(self):
        for filename in ["empty.exe", "file.exe", "pid.exe"]:
            with self.subTest(filename=filename):
                report, _ = analyze(EXAMPLES / filename, self.out)
                self.assertEqual(report["route"], "needs_sandbox")
                self.assertEqual(report["verdict"], "признаков не обнаружено")
                self.assertEqual(report["sandbox"]["status"], "skipped")
                self.assertEqual(report["classes"], [])
                self.assertEqual(report["input_status"], "supported")
        report, _ = analyze(EXAMPLES / "file.exe", self.out, static_only=True)
        self.assertIn("--static-only", report["sandbox"]["reason"])
        self.assertIn("CreateFileW", [imp["name"] for imp in report["pe"]["imports"]])

    def test_supported_anomalies(self):
        data = bytearray(self.control)
        nt = struct.unpack_from("<I", data, 60)[0]
        opt = nt + 24
        section = opt + struct.unpack_from("<H", data, nt + 20)[0]
        flags = struct.unpack_from("<I", data, section + 36)[0]
        struct.pack_into("<I", data, section + 36, flags | 0x80000000)
        struct.pack_into("<I", data, opt+16, 0x2000)
        report = self.scan(data)
        self.assertEqual({f["rule"] for f in report["findings"]}, {"PE_WX_SECTION", "PE_ENTRY_LOCATION"})
        self.assertEqual(decide(report)[1], "needs_sandbox")
        self.assertEqual(report["classes"], [])

    def test_invalid_unsupported_and_limits(self):
        nt = struct.unpack_from("<I", self.control, 60)[0]
        variants = [(b"not an EXE", "invalid"), (self.control[:nt+10], "invalid"),
                    (self.control[:-800], "invalid")]
        for offset, fmt, value in [(nt+4,"H",0xaa64), (nt+22,"H",0x2002),
                                   (nt+24+68,"H",1), (nt+24+112+14*8,"I",0x1234)]:
            data = bytearray(self.control)
            struct.pack_into("<"+fmt, data, offset, value)
            variants.append((data, "unsupported"))
        for data, status in variants:
            with self.subTest(status=status, size=len(data)):
                result = self.scan(data)
                self.assertEqual(result["input_status"], status)
                self.assertEqual(decide(result)[1], "stop")
        large = self.base / "large.exe"
        with large.open("wb") as handle:
            handle.truncate(MAX_BYTES + 1)
        report, directory = analyze(large, self.out)
        self.assertEqual(report["route"], "stop")
        self.assertIsNone(report["sha256"])
        self.assertTrue((directory / "report.json").is_file())

    def test_failed_and_missing_input_returns_report(self):
        with patch("decompai.static_analysis.supervisor.WORKER_SECONDS", 0):
            report, _ = analyze(EXAMPLES / "empty.exe", self.out)
        self.assertEqual(report["stages"]["static"], "failed")
        self.assertEqual(report["verdict"], "недостаточно данных")
        missing, directory = analyze(self.base / "missing", self.out)
        self.assertEqual(missing["route"], "stop")
        self.assertTrue((directory / "findings.txt").is_file())

    def test_wide_strings_and_duplicate_locations(self):
        data = self.control + ("P2PInfect\0winminer\0winminer").encode("utf-16le")
        result = self.scan(data)
        self.assertTrue(any(s["encoding"] == "UTF-16LE" and "P2PInfect" in s["text"]
                            for s in result["pe"]["strings"]))
        self.assertFalse(result["classes"])


class SandboxPipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.base = Path(self.tmp.name)
        self.out = self.base / "out"

    def test_opt_in_sandbox_summary_is_saved(self):
        run_id = "b" * 32
        result = SimpleNamespace(directory="", report={
            "schema_version": 1, "run_id": run_id, "status": "completed",
            "runtime_seconds": 1.0, "event_count": 0, "api_calls": 0,
            "counts": {"api": 0}, "anti_analysis": {"suspected": False},
            "warnings": [], "errors": [],
        })
        with patch("decompai.sandbox.emulator.run_sandbox", return_value=result) as runner:
            report, directory = analyze(EXAMPLES / "empty.exe", self.out, sandbox=True)
        self.assertTrue(runner.called)
        self.assertEqual(report["sandbox"]["status"], "completed")
        self.assertIn("Speakeasy", report["sandbox"]["reason"])
        saved = json.loads((directory / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["sandbox"]["run_id"], run_id)

    def test_sandbox_is_skipped_for_non_pe(self):
        path = self.base / "note.bin"
        path.write_bytes(b"not an executable")
        with patch("decompai.sandbox.emulator.run_sandbox") as runner:
            report, _ = analyze(path, self.out, sandbox=True)
        self.assertEqual(report["sandbox"]["status"], "skipped")
        self.assertIn("PE x86/x64", report["sandbox"]["reason"])
        runner.assert_not_called()

    def test_sandbox_limit_is_reported_as_partial(self):
        result = SimpleNamespace(directory="", report={
            "schema_version": 1, "run_id": "c" * 32, "status": "limit",
            "partial": True, "data_status": "sufficient",
            "execution_limit": {"type": "api_call_limit", "limit": 1,
                                "api": "kernel32.CreateFileW"},
            "runtime_seconds": 0.1, "event_count": 5, "api_calls": 2,
            "counts": {"api": 2, "file": 2}, "anti_analysis": {"suspected": False},
            "warnings": [], "errors": [],
        })
        with patch("decompai.sandbox.emulator.run_sandbox", return_value=result):
            report, _ = analyze(EXAMPLES / "empty.exe", self.out, sandbox=True)
        sandbox = report["sandbox"]
        self.assertEqual(sandbox["status"], "limit")
        self.assertIn("остановлена по лимиту", sandbox["reason"])
        self.assertIn("результаты частичные", sandbox["reason"])
        self.assertIn("api_call_limit", sandbox["reason"])

    def test_sandbox_start_failure_is_insufficient_data(self):
        from decompai.sandbox.backend import SandboxError
        with patch("decompai.sandbox.emulator.run_sandbox",
                   side_effect=SandboxError("Speakeasy недоступен")):
            report, _ = analyze(EXAMPLES / "empty.exe", self.out, sandbox=True)
        sandbox = report["sandbox"]
        self.assertEqual(sandbox["status"], "failed")
        self.assertFalse(sandbox["execution_started"])
        self.assertEqual(sandbox["data_status"], "insufficient")
        self.assertEqual(sandbox["anti_analysis"]["data_status"], "insufficient")
        self.assertEqual(sandbox["anti_analysis"]["summary"], "Недостаточно данных")
        self.assertIn("Недостаточно", sandbox["reason"])


class VersionTests(unittest.TestCase):
    def test_source_checkout_falls_back_to_package_version(self):
        with patch("decompai.pipeline.version", side_effect=PackageNotFoundError("decompai")):
            versions = dependency_versions()
        self.assertEqual(versions["decompai"], __version__)
        self.assertEqual(set(versions), {"decompai", "pefile", "yara-python", "capstone"})


class BehaviorTests(unittest.TestCase):
    @staticmethod
    def observation(kind, record_id, source="sysmon", subject="same-object"):
        return dict(kind=kind, record_id=record_id, source=source, subject=subject, mode="test", sha256="a"*64)

    def evaluate(self, observations):
        report = dict(sha256="a"*64, evidence=[], findings=[])
        add_behavior_findings(report, observations)
        classify(report)
        return {c["category"] for c in report["classes"]}

    def test_decision_table(self):
        for category, (a, b, veto) in BEHAVIOR_RULES.items():
            with self.subTest(category=category):
                first = self.observation(a, "17", "sensor-1")
                second = self.observation(b, "91", "sensor-2")
                self.assertEqual(self.evaluate([first, second]), {category})
                for pair in ([first], [second], [first, first],
                             [first, dict(second, sha256="c"*64)],
                             [first, dict(second, subject="other")],
                             [first, dict(second, source="sensor-1", record_id="17")],
                             [first, second, self.observation(veto, "92")]):
                    self.assertEqual(self.evaluate(pair), set())

    def test_independent_rootkit_views_and_benign_apis(self):
        self.assertEqual(self.evaluate([self.observation("object_present","1"),
                                        self.observation("object_concealed","2")]), set())
        self.assertEqual(self.evaluate([self.observation("process_access","7",subject="self"),
                                        self.observation("file_change","8")]), set())
