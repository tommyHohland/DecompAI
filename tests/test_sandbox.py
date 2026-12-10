import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from decompai.sandbox.backend import SandboxError, SandboxOptions
from decompai.sandbox.cli import _run
from decompai.sandbox.describe import DESCRIPTION_LIMIT
from decompai.sandbox.emulator import check_environment, run_sandbox
from decompai.sandbox.isolation import (
    MIN_VIRTUAL_MEMORY_BYTES, ProcessGuard, virtual_memory_limit_bytes,
)
from decompai.sandbox.normalize import build_summary, build_trace, normalize_report
from decompai.sandbox.report import read_sandbox_report
from decompai.sandbox.worker import extract_dropped
from decompai.correlation.trace import read_trace

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
HASH = "a" * 64


def api_event(name, args=None, **extra):
    event = {
        "event": "api",
        "api_name": name,
        "args": [{"name": "arg", "type": "int", "display": "0x1", "value": 1}]
        if args is None else args,
        "return_value": "0x1",
        "pos": {"pid": 10, "tid": 11, "pc": "0x401000"},
    }
    event.update(extra)
    return event


def api_arg(name, display, value=None, kind="str"):
    item = {"name": name, "type": kind, "display": display}
    if value is not None:
        item["value"] = value
    return item


def report_with(*events, runtime=2.0, api_calls=None):
    return {
        "report_version": "7.1.0",
        "arch": "x86",
        "file_type": "exe",
        "image_base": 4194304,
        "emulation_total_runtime": runtime,
        "runs": [{
            "api_call_count": len(events) if api_calls is None else api_calls,
            "events": list(events),
        }],
    }


def normalize(report, options=None, **extra):
    values = dict(
        sha256=HASH, filename="sample.exe", size=123, run_id="run",
        created_at="2026-12-02T12:00:00Z", backend_version="2.1.0",
        status="completed", wall_time=1.0,
    )
    values.update(extra)
    return normalize_report(report, options or SandboxOptions(), **values)


class EnvironmentTests(unittest.TestCase):
    def test_check_environment_has_required_shape(self):
        info = check_environment()
        self.assertIsInstance(info["ready"], bool)
        self.assertIn("version", info["python"])
        self.assertIn("installed", info["speakeasy"])
        self.assertIn("mechanisms", info["isolation"])
        self.assertIn("memory_mb", info["limits"])

    def test_missing_sample_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SandboxError):
                run_sandbox(Path(tmp) / "missing.exe", tmp)

    def test_virtual_memory_limit_leaves_room_for_unicorn_buffers(self):
        self.assertGreaterEqual(MIN_VIRTUAL_MEMORY_BYTES, 8 * 1024 ** 3)
        self.assertEqual(virtual_memory_limit_bytes(64), MIN_VIRTUAL_MEMORY_BYTES)
        self.assertEqual(virtual_memory_limit_bytes(512), MIN_VIRTUAL_MEMORY_BYTES)
        self.assertEqual(virtual_memory_limit_bytes(8192), 32 * 1024 ** 3)

    def test_worker_crash_is_reported_with_log_tail(self):
        class Child:
            pid = 1
            returncode = 1

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                return self.returncode

            def kill(self):
                pass

        def fake_launch(command, cwd, options, stdout, stderr):
            stderr.write(b"Could not allocate dynamic translator buffer\n")
            stderr.flush()
            return ProcessGuard(child=Child())

        with tempfile.TemporaryDirectory() as tmp:
            with patch("decompai.sandbox.emulator.launch", fake_launch):
                result = run_sandbox(EXAMPLES / "empty.exe", tmp,
                                     SandboxOptions(timeout=5, memory_mb=512))
        self.assertEqual(result.report["status"], "failed")
        self.assertEqual(result.report["data_status"], "insufficient")
        [error] = result.report["errors"]
        self.assertEqual(error["type"], "worker_failure")
        self.assertIn("код 1", error["message"])
        self.assertIn("dynamic translator buffer", error["message"])


class CliTests(unittest.TestCase):
    def _run_with_status(self, status):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "sandbox" / "run"
            directory.mkdir(parents=True)
            (directory / "summary.txt").write_text("Статус: " + status + "\n",
                                                   encoding="utf-8")
            args = SimpleNamespace(
                timeout=30, memory_mb=512, api_calls=10, events=100, deep=False,
                children=False, exports=False, no_dropped=True,
                file=str(EXAMPLES / "empty.exe"), out=tmp,
            )
            result = SimpleNamespace(directory=str(directory),
                                     report={"status": status})
            with patch("decompai.sandbox.cli.run_sandbox", return_value=result):
                with contextlib.redirect_stdout(io.StringIO()):
                    return _run(args)

    def test_limit_run_exits_non_zero(self):
        self.assertEqual(self._run_with_status("limit"), 2)
        self.assertEqual(self._run_with_status("timeout"), 2)
        self.assertEqual(self._run_with_status("failed"), 2)
        self.assertEqual(self._run_with_status("completed"), 0)


class NormalizeTests(unittest.TestCase):
    def test_file_process_registry_and_network_events(self):
        report = report_with(
            api_event("kernel32.CreateFileW"),
            {"event": "file_create", "path": "C:\\Temp\\a.txt",
             "open_flags": ["CREATE_ALWAYS"], "pos": {"pid": 10, "tid": 11, "pc": "0x401010"}},
            {"event": "process_create", "path": "C:\\Windows\\notepad.exe",
             "command_line": "notepad.exe", "pos": {"pid": 10, "tid": 11}},
            {"event": "reg_write_value", "path": "HKCU\\Software\\X", "value_name": "v",
             "pos": {"pid": 10, "tid": 11}},
            {"event": "net_dns", "query": "example.com", "response": "203.0.113.10",
             "pos": {"pid": 10, "tid": 11}},
        )
        sandbox, events = normalize(report)
        self.assertEqual(sandbox["status"], "completed")
        self.assertEqual(sandbox["counts"]["api"], 1)
        self.assertEqual(sandbox["counts"]["file"], 1)
        self.assertEqual(sandbox["counts"]["process"], 1)
        self.assertEqual(sandbox["counts"]["registry"], 1)
        self.assertEqual(sandbox["counts"]["network"], 1)
        self.assertFalse(sandbox["anti_analysis"]["suspected"])
        self.assertEqual([event["type"] for event in events],
                         ["api", "file", "process", "registry", "network"])
        self.assertEqual(events[0]["subject"], "kernel32.CreateFileW")
        self.assertEqual(events[1]["details"]["open_flags"], ["CREATE_ALWAYS"])
        trace = build_trace(HASH, events, "run")
        self.assertEqual({item["kind"] for item in trace["events"]},
                         {"file_change", "process_create", "registry_change", "network_connection"})

    def test_readable_descriptions_and_file_handle_correlation(self):
        report = report_with(
            api_event("kernel32.CreateFileA", [
                api_arg("lpFileName", "C:\\Temp\\a.txt"),
                api_arg("dwDesiredAccess", "GENERIC_WRITE", 0x40000000, "int"),
                api_arg("dwCreationDisposition", "CREATE_NEW", 1, "int"),
            ], return_value="0xa8"),
            api_event("kernel32.WriteFile", [
                api_arg("hFile", "0xa8", 0xa8, "handle"),
                api_arg("nNumberOfBytesToWrite", "128", 128, "int"),
            ]),
            api_event("kernel32.CloseHandle", [api_arg("hObject", "0xa8", 0xa8, "handle")]),
            api_event("kernel32.CreateDirectoryA", [api_arg("lpPathName", "C:\\Temp\\New")]),
            api_event("kernel32.CreateProcessA", [api_arg("lpCommandLine", "notepad.exe")]),
            api_event("advapi32.RegSetValueExA", [
                api_arg("hKey", "HKEY_CURRENT_USER"),
                api_arg("lpSubKey", "Software\\X"),
                api_arg("lpValueName", "v"),
            ], return_value="0x0"),
            api_event("ws2_32.gethostbyname", [api_arg("name", "example.com")]),
        )
        _, events = normalize(report)
        descriptions = [event["description"] for event in events]
        self.assertTrue(descriptions[0].startswith("Создал файл: C:\\Temp\\a.txt"))
        self.assertEqual(descriptions[1], "Записал 128 байт в файл: C:\\Temp\\a.txt")
        self.assertEqual(descriptions[2], "Закрыл файл: C:\\Temp\\a.txt")
        self.assertEqual(descriptions[3], "Создал папку: C:\\Temp\\New")
        self.assertEqual(descriptions[4], "Запустил процесс: notepad.exe")
        self.assertIn("Записал значение реестра: HKEY_CURRENT_USER\\Software\\X\\v",
                      descriptions[5])
        self.assertEqual(descriptions[6], "Запросил DNS: example.com")
        self.assertTrue(all(event["notable"] for event in events))

    def test_api_descriptions_follow_return_values(self):
        report = report_with(
            api_event("kernel32.CreateProcessW",
                      [api_arg("lpCommandLine", "bad.exe")], return_value="0x0"),
            api_event("kernel32.CreateProcessW",
                      [api_arg("lpCommandLine", "good.exe")], return_value="0x1"),
            api_event("kernel32.CreateFileW", [
                api_arg("lpFileName", "C:\\Temp\\a.txt"),
                api_arg("dwCreationDisposition", "OPEN_EXISTING", 3, "int"),
            ], return_value="0xffffffffffffffff"),
            api_event("kernel32.WriteFile", [
                api_arg("hFile", "0x0", 0, "handle"),
                api_arg("nNumberOfBytesToWrite", "16", 16, "int"),
            ], return_value="0x0"),
            api_event("advapi32.RegSetValueExA", [
                api_arg("hKey", "HKEY_CURRENT_USER"),
                api_arg("lpSubKey", "Software\\X"),
                api_arg("lpValueName", "v"),
            ], return_value="0x5"),
            api_event("advapi32.RegSetValueExA", [
                api_arg("hKey", "HKEY_CURRENT_USER"),
                api_arg("lpSubKey", "Software\\Y"),
                api_arg("lpValueName", "w"),
            ], return_value="0x0"),
            api_event("kernel32.CreateProcessW",
                      [api_arg("lpCommandLine", "legacy.exe")], return_value=None),
        )
        _, events = normalize(report)
        descriptions = [event["description"] for event in events]
        self.assertEqual(descriptions[0], "Не удалось запустить процесс: bad.exe")
        self.assertEqual(descriptions[1], "Запустил процесс: good.exe")
        self.assertTrue(descriptions[2].startswith("Не удалось открыть файл: C:\\Temp\\a.txt"))
        self.assertTrue(descriptions[3].startswith("Не удалось записать 16 байт"))
        self.assertTrue(descriptions[4].startswith("Не удалось записать значение реестра"))
        self.assertTrue(descriptions[5].startswith("Записал значение реестра"))
        self.assertEqual(descriptions[6], "Запустил процесс: legacy.exe")

    def test_api_call_limit_marks_partial_and_suppresses_anti_analysis(self):
        report = report_with(
            api_event("kernel32.CreateFileW",
                      [api_arg("lpFileName", "C:\\Temp\\a.txt")], return_value="0x0"),
            api_calls=1,
        )
        report["runs"][0]["error"] = {
            "type": "api_call_limit", "pc": "0x40107f", "tid": 1260, "pid": 1240,
            "limit": 1, "last_api": "kernel32.CreateFileW",
        }
        sandbox, events = normalize(report)
        self.assertEqual(sandbox["status"], "limit")
        self.assertTrue(sandbox["partial"])
        limit = sandbox["execution_limit"]
        self.assertEqual(limit["type"], "api_call_limit")
        self.assertEqual(limit["limit"], 1)
        self.assertEqual(limit["api"], "kernel32.CreateFileW")
        self.assertFalse(sandbox["anti_analysis"]["suspected"])
        self.assertEqual(sandbox["anti_analysis"]["data_status"], "sufficient")
        error = next(event for event in events if event["type"] == "error")
        self.assertIn("api_call_limit", error["description"])
        self.assertIn("лимит 1", error["description"])
        summary = build_summary(sandbox, events)
        self.assertIn("остановлена по лимиту", summary)
        self.assertIn("результаты частичные", summary)

    def test_runtime_error_marks_run_failed_and_partial(self):
        report = report_with(
            {"event": "file_create", "path": "C:\\Temp\\a.txt",
             "pos": {"pid": 10, "tid": 11}},
            runtime=2.0, api_calls=1,
        )
        report["runs"][0]["error"] = {
            "type": "invalid_instruction", "pc": "0x401000",
            "message": "invalid instruction",
        }
        sandbox, events = normalize(report)
        self.assertEqual(sandbox["status"], "failed")
        self.assertTrue(sandbox["partial"])
        self.assertEqual(sandbox["data_status"], "sufficient")
        summary = build_summary(sandbox, events)
        self.assertIn("Статус: failed", summary)
        self.assertIn("результаты частичные", summary)

    def test_eventless_invalid_instruction_is_failed_and_insufficient(self):
        report = {"runs": [{
            "api_call_count": 0,
            "events": [],
            "error": {"type": "invalid_instruction"},
        }]}
        sandbox, _ = normalize(report)
        self.assertEqual(sandbox["status"], "failed")
        self.assertTrue(sandbox["partial"])
        self.assertEqual(sandbox["data_status"], "insufficient")
        self.assertFalse(sandbox["anti_analysis"]["suspected"])

    def test_unavailable_run_is_insufficient_data(self):
        sandbox, events = normalize(
            {}, status="unavailable",
            errors=[{"type": "unavailable", "message": "Speakeasy недоступен"}],
        )
        anti = sandbox["anti_analysis"]
        self.assertEqual(sandbox["data_status"], "insufficient")
        self.assertFalse(anti["suspected"])
        self.assertEqual(anti["data_status"], "insufficient")
        self.assertEqual(anti["summary"], "Недостаточно данных")
        summary = build_summary(sandbox, events)
        self.assertIn("недостаточно данных", summary)
        self.assertNotIn("возможно", summary)

    def test_failed_run_without_events_is_insufficient_data(self):
        report = {"runs": [{
            "api_call_count": 0,
            "events": [],
            "error": {"type": "invalid_image", "message": "bad image"},
        }]}
        sandbox, _ = normalize(report, status="failed")
        self.assertFalse(sandbox["execution_started"])
        self.assertEqual(sandbox["data_status"], "insufficient")
        self.assertFalse(sandbox["anti_analysis"]["suspected"])

    def test_completed_run_without_execution_is_insufficient_data(self):
        sandbox, _ = normalize({"runs": [{"events": [], "api_call_count": 0}]})
        self.assertEqual(sandbox["status"], "completed")
        self.assertFalse(sandbox["execution_started"])
        self.assertEqual(sandbox["data_status"], "insufficient")
        self.assertFalse(sandbox["anti_analysis"]["suspected"])

    def test_unknown_and_low_value_apis_are_not_notable(self):
        report = report_with(
            api_event("vendor.DoThing"),
            api_event("kernel32.GetKeyState", [api_arg("nVirtKey", "0x41", 0x41, "int")]),
        )
        _, events = normalize(report)
        self.assertIn("Вызвал vendor.DoThing", events[0]["description"])
        self.assertFalse(events[0]["notable"])
        self.assertEqual(events[1]["description"], "Проверил состояние клавиши: 0x41")
        self.assertFalse(events[1]["notable"])

    def test_error_and_dropped_events_are_described(self):
        report = report_with(api_event("kernel32.CreateFileW"))
        report["errors"] = [{
            "type": "unsupported_api", "message": "Unsupported API",
            "api_name": "kernel32.Foo",
        }]
        manifest = [{
            "path": "C:\\Temp\\drop.exe", "size": 10, "sha256": "b" * 64,
            "stored": True, "stored_name": "drop-0001.bin",
        }]
        _, events = normalize(report, dropped_manifest=manifest)
        error = next(event for event in events if event["type"] == "error")
        self.assertIn("Ошибка API kernel32.Foo", error["description"])
        self.assertIn("Unsupported API", error["description"])
        self.assertTrue(error["notable"])
        drop = next(event for event in events if event["action"] == "drop")
        self.assertIn("Извлёк файл: C:\\Temp\\drop.exe", drop["description"])
        self.assertIn("10 байт", drop["description"])
        self.assertIn("сохранён", drop["description"])
        self.assertTrue(drop["notable"])

    def test_descriptions_are_bounded_and_used_in_summary(self):
        report = report_with(
            {"event": "directory_create", "path": "C:\\Temp\\New",
             "pos": {"pid": 10, "tid": 11}},
            api_event("kernel32.DeleteFileA", [api_arg("lpFileName", "C:\\" + "x" * 500)]),
        )
        sandbox, events = normalize(report)
        self.assertLessEqual(len(events[1]["description"]), DESCRIPTION_LIMIT)
        self.assertIn("Создал папку: C:\\Temp\\New", build_summary(sandbox, events))

    def test_no_system_interaction_is_reported_as_possible_evasion(self):
        report = report_with(api_event("kernel32.ExitProcess"), runtime=0.05, api_calls=1)
        sandbox, _ = normalize(report)
        anti = sandbox["anti_analysis"]
        self.assertTrue(anti["suspected"])
        self.assertEqual(anti["confidence"], "low")
        self.assertIn("no_system_interaction", {item["code"] for item in anti["reasons"]})
        self.assertTrue(anti["caveats"])

    def test_unsupported_api_is_a_caveat_not_a_high_confidence_verdict(self):
        report = report_with(
            {"event": "file_create", "path": "C:\\Temp\\a.txt", "pos": {"pid": 1, "tid": 2}},
        )
        report["errors"] = [{"type": "unsupported_api", "message": "Unsupported API"}]
        sandbox, _ = normalize(report)
        self.assertEqual(sandbox["status"], "completed")
        anti = sandbox["anti_analysis"]
        self.assertFalse(anti["suspected"])
        self.assertEqual(anti["confidence"], "none")
        self.assertIn("unsupported_api", {item["code"] for item in anti["reasons"]})
        self.assertTrue(any("ограничениям эмулятора" in item for item in anti["caveats"]))

    def test_event_limit_and_trace_limit(self):
        report = report_with(*[api_event("kernel32.CreateFileW") for _ in range(5)])
        sandbox, events = normalize(report, SandboxOptions(events=2))
        self.assertTrue(sandbox["events_truncated"])
        self.assertEqual(len(events), 2)
        self.assertEqual(sandbox["event_count"], 5)
        self.assertEqual(sandbox["saved_event_count"], 2)
        trace = build_trace(HASH, events, "run")
        self.assertLessEqual(len(trace["events"]), 128)

    def test_event_limit_keeps_full_journal_metrics(self):
        report = report_with(
            api_event("kernel32.CreateFileW", return_value="0x0"),
            {"event": "file_create", "path": "C:\\Temp\\a.txt",
             "pos": {"pid": 10, "tid": 11}},
            api_calls=2,
        )
        sandbox, events = normalize(report, SandboxOptions(events=1))
        self.assertEqual(len(events), 1)
        self.assertTrue(sandbox["events_truncated"])
        self.assertEqual(sandbox["event_count"], 2)
        self.assertEqual(sandbox["counts"]["file"], 1)
        self.assertEqual(sandbox["interaction_count"], 1)
        self.assertEqual(sandbox["anti_analysis"]["metrics"]["interactions"], 1)
        self.assertFalse(sandbox["anti_analysis"]["suspected"])

    def test_event_limit_keeps_dropped_api_evidence(self):
        report = report_with(
            api_event("kernel32.CreateFileW", return_value="0x0"),
            api_event("kernel32.IsDebuggerPresent"),
            api_calls=2,
        )
        sandbox, _ = normalize(report, SandboxOptions(events=1))
        self.assertIn("kernel32.isdebuggerpresent",
                      sandbox["anti_analysis"]["metrics"]["probing_apis"])

    def test_api_call_counters_sum_reported_calls(self):
        report = report_with(
            api_event("kernel32.GetKeyState", calls=20),
            api_event("kernel32.GetKeyState"),
            api_event("kernel32.CreateFileW", calls=2),
            api_calls=23,
        )
        sandbox, events = normalize(report)
        summary = build_summary(sandbox, events)
        self.assertIn("kernel32.GetKeyState — 21", summary)
        self.assertIn("kernel32.CreateFileW — 2", summary)

    def test_trace_is_accepted_by_static_analyzer(self):
        report = report_with(
            {"event": "file_create", "path": "C:\\Temp\\a.txt",
             "open_flags": ["CREATE_ALWAYS"], "pos": {"pid": 1, "tid": 2, "pc": "0x401010"}},
        )
        _, events = normalize(report)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace.json"
            path.write_text(json.dumps(build_trace(HASH, events, "run")), encoding="utf-8")
            trace = read_trace(path)
        self.assertEqual(trace["sample_sha256"], HASH)
        self.assertEqual(trace["events"][0]["kind"], "file_change")
        self.assertEqual(trace["events"][0]["instruction_va"], 0x401010)

    def test_trace_records_sample_module_base_and_hash(self):
        report = report_with(
            {"event": "file_create", "path": "C:\\Temp\\a.txt",
             "open_flags": ["CREATE_ALWAYS"],
             "pos": {"pid": 1, "tid": 2, "pc": "0x401010"}},
        )
        report["sha256"] = HASH
        report["runs"][0]["memory"] = {"modules": [{
            "name": "sample.exe", "path": "C:\\Temp\\sample.exe",
            "base": "0x400000", "size": 0x10000,
        }]}
        _, events = normalize(report)
        trace = build_trace(HASH, events, "run", report=report)
        item = trace["events"][0]
        self.assertEqual(item["instruction_va"], 0x401010)
        self.assertEqual(item["module_base"], 0x400000)
        self.assertEqual(item["module_sha256"], HASH)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace.json"
            path.write_text(json.dumps(trace), encoding="utf-8")
            loaded = read_trace(path)
        self.assertEqual(loaded["events"][0]["module_base"], 0x400000)
        self.assertEqual(loaded["events"][0]["module_sha256"], HASH)

    def test_trace_omits_module_binding_for_unknown_pc(self):
        report = report_with(
            {"event": "file_create", "path": "C:\\Temp\\a.txt",
             "pos": {"pid": 1, "tid": 2, "pc": "0x500000"}},
        )
        report["runs"][0]["memory"] = {"modules": [{
            "name": "sample.exe", "path": "C:\\Temp\\sample.exe",
            "base": "0x400000", "size": 0x1000,
        }]}
        _, events = normalize(report)
        trace = build_trace(HASH, events, "run", report=report)
        item = trace["events"][0]
        self.assertEqual(item["instruction_va"], 0x500000)
        self.assertNotIn("module_base", item)
        self.assertNotIn("module_sha256", item)

    def test_trace_binds_modules_per_run_and_pid(self):
        report = {
            "report_version": "7.1.0",
            "sha256": HASH,
            "image_base": 0x400000,
            "path": "C:\\Temp\\sample.exe",
            "processes": [
                {"pid": 100, "path": "C:\\Temp\\sample.exe", "runs": [0]},
                {"pid": 200, "path": "C:\\Temp\\child.exe", "runs": [1]},
            ],
            "runs": [
                {
                    "pid": 100,
                    "events": [{"event": "file_create", "path": "C:\\Temp\\a.txt",
                                "pos": {"pid": 100, "tid": 1, "pc": "0x401000"}}],
                    "memory": {"modules": [{
                        "name": "sample.exe", "path": "C:\\Temp\\sample.exe",
                        "base": "0x400000", "size": 0x2000,
                    }]},
                },
                {
                    "pid": 200,
                    "events": [{"event": "file_create", "path": "C:\\Temp\\b.txt",
                                "pos": {"pid": 200, "tid": 2, "pc": "0x401000"}}],
                    "memory": {"modules": [{
                        "name": "child.exe", "path": "C:\\Temp\\child.exe",
                        "base": "0x400000", "size": 0x2000,
                    }]},
                },
            ],
        }
        _, events = normalize(report)
        trace = build_trace(HASH, events, "run", report=report)
        self.assertEqual(trace["events"][0]["module_base"], 0x400000)
        self.assertEqual(trace["events"][0]["module_sha256"], HASH)
        self.assertEqual(trace["events"][1]["module_base"], 0x400000)
        self.assertNotIn("module_sha256", trace["events"][1])


class DroppedFileTests(unittest.TestCase):
    def artifact(self, payload):
        digest = hashlib.sha256(payload).hexdigest()
        report = {
            "data": {
                digest: {
                    "compression": "zlib",
                    "encoding": "base64",
                    "size": len(payload),
                    "data": base64.b64encode(zlib.compress(payload)).decode("ascii"),
                }
            },
            "runs": [{
                "dropped_files": [{
                    "path": "..\\..\\evil.exe",
                    "size": len(payload),
                    "sha256": digest,
                    "data_ref": digest,
                }]
            }],
        }
        return report

    def test_dropped_file_is_stored_under_a_safe_name(self):
        payload = b"MZ" + b"\x00" * 30
        report = self.artifact(payload)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "dropped"
            manifest = extract_dropped(report, directory, SandboxOptions())
            self.assertTrue(manifest[0]["stored"])
            self.assertEqual(manifest[0]["stored_name"], "drop-0001.bin")
            self.assertEqual((directory / "drop-0001.bin").read_bytes(), payload)
            self.assertTrue((directory / "manifest.json").is_file())

    def test_dropped_file_with_bad_hash_is_not_stored(self):
        payload = b"MZ" + b"\x00" * 30
        report = self.artifact(payload)
        report["runs"][0]["dropped_files"][0]["sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "dropped"
            manifest = extract_dropped(report, directory, SandboxOptions())
            self.assertFalse(manifest[0]["stored"])
            self.assertIn("SHA-256", manifest[0]["reason"])
            self.assertFalse((directory / "drop-0001.bin").exists())


class IntegrationTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("speakeasy"), "Speakeasy не установлен")
    def test_benign_sample_runs_and_writes_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_sandbox(EXAMPLES / "empty.exe", tmp,
                                 SandboxOptions(timeout=30, memory_mb=512))
            directory = Path(result.directory)
            self.assertEqual(result.report["status"], "completed",
                             str(result.report.get("errors")))
            self.assertGreaterEqual(result.report["event_count"], 1)
            self.assertTrue((directory / "sandbox.json").is_file())
            self.assertTrue((directory / "events.jsonl").is_file())
            self.assertTrue((directory / "summary.txt").is_file())
            self.assertTrue((directory / "trace.json").is_file())
            events = [json.loads(line) for line in
                      (directory / "events.jsonl").read_text(encoding="utf-8").splitlines() if line]
            self.assertTrue(events)
            self.assertTrue(all(event.get("description") for event in events))
            self.assertTrue(all("notable" in event for event in events))
            self.assertEqual(read_sandbox_report(directory)["run_id"], result.run_id)

    @unittest.skipUnless(importlib.util.find_spec("speakeasy"), "Speakeasy не установлен")
    def test_api_call_limit_is_reported_as_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_sandbox(EXAMPLES / "file.exe", tmp,
                                 SandboxOptions(timeout=30, api_calls=1))
            directory = Path(result.directory)
            self.assertEqual(result.report["status"], "limit",
                             str(result.report.get("errors")))
            self.assertTrue(result.report["partial"])
            self.assertEqual(result.report["execution_limit"]["type"], "api_call_limit")
            summary = (directory / "summary.txt").read_text(encoding="utf-8")
            self.assertIn("остановлена по лимиту", summary)
            self.assertIn("результаты частичные", summary)
            trace = json.loads((directory / "trace.json").read_text(encoding="utf-8"))
            self.assertTrue(trace["events"])
            self.assertEqual(trace["events"][0]["module_base"], 0x400000)
            self.assertEqual(trace["events"][0]["module_sha256"], result.report["sha256"])
