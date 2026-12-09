import hashlib
import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

from decompai.cli import MAX_BYTES
from decompai.ui import LocalServer

CONTROL = (Path(__file__).resolve().parents[1] / "examples" / "empty.exe").read_bytes()
class UploadTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": ""})
        env.start()
        self.addCleanup(env.stop)
        self.server = LocalServer(0, Path(tmp.name))
        thread = threading.Thread(target=self.server.serve_forever)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        try:
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_upload_and_download(self):
        filename = "Образец.exe"
        headers = {"X-File-Name": quote(filename), "Content-Type": "application/octet-stream"}
        status, data = self.request("POST", "/api/analyze", CONTROL, headers)
        self.assertEqual(status, 200)
        report = json.loads(data)
        self.assertEqual(report["filename"], filename)
        self.assertEqual(report["sha256"], hashlib.sha256(CONTROL).hexdigest())
        self.assertEqual(list(self.server.out.iterdir()), [self.server.out / report["run_id"]])
        root = "/reports/" + report["run_id"] + "/"
        self.assertEqual(json.loads(self.request("GET", root + "report.json")[1]), report)
        self.assertIn(filename.encode(), self.request("GET", root + "findings.txt")[1])
        self.assertEqual(self.request("GET", root + "upload.bin")[0], 404)

    def test_unexpected_analyzer_failure_returns_json(self):
        headers = {"X-File-Name": "file.exe", "Content-Type": "application/octet-stream"}
        with patch("decompai.ui.analyze", side_effect=RuntimeError("boom")):
            status, data = self.request("POST", "/api/analyze", b"MZ", headers)
        self.assertEqual(status, 500)
        self.assertIn("ошибка", json.loads(data)["error"].lower())
        self.assertEqual(list(self.server.out.iterdir()), [])

    def test_upload_rejections_and_catalog(self):
        headers = {"X-File-Name": "file.exe", "Content-Type": "application/octet-stream"}
        for extra, status in [({"Content-Length": str(MAX_BYTES + 1)}, 413),
                              ({"X-Analysis-Mode": "execute"}, 400),
                              ({"X-Sandbox": "1"}, 400),
                              ({"X-Sandbox": "bogus"}, 400),
                              ({"X-Analysis-Profile": "bogus"}, 400), ({"Origin": "https://example.net"}, 403)]:
            with self.subTest(extra=extra):
                self.assertEqual(self.request("POST", "/api/analyze", b"", dict(headers, **extra))[0], status)
        self.assertEqual(list(self.server.out.iterdir()), [])
        self.assertEqual(self.request("GET", "/api/catalog")[0], 404)

    def test_sandbox_readiness_and_assets(self):
        status, data = self.request("GET", "/api/sandbox")
        self.assertEqual(status, 200)
        info = json.loads(data)
        self.assertIsInstance(info["ready"], bool)
        self.assertIn("version", info["speakeasy"])
        run_id = "a" * 32
        folder = self.server.out / "sandbox" / run_id
        folder.mkdir(parents=True)
        (folder / "events.jsonl").write_text('{"seq":1}\n', encoding="utf-8")
        status, data = self.request("GET", f"/sandbox/{run_id}/events.jsonl")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"seq": 1})
        self.assertEqual(self.request("GET", f"/sandbox/{run_id}/missing.txt")[0], 404)
        self.assertEqual(self.request("GET", f"/sandbox/{run_id}/../../README.md")[0], 404)


class FunctionRequestTests(unittest.TestCase):
    setUp = UploadTests.setUp
    request = UploadTests.request

    def prepare(self):
        with patch.dict("os.environ", {"DECOMPAI_DB_CONFIG": ""}):
            status, body = self.request("POST", "/api/analyze", CONTROL,
                                       {"X-File-Name": "empty.exe", "Content-Type": "application/octet-stream"})
        self.assertEqual(status, 200)
        self.report = json.loads(body)
        self.report["ghidra"] = dict(status="partial", functions=[dict(rva=4096, name="entry", calls=[])],
            call_graph=dict(nodes=[dict(kind="api", rva=8192), dict(kind="context", rva=12288, exported=False)]))
        self.root = self.server.out / self.report["run_id"]
        (self.root / "report.json").write_text(json.dumps(self.report), encoding="utf-8")
        self.headers = {"Content-Type": "application/octet-stream", "X-Report-Id": self.report["run_id"],
                        "X-Function-RVA": "0x1000"}

    def fake_analysis(self, sample, report, directory, requested, function_rva):
        self.assertEqual(sample.read_bytes(), CONTROL)
        report["ghidra"] = dict(status="completed", reason="Готово", limits=[],
            sample_sha256=report["sha256"], requested_rva=function_rva,
            functions=[dict(rva=function_rva, name="entry", assembly=[dict(rva=function_rva, asm="RET")],
                            decompiled="void entry(void) { return; }")])

    def test_code_cache_exports_and_unchanged_verdict(self):
        self.prepare()
        with patch("decompai.ghidra.functions.analyze", side_effect=self.fake_analysis) as runner:
            for _ in range(2):
                status, body = self.request("POST", "/api/decompile", CONTROL, self.headers)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)["functions"][0]["rva"], 4096)
            self.assertEqual(runner.call_count, 1)
            # A cached result must not bypass the sample identity check.
            self.assertEqual(self.request("POST", "/api/decompile", b"different file", self.headers)[0], 400)
            self.assertEqual(runner.call_count, 1)
        saved = json.loads(self.request("GET", "/reports/" + self.report["run_id"] + "/report.json")[1])
        self.assertIn("4096", saved["ghidra"]["function_details"])
        for field in ("verdict", "heuristic", "findings", "evidence"):
            self.assertEqual(saved[field], self.report[field])
        self.assertEqual(saved["ghidra"]["call_graph"], self.report["ghidra"]["call_graph"])
        self.assertIn("void entry", (self.root / "findings.txt").read_text(encoding="utf-8"))
        self.assertFalse((self.root / "sample.bin").exists())

    def test_rejects_foreign_addresses_paths_and_busy_requests(self):
        self.prepare()
        with patch("decompai.ghidra.functions.analyze") as runner:
            for address in ("0x1001", "0x2000", "-1", "0x100000000", "../../x", "true"):
                with self.subTest(address=address):
                    status, _ = self.request("POST", "/api/decompile", CONTROL,
                                             dict(self.headers, **{"X-Function-RVA": address}))
                    self.assertEqual(status, 400)
            self.assertEqual(self.request("POST", "/api/decompile", CONTROL,
                dict(self.headers, **{"X-Report-Id": "../other"}))[0], 400)
            self.assertEqual(self.request("POST", "/api/decompile", CONTROL,
                dict(self.headers, **{"X-Report-Id": "f" * 32}))[0], 404)
            self.server.analysis_slot.acquire()
            try:
                self.assertEqual(self.request("POST", "/api/decompile", CONTROL, self.headers)[0], 409)
            finally:
                self.server.analysis_slot.release()
            runner.assert_not_called()

    def test_unexported_graph_node_and_retry_after_failure(self):
        self.prepare()
        headers = dict(self.headers, **{"X-Function-RVA": "0x3000"})
        def failure(sample, report, *args, **kwargs):
            report["ghidra"] = dict(status="timeout", reason="Лимит времени", functions=[], limits=[])
        with patch("decompai.ghidra.functions.analyze", side_effect=failure):
            status, body = self.request("POST", "/api/decompile", CONTROL, headers)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["status"], "timeout")
        with patch("decompai.ghidra.functions.analyze", side_effect=self.fake_analysis) as runner:
            status, body = self.request("POST", "/api/decompile", CONTROL, headers)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["functions"][0]["rva"], 12288)
            runner.assert_called_once()
