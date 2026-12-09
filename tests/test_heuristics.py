"""Score calibration boundaries and optional real Ghidra integration on benign PE."""
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import psutil

from decompai import ghidra, heuristics
from decompai.classifier import add_evidence, add_finding
from decompai.cli import analyze

ROOT = Path(__file__).resolve().parents[1]


def report():
    return dict(sha256="a" * 64, input_status="supported", input_reason="Native PE",
                pe={"architecture": "x86"}, warnings=[], limits=[], evidence=[], findings=[],
                properties={"pe": {"sections": []}}, database={"status": "disabled"},
                stages={key: "completed" for key in [*heuristics.STAGES, "static"]})


def calls(*names, rva=0x1000):
    return dict(name="entry", rva=rva, calls=[dict(name=n, external=True, library="KERNEL32.DLL", rva=rva + i * 6)
                                            for i, n in enumerate(names)])


class ScoreTests(unittest.TestCase):
    def test_information_hash_reputation_and_generic_signature_failure_do_not_score(self):
        r = report()
        for rule in ("IsPE32", "IsWindowsGUI", "HasOverlay", "HasDigitalSignature", "IsPacked"):
            add_finding(r, rule, "information", "info", [], metadata={"score": 100, "kind": "known_sample"})
        add_finding(r, "DATABASE_SHA256", "known_sample", "known malware", [])
        r["signature_check"] = {"status": "verification_failed"}
        self.assertEqual(heuristics.score(r)["score"], 0)
        r["stages"]["ghidra"] = "skipped"
        self.assertEqual(heuristics.score(r)["coverage"]["status"], "limited")

    def test_bucket_dedup_and_external_names_cannot_impersonate_local_detectors(self):
        r = report()
        ref = add_evidence(r, "pe.section", "WX", type="header")
        for _ in range(10):
            add_finding(r, "PE_WX_SECTION", "heuristic", "WX", [ref])
        self.assertEqual(heuristics.score(r)["score"], 10)
        ref = add_evidence(r, "yara", "match", type="data")
        for _ in range(15):
            add_finding(r, "GHIDRA_INJECTION", "heuristic", "external", [ref], rule_file="untrusted.yar",
                        metadata={"heuristic_bucket": "injection", "score": 100})
        rating = heuristics.score(r)
        self.assertEqual(rating["score"], 100)
        self.assertEqual(rating["raw_score"], 110)
        self.assertEqual(len(rating["contributions"]), 2)

    def test_signature_and_local_hash_have_signed_contributions(self):
        r = report()
        r["database"] = {"status": "completed", "hash_source": "MalwareBazaar"}
        add_finding(r, "DATABASE_SHA256", "known_sample", "hash match", [])
        r["signature_check"] = {"status": "verified"}
        self.assertEqual(heuristics.score(r)["score"], 80)
        r["findings"].clear()
        self.assertEqual(heuristics.score(r)["score"], 0)
        r["signature_check"] = {"status": "verification_failed", "digest_mismatch": True}
        self.assertEqual(heuristics.score(r)["score"], 50)

    def test_temp_event_requires_unsigned_image(self):
        from decompai.correlation.trace import attach_trace
        r = report()
        attach_trace(r, dict(sample_sha256=r["sha256"], events=[dict(
            source="sensor", kind="image_in_temp", record_id="10")]))
        self.assertEqual(heuristics.score(r)["score"], 0)
        r["signature_check"] = {"status": "unsigned"}
        self.assertEqual(heuristics.score(r)["score"], 20)

    def test_observation_source_cannot_award_certificate_points(self):
        from decompai.correlation.trace import attach_trace
        r = report()
        attach_trace(r, dict(sample_sha256=r["sha256"], events=[dict(
            source="certificate_blocklist", record_id="10", kind="file_change")]))
        self.assertEqual(heuristics.score(r)["contributions"], [])

    def test_unsupported_signed_image_preserves_uncertainty_or_positive_evidence(self):
        from decompai.classifier import decide
        r = report()
        r["input_status"] = "unsupported"
        r["signature_check"] = {"status": "verified"}
        r["heuristic"] = heuristics.score(r)
        self.assertIsNone(r["heuristic"]["score"])
        self.assertEqual(decide(r)[0], "недостаточно данных")
        r["signature_check"] = {"status": "verification_failed", "digest_mismatch": True}
        r["heuristic"] = heuristics.score(r)
        self.assertEqual(r["heuristic"]["score"], 50)
        self.assertEqual(decide(r)[0], "требует проверки")

    def test_high_entropy_data_is_not_executable_packing_evidence(self):
        r = report()
        r["properties"]["pe"]["sections"] = [dict(name=".rsrc", rights="R", raw_size=8192, entropy=7.9, rva=8192)]
        self.assertEqual(heuristics.score(r)["score"], 0)
        r["properties"]["pe"]["sections"][0]["rights"] = "RX"
        self.assertEqual(heuristics.score(r)["score"], 10)

    def test_api_combinations_require_resolved_calls_in_same_function(self):
        r = report()
        r["ghidra"] = dict(status="completed", functions=[calls("WriteProcessMemory"), calls("CreateRemoteThread", rva=0x2000)])
        heuristics.add_code_findings(r)
        self.assertFalse(r["findings"])
        r["ghidra"]["functions"] = [calls("WriteProcessMemory", "CreateRemoteThread"),
                                    calls("WriteProcessMemory", "CreateRemoteThread", rva=0x2000)]
        heuristics.add_code_findings(r)
        rating = heuristics.score(r)
        self.assertEqual(rating["score"], 30)
        self.assertEqual(r["findings"][0]["matched_functions"], 2)
        self.assertTrue(all(e["source"] == "ghidra" for e in r["evidence"]))
        for mutate in (lambda c: c.update(external=False), lambda c: c.update(library="fake.dll")):
            other = report()
            f = calls("WriteProcessMemory", "CreateRemoteThread")
            mutate(f["calls"][1])
            other["ghidra"] = dict(status="completed", functions=[f])
            heuristics.add_code_findings(other)
            self.assertFalse(other["findings"])

    def test_unavailable_is_not_zero_and_partial_keeps_positive_evidence(self):
        r = report()
        r.update(input_status="unsupported", input_reason="CLR")
        self.assertIsNone(heuristics.score(r)["score"])
        r["ghidra"] = dict(status="partial", functions=[calls("IsDebuggerPresent")])
        heuristics.add_code_findings(r)
        rating = heuristics.score(r)
        self.assertEqual(rating["score"], 5)
        self.assertEqual(rating["coverage"]["status"], "limited")

    def test_score_is_bounded_and_reproducible(self):
        r = report()
        apis = sorted(set.union(*(g for groups in heuristics.CALL_GROUPS.values() for g in groups)))
        r["ghidra"] = dict(status="completed", functions=[calls(*apis)])
        heuristics.add_code_findings(r)
        for rule, source, fields in [("PE_WX_SECTION", "pe.section", {}), ("PE_ENTRY_LOCATION", "pe.entry", {}),
                                     ("CSCB_1", "certificate_blocklist", {}), ("FAMILY", "yara", {"rule_file": "r.yar"})]:
            ref = add_evidence(r, source, rule, type="file")
            add_finding(r, rule, "heuristic", rule, [ref], **fields)
        self.assertEqual(heuristics.score(r)["score"], 100)
        self.assertGreater(heuristics.score(r)["raw_score"], 100)
        self.assertEqual(heuristics.score(r), heuristics.score(copy.deepcopy(r)))


class CallGraphTests(unittest.TestCase):
    def test_graph_preserves_full_context_direction_and_sites(self):
        root = calls("IsDebuggerPresent", "IsDebuggerPresent", "ExitProcess")
        # Same name at different addresses, a cycle, recursion and a target outside the export.
        caller = calls(rva=0x2000)
        helper = calls(rva=0x3000)
        def internal(site, target):
            return dict(rva=site, name="entry", target_rva=target, external=False)
        caller["calls"] = [internal(0x2004, 0x1000), internal(0x2008, 0x3000)]
        root["calls"].extend([internal(0x1020, 0x2000), internal(0x1028, 0x1000), internal(0x1030, 0x4000)])
        root["calls"].append(dict(name="IsDebuggerPresent", external=True, library="other.dll", rva=0x1040))
        r = report()
        r["ghidra"] = dict(status="partial", functions=[caller, helper, root])
        heuristics.add_code_findings(r)
        graph = r["ghidra"]["call_graph"]
        nodes = {n["id"]: n for n in graph["nodes"]}
        self.assertEqual({n["rva"]: n["kind"] for n in nodes.values() if "rva" in n},
                         {0x1000: "suspicious", 0x2000: "context", 0x3000: "context", 0x4000: "context"})
        self.assertEqual(nodes["fn:1000"]["finding_ids"], [r["findings"][0]["id"]])
        supported, = (e for e in graph["edges"] if e["supports_match"])
        api = nodes[supported["target"]]
        self.assertEqual((api["name"], api["library"]), ("IsDebuggerPresent", "KERNEL32.DLL"))
        other_api, = (n for n in nodes.values() if n.get("library") == "other.dll")
        exit_api, = (n for n in nodes.values() if n["name"] == "ExitProcess")
        self.assertEqual({(e["source"], e["target"]): e["sites"] for e in graph["edges"]}, {
            ("fn:1000", api["id"]): [0x1000, 0x1006], ("fn:1000", "fn:1000"): [0x1028],
            ("fn:1000", other_api["id"]): [0x1040], ("fn:1000", exit_api["id"]): [0x100c],
            ("fn:1000", "fn:4000"): [0x1030], ("fn:2000", "fn:1000"): [0x2004],
            ("fn:1000", "fn:2000"): [0x1020], ("fn:2000", "fn:3000"): [0x2008]})
        self.assertFalse(nodes["fn:4000"]["exported"])
        self.assertTrue(nodes["fn:3000"]["exported"])

    def test_suspicious_match_does_not_remove_unrelated_external_calls(self):
        r = report()
        r["ghidra"] = dict(status="completed", functions=[
            calls("IsDebuggerPresent"), calls("ExitProcess", rva=0x2000)])
        heuristics.add_code_findings(r)
        graph = r["ghidra"]["call_graph"]
        nodes = {n["id"]: n for n in graph["nodes"]}
        self.assertEqual(len(graph["edges"]), 2)
        self.assertEqual(nodes["fn:2000"]["kind"], "context")
        edge, = (e for e in graph["edges"] if e["source"] == "fn:2000")
        self.assertFalse(edge["supports_match"])
        self.assertEqual(nodes[edge["target"]]["name"], "ExitProcess")

    def test_single_entry_file_write_and_launch_keeps_all_eight_resolved_edges(self):
        names = ["GetSystemDirectoryW", "GetWindowsDirectoryW", "CreateFileW", "WriteFile",
                 "CloseHandle", "wsprintfW", "CreateProcessW", "ExitProcess"]
        fn = calls(*names)
        fn["calls"][5]["library"] = "USER32.DLL"
        r = report()
        r["ghidra"] = dict(status="completed", function_count=9, functions=[fn])
        heuristics.add_code_findings(r)
        graph = r["ghidra"]["call_graph"]
        nodes = {n["id"]: n for n in graph["nodes"]}
        self.assertEqual(graph["mode"], "focused")
        self.assertEqual((nodes["fn:1000"]["kind"], len(nodes), len(graph["edges"])), ("suspicious", 9, 8))
        self.assertTrue(nodes["fn:1000"]["reason"])
        self.assertEqual({nodes[e["target"]]["name"]: e["sites"] for e in graph["edges"] if e["supports_match"]},
                         {name: [fn["calls"][names.index(name)]["rva"]] for name in ("CreateFileW", "WriteFile", "CreateProcessW")})
        self.assertEqual(heuristics.score(r)["score"], 0)

    def test_resolved_context_does_not_promote_split_or_unrelated_calls(self):
        a = calls("CreateFileW", "WriteFile", "CreateProcessW")
        a["calls"][-1]["library"] = "other.dll"
        b = calls("CreateProcessW", rva=0x2000)
        r = report()
        r["ghidra"] = dict(status="partial", functions=[a, b])
        heuristics.add_code_findings(r)
        graph = r["ghidra"]["call_graph"]
        self.assertEqual(graph["mode"], "resolved")
        self.assertEqual(len(graph["edges"]), 4)
        self.assertFalse(any(n["kind"] == "suspicious" for n in graph["nodes"]))
        self.assertFalse(any(e["supports_match"] for e in graph["edges"]))

    def test_no_resolved_calls_has_no_edges_even_with_imports_and_a_hash_hit(self):
        r = report()
        r["pe"]["imports"] = [{"dll": "KERNEL32.DLL", "name": "CreateProcessW"}]
        add_finding(r, "DATABASE_SHA256", "known_sample", "hash", [])
        r["ghidra"] = dict(status="partial", unresolved_calls=2, functions=[calls()])
        heuristics.add_code_findings(r)
        self.assertEqual(r["ghidra"]["call_graph"], dict(mode="resolved", nodes=[], edges=[]))

    def test_graph_includes_matches_beyond_finding_evidence_preview(self):
        r = report()
        functions = [calls("IsDebuggerPresent", rva=i * 0x100) for i in range(10)]
        r["ghidra"] = dict(status="completed", functions=functions)
        heuristics.add_code_findings(r)
        self.assertEqual(len(r["evidence"]), 8)
        graph = r["ghidra"]["call_graph"]
        self.assertEqual(len([n for n in graph["nodes"] if n["kind"] == "api"]), 1)
        self.assertEqual(len(graph["edges"]), 10)


class GhidraFailureTests(unittest.TestCase):
    def test_requested_rva_cannot_return_another_function(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def fake_run(command, directory, env, log):
                self.assertIn("DecompAIFunction.java", command)
                self.assertIn("0x1000", command)
                log.write_text("test")
                (directory / "ghidra.json").write_text(json.dumps(dict(sample_sha256="a" * 64,
                    requested_rva=0x1000, functions=[dict(rva=0x2000, decompiled="wrong function")],
                    export_complete=True, limits=[])))
                return "completed", ""
            with patch.object(ghidra, "availability", return_value={"available": True, "version": "test"}), \
                 patch.object(ghidra, "configuration", return_value=(Path("/configured"), "")), \
                 patch.object(ghidra, "supervise", side_effect=fake_run):
                r = report()
                ghidra.analyze(root / "sample.bin", r, root, requested=True, function_rva=0x1000)
                self.assertEqual(r["ghidra"]["status"], "failed")
                self.assertIn("RVA", r["ghidra"]["reason"])
                self.assertEqual(r["ghidra"]["functions"], [])

    def test_unavailable_preserves_quick_report_and_exports_rating(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": "", "DECOMPAI_GHIDRA_HOME": ""}):
            r, out = analyze(ROOT / "examples/pid-x86.exe", Path(tmp), deep=True)
            self.assertEqual(r["ghidra"]["status"], "unavailable")
            self.assertNotIn("call_graph", r["ghidra"])
            self.assertEqual(r["stages"]["disassembly"], "completed")
            self.assertEqual(r, json.loads((out / "report.json").read_text(encoding="utf-8")))
            self.assertIn("Эвристический рейтинг", (out / "findings.txt").read_text(encoding="utf-8"))
            self.assertEqual(r["heuristic"]["coverage"]["status"], "limited")

    def test_partial_checkpoint_is_bound_to_snapshot_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "sample.bin"
            sample.write_bytes(b"not executed")
            def fake_run(command, directory, env, log):
                self.assertEqual(command[command.index("-import") + 1], str(sample))
                launcher = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
                self.assertEqual(Path(command[0]), Path("/configured/support") / launcher)
                log.write_text("timeout log")
                (directory / "ghidra.json").write_text(json.dumps(dict(sample_sha256="a" * 64,
                    functions=[calls("IsDebuggerPresent")], export_complete=False, limits=[])))
                return "timeout", "test timeout"
            with patch.object(ghidra, "availability", return_value={"available": True, "version": "test"}), \
                 patch.object(ghidra, "configuration", return_value=(Path("/configured"), "")), \
                 patch.object(ghidra, "supervise", side_effect=fake_run):
                r = report()
                ghidra.analyze(sample, r, root, requested=True)
                self.assertEqual(r["ghidra"]["status"], "partial")
                heuristics.add_code_findings(r)
                self.assertEqual(heuristics.score(r)["score"], 5)

    @unittest.skipUnless(os.name == "nt", "requires Windows cmd.exe")
    def test_windows_batch_launcher_preserves_path_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Ghidra & tools"
            root.mkdir()
            launcher = root / "analyzeHeadless.bat"
            launcher.write_text('@echo off\nif not "%~1"=="a & b" exit /b 3\n'
                                'if not "%~2"=="c d" exit /b 4\nexit /b 0\n', encoding="ascii")
            status, reason = ghidra.supervise([str(launcher), "a & b", "c d"], root,
                                              os.environ.copy(), root / "launcher.log")
            self.assertEqual(status, "completed", reason)

    @unittest.skipUnless(os.name == "posix", "process-group test requires POSIX")
    def test_timeout_kills_decompiler_child_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "run.log"
            # Only Python test helpers run; the fixture PE is never executed.
            code = "import subprocess,sys,time; p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(120)']); print(p.pid,flush=True); time.sleep(120)"
            state, _ = ghidra.supervise([sys.executable, "-c", code], root, os.environ.copy(), log, timeout=1)
            self.assertEqual(state, "timeout")
            pid = int(log.read_text(encoding="utf-8").strip())
            try:
                self.assertIn(psutil.Process(pid).status(), (psutil.STATUS_ZOMBIE, psutil.STATUS_DEAD))
            except psutil.NoSuchProcess:
                pass

    def test_hash_mismatch_cannot_contribute_foreign_code_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def fake_run(command, directory, env, log):
                log.write_text("test")
                (directory / "ghidra.json").write_text(json.dumps(dict(sample_sha256="b" * 64,
                    functions=[calls("IsDebuggerPresent")], export_complete=True, limits=[])))
                return "completed", ""
            with patch.object(ghidra, "availability", return_value={"available": True, "version": "test"}), \
                 patch.object(ghidra, "configuration", return_value=(Path("/configured"), "")), \
                 patch.object(ghidra, "supervise", side_effect=fake_run):
                r = report()
                ghidra.analyze(root / "sample.bin", r, root, requested=True)
                self.assertEqual(r["ghidra"]["status"], "failed")
                self.assertIn("SHA-256", r["ghidra"]["reason"])
                heuristics.add_code_findings(r)
                self.assertFalse(r["findings"])


@unittest.skipUnless(os.environ.get("DECOMPAI_TEST_GHIDRA") == "1", "optional installed Ghidra")
class GhidraIntegrationTests(unittest.TestCase):
    def test_on_demand_code_for_both_architectures_and_exact_entry(self):
        import hashlib
        for name in ("pid-x86", "pid"):
            sample = ROOT / ("examples/" + name + ".exe")
            for rva in (0x1000, 0x1001):
                with self.subTest(sample=name, rva=rva), tempfile.TemporaryDirectory() as tmp:
                    r = dict(sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
                             pe={"architecture": "x86" if name == "pid-x86" else "AMD64"},
                             stages={}, warnings=[], limits=[])
                    ghidra.analyze(sample, r, Path(tmp), requested=True, function_rva=rva)
                    result = r["ghidra"]
                    if rva == 0x1001:
                        self.assertEqual(result["status"], "failed", result)
                        self.assertIn("не найдена", result["reason"])
                        self.assertEqual(result["functions"], [])
                    else:
                        self.assertEqual(result["status"], "completed", result)
                        fn, = result["functions"]
                        self.assertEqual(fn["rva"], rva)
                        self.assertTrue(fn["assembly"])
                        self.assertIn("GetCurrentProcessId", fn["decompiled"])

    def test_large_graph_has_no_automatic_code_but_selected_function_does(self):
        import importlib.util
        import subprocess
        if importlib.util.find_spec("ziglang") is None:
            self.skipTest("optional ziglang fixture compiler")
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": ""}):
            root = Path(tmp)
            source = root / "many.c"
            source.write_text("\n".join(
                f"__attribute__((noinline)) int f{i}(int x) {{ return x + {i + 1}; }}" for i in range(12))
                + "\nvoid entry(void) { volatile int x = 0;\n"
                + "\n".join(f"x = f{i}(x);" for i in range(12)) + "\n}")
            sample = root / "many.exe"
            built = subprocess.run([sys.executable, "-m", "ziglang", "cc", "-target", "x86_64-windows-gnu",
                "-O0", "-nostdlib", "-fno-stack-protector", "-Wl,--entry,entry", "-Wl,--subsystem,console",
                str(source), str(ROOT / "examples/src/startup.c"), "-o", str(sample)], capture_output=True)
            self.assertEqual(built.returncode, 0, built.stderr.decode(errors="replace"))
            r, _ = analyze(sample, root / "out", deep=True)
            self.assertEqual(r["ghidra"]["status"], "completed", r["ghidra"])
            self.assertGreater(len(r["ghidra"]["functions"]), 8, r["ghidra"])
            self.assertTrue(r["ghidra"]["call_graph"]["edges"])
            for fn in r["ghidra"]["functions"]:
                self.assertNotIn("assembly", fn)
                self.assertNotIn("decompiled", fn)
                self.assertNotIn("decompile_error", fn)
            self.assertNotIn("decompiled_functions", r["ghidra"])
            fn = r["ghidra"]["functions"][-1]
            target_dir = root / "selected"
            target_dir.mkdir()
            selected = dict(sha256=r["sha256"], pe=r["pe"], stages={}, warnings=[], limits=[])
            ghidra.analyze(sample, selected, target_dir, requested=True, function_rva=fn["rva"])
            result = selected["ghidra"]
            self.assertEqual(result["status"], "completed", result)
            code, = result["functions"]
            self.assertEqual(code["rva"], fn["rva"])
            self.assertTrue(code["assembly"])
            self.assertTrue(code["decompiled"])

    def test_benign_debugger_probe_produces_scored_call_evidence(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": ""}):
            root = Path(tmp)
            original = b"GetCurrentProcessId\0"
            replacement = b"IsDebuggerPresent\0".ljust(len(original), b"\0")
            data = (ROOT / "examples/pid-x86.exe").read_bytes()
            self.assertEqual(data.count(original), 1)
            probe = root / "debug-probe.exe"
            probe.write_bytes(data.replace(original, replacement))
            r, _ = analyze(probe, root / "out", deep=True)
            self.assertEqual(r["ghidra"]["status"], "completed", r["ghidra"].get("log_tail"))
            self.assertEqual(r["heuristic"]["score"], 5)
            finding = next(f for f in r["findings"] if f["rule"] == "GHIDRA_ANTI_DEBUG")
            ev = next(e for e in r["evidence"] if e["id"] in finding["evidence_ids"])
            self.assertEqual(ev["rva"], 0x1000)
            graph = r["ghidra"]["call_graph"]
            matched, = (n for n in graph["nodes"] if n["kind"] == "suspicious")
            edge, = (e for e in graph["edges"] if e["supports_match"])
            api, = (n for n in graph["nodes"] if n["id"] == edge["target"])
            self.assertIn(finding["id"], matched["finding_ids"])
            self.assertEqual(api["name"], "IsDebuggerPresent")
            self.assertEqual((edge["source"], edge["sites"]), (matched["id"], [ev["rva"]]))
            self.assertEqual(r["verdict"], "требует проверки")

    def test_real_native_x86_and_x64_graph_without_function_code(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": ""}):
            for name, language in (("pid-x86", "x86:LE:32:default"), ("pid", "x86:LE:64:default")):
                with self.subTest(architecture=name):
                    r, _ = analyze(ROOT / ("examples/" + name + ".exe"), Path(tmp), deep=True)
                    deep = r["ghidra"]
                    self.assertEqual(deep["status"], "completed", deep.get("log_tail"))
                    self.assertEqual(deep["language"], language)
                    self.assertEqual(deep["sample_sha256"], r["sha256"])
                    for fn in deep["functions"]:
                        self.assertNotIn("assembly", fn)
                        self.assertNotIn("decompiled", fn)
                        self.assertNotIn("decompile_error", fn)
                    self.assertNotIn("decompiled_functions", deep)
                    call = next(c for f in deep["functions"] for c in f["calls"] if c["name"] == "GetCurrentProcessId")
                    self.assertTrue(call["external"])
                    self.assertEqual(r["heuristic"]["score"], 0)
                    graph = deep["call_graph"]
                    self.assertEqual(graph["mode"], "resolved")
                    self.assertFalse(any(n["kind"] == "suspicious" for n in graph["nodes"]))
                    self.assertTrue(any(call["rva"] in edge["sites"] for edge in graph["edges"]))
