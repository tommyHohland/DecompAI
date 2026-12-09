"""Optional integration tests in a disposable database, using only benign data."""
import hashlib
import json
import os
import struct
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
import psycopg
from psycopg import sql

from decompai import database, heuristics
from decompai.pipeline import analyze
from decompai.static_analysis.certificates import extract_certificates
from decompai.static_analysis.properties import inspect_properties

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/empty.exe"


def signed_fixture(prefix=b""):
    data = bytearray(EXAMPLE.read_bytes())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DecompAI inert test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(123)
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    blob = (pkcs7.PKCS7SignatureBuilder().set_data(b"inert test container")
            .add_signer(cert, key, hashes.SHA256()).sign(serialization.Encoding.DER, []))
    body = struct.pack("<IHH", len(blob) + 8, 0x200, 2) + blob
    body += b"\0" * (-len(body) % 8)
    record = prefix + body
    nt = struct.unpack_from("<I", data, 60)[0]
    struct.pack_into("<II", data, nt + 24 + 112 + 4 * 8, len(data), len(record))
    return bytes(data) + record, cert.fingerprint(hashes.SHA256()).hex()


class CertificateTests(unittest.TestCase):
    def test_pkcs7_fingerprint_and_malformed_table(self):
        data, digest = signed_fixture()
        report = dict(stages={}, warnings=[])
        extract_certificates(data, report)
        self.assertEqual(report["certificates"][0]["sha256"], digest)
        self.assertEqual(report["signature_verification"], "not_performed")
        damaged = dict(stages={}, warnings=[])
        extract_certificates(data[:-20], damaged)
        self.assertEqual(damaged["stages"]["certificates"], "partial")

    def test_unknown_certificate_type_does_not_hide_later_record(self):
        unknown = struct.pack("<IHH", 8, 0x100, 1)  # X.509 entry, not PKCS#7 signed data
        data, digest = signed_fixture(prefix=unknown)
        report = dict(stages={}, warnings=[])
        extract_certificates(data, report)
        self.assertEqual(report["certificates"][0]["sha256"], digest)
        self.assertEqual(report["stages"]["certificates"], "partial")
        self.assertTrue(any("неизвестного типа" in warning for warning in report["warnings"]))

    def test_overlay_flag_reflects_certificate_directory(self):
        data, _ = signed_fixture()
        report = dict(stages={}, warnings=[], limits=[])
        inspect_properties(data, Path("fixture.exe"), report)
        self.assertTrue(report["properties"]["pe"]["overlay"]["includes_certificate_table"])


class ConfigurationTests(unittest.TestCase):
    def test_malformed_configuration_degrades_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "database.json"
            for payload in ("{not json", "123", '["not", "an", "object"]'):
                with self.subTest(payload=payload):
                    path.write_text(payload, encoding="utf-8")
                    with patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": str(path)}):
                        with self.assertRaises(ValueError):
                            database.configuration()
                        report = dict(sha256="a" * 64, warnings=[], stages={})
                        database.prepare(report, Path(tmp))
                        self.assertEqual(report["database"]["status"], "failed")
                        database.save_analysis(report)
                        self.assertEqual(report["database"]["storage"], "failed")
                        self.assertIn("конфигурац", report["warnings"][-1].lower())


@unittest.skipUnless(os.environ.get("DECOMPAI_TEST_DATABASE") == "1", "PostgreSQL integration opt-in")
class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = dict(database.configuration())
        self.admin = dict(self.config, dbname="postgres")
        self.config["dbname"] = "decompai_test_" + uuid.uuid4().hex
        with database.connect(self.admin) as conn:
            conn.autocommit = True
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(self.config["dbname"])))
        self.addCleanup(self.drop_database)
        database.initialize(self.config)
        config_file = self.root / "config.json"
        config_file.write_text(json.dumps(self.config))
        self.env = patch.dict(os.environ, DECOMPAI_DB_CONFIG=str(config_file))
        self.env.start()
        self.addCleanup(self.env.stop)
        rules = self.root / "rules"
        rules.mkdir()
        (rules / "fixture.yar").write_text('''
            rule inert { meta: family="FixtureFamily" kind="known_sample"
            strings: $a="INERT-TEST-INDICATOR-90210"
            condition: $a }
        ''')
        database.import_data(self.config, rules=rules)

    def drop_database(self):
        with database.connect(self.admin) as conn:
            conn.autocommit = True
            conn.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(self.config["dbname"])))

    def scan(self, data):
        path = self.root / "sample.bin"
        path.write_bytes(data)
        return analyze(path, self.root / "out")[0]

    def test_ghidra_cache_persists_and_isolates_sample_version_and_rva(self):
        from decompai.database import ghidra_cache
        from tests.test_ghidra_cache import export
        digest = "a" * 64
        result = export()
        self.assertEqual(ghidra_cache.load(digest, "v1"), (None, "miss"))
        self.assertEqual(ghidra_cache.store(digest, "v1", result), "saved")
        self.assertEqual(ghidra_cache.load(digest, "v1"), (result, "hit"))
        self.assertEqual(ghidra_cache.load("b" * 64, "v1"), (None, "miss"))
        self.assertEqual(ghidra_cache.load(digest, "v2"), (None, "miss"))
        self.assertEqual(ghidra_cache.load(digest, "v1", 4096), (None, "miss"))
        code = export(rva=4096)
        self.assertEqual(ghidra_cache.store(digest, "v1", code, 4096), "saved")
        self.assertEqual(ghidra_cache.load(digest, "v1", 4096), (code, "hit"))
        self.assertEqual(ghidra_cache.store(digest, "v1", dict(code, status="failed"), 4096), "not_saved")
        self.assertEqual(ghidra_cache.load(digest, "v1", 4096), (code, "hit"))
        # A corrupt record must be a miss, never an accepted result for another file.
        with database.connect() as conn:
            conn.execute("UPDATE ghidra_cache SET result='{}' WHERE function_rva=-1")
        self.assertEqual(ghidra_cache.load(digest, "v1"), (None, "miss"))

    def test_streaming_import_idempotence_and_exact_hash(self):
        data = EXAMPLE.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        path = self.root / "hashes"
        path.write_text("# metadata\n" + digest.upper() + "\n" + digest + "\n")
        result = database.import_data(self.config, hashes=path)
        self.assertEqual(result["hashes"], dict(records=2, inserted=1))
        self.assertEqual(database.import_data(self.config, hashes=path)["hashes"]["inserted"], 0)
        report = self.scan(data)
        self.assertEqual(report["verdict"], "найдены признаки угрозы")
        self.assertEqual(report["database"]["storage"], "saved")
        with database.connect() as conn:
            saved = conn.execute("SELECT report FROM analysis_runs").fetchone()["report"]
        self.assertEqual(saved, report)
        path.write_text("f" * 64 + "\nbad digest\n")
        with self.assertRaises(ValueError):
            database.import_data(self.config, hashes=path)
        with database.connect() as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM known_hashes WHERE sha256=%s", ("f" * 64,)).fetchone())

    def test_observations_never_promote_to_known_malware(self):
        data = EXAMPLE.read_bytes() + b"INERT-TEST-INDICATOR-90210"
        for _ in range(2):
            report = self.scan(data)
            self.assertEqual(report["verdict"], "требует проверки")
            self.assertFalse(report["database"]["hash_match"])
        with database.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM samples").fetchone()["n"], 1)
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM analysis_runs").fetchone()["n"], 2)
            self.assertEqual(conn.execute("SELECT family FROM family_observations").fetchone()["family"], "FixtureFamily")

    def test_high_score_registers_hash_without_feedback_or_duplicates(self):
        rules = self.root / "rules"
        (rules / "fixture.yar").write_text('''
            rule inert { meta: score=100
            strings: $a="INERT-TEST-INDICATOR-90210"
            condition: $a }
        ''')
        database.import_data(self.config, rules=rules)
        data = EXAMPLE.read_bytes() + b"INERT-TEST-INDICATOR-90210"
        first = self.scan(data)
        self.assertEqual(first["heuristic"]["score"], 100)
        self.assertEqual(first["heuristic"]["coverage"]["status"], "limited")
        self.assertEqual(first["database"]["hash_registration"]["status"], "added")
        second = self.scan(data)
        self.assertTrue(second["database"]["hash_match"])
        self.assertEqual(second["database"]["hash_source"], database.HEURISTIC_SOURCE)
        self.assertEqual(second["database"]["hash_registration"]["status"], "present")
        self.assertEqual(second["heuristic"]["raw_score"], first["heuristic"]["raw_score"])
        self.assertEqual(second["verdict"], "требует проверки")
        self.assertFalse(any(f["kind"] == "known_sample" for f in second["findings"]))
        with database.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM known_hashes").fetchone()["n"], 1)
            saved = conn.execute("SELECT report FROM analysis_runs WHERE run_id=%s",
                                 (second["run_id"],)).fetchone()["report"]
        self.assertEqual(saved, second)

    def test_registration_threshold_and_unavailable_scores(self):
        for index, (score, raw, expected) in enumerate([
            (99, 99, "below_threshold"), (100, 100, "added"),
            (100, 125, "added"), (None, 125, "below_threshold"),
        ]):
            with self.subTest(score=score, raw=raw):
                rating = dict(score=score, raw_score=raw, contributions=[])
                with patch.object(heuristics, "score", return_value=rating):
                    report = self.scan(EXAMPLE.read_bytes() + bytes([index]))
                self.assertEqual(report["database"]["storage"], "saved")
                self.assertEqual(report["database"]["hash_registration"]["status"], expected)
                with database.connect() as conn:
                    hit = conn.execute("SELECT source FROM known_hashes WHERE sha256=%s",
                                       (report["sha256"],)).fetchone()
                self.assertEqual(bool(hit), expected == "added")

    def test_import_upgrades_local_source_and_registration_preserves_it(self):
        digest = hashlib.sha256(EXAMPLE.read_bytes()).hexdigest()
        report = dict(sha256=digest, heuristic=dict(score=100, raw_score=125))
        with database.connect() as conn:
            self.assertEqual(database.register_heuristic_hash(conn, report)["status"], "added")
        path = self.root / "hashes"
        path.write_text(digest + "\n")
        database.import_data(self.config, hashes=path)
        with database.connect() as conn:
            result = database.register_heuristic_hash(conn, report)
        self.assertEqual(result["status"], "present")
        self.assertEqual(result["source"], database.SOURCE)
        self.assertEqual(self.scan(EXAMPLE.read_bytes())["verdict"], "найдены признаки угрозы")

    def test_failed_registration_rolls_back_analysis(self):
        with patch.object(database.analysis, "register_heuristic_hash", side_effect=psycopg.OperationalError):
            report = self.scan(EXAMPLE.read_bytes())
        self.assertEqual(report["database"]["storage"], "failed")
        self.assertEqual(report["database"]["hash_registration"]["status"], "failed")
        with database.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM samples").fetchone()["n"], 0)
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM analysis_runs").fetchone()["n"], 0)

    def test_external_rules_also_apply_to_clr_and_invalid_inputs(self):
        data = bytearray(EXAMPLE.read_bytes())
        nt = struct.unpack_from("<I", data, 60)[0]
        struct.pack_into("<I", data, nt + 24 + 112 + 14 * 8, 0x1234)
        report = self.scan(data + b"INERT-TEST-INDICATOR-90210")
        self.assertEqual(report["input_status"], "unsupported")
        self.assertEqual(report["stages"]["external_yara"], "completed")
        self.assertEqual(report["findings"][0]["family"], "FixtureFamily")

    def test_certificate_match_is_not_file_hash_or_family(self):
        data, digest = signed_fixture()
        with database.connect() as conn:
            conn.execute("""INSERT INTO certificate_blocklist VALUES(
                'SHA256',%s,'7b','test','test','ExampleReason','test','{}')""", (digest,))
        report = self.scan(data)
        finding = next(f for f in report["findings"] if f["rule"].startswith("CSCB_"))
        self.assertEqual(finding["kind"], "heuristic")
        self.assertNotIn("family", finding)
        self.assertFalse(report["database"]["hash_match"])
        self.assertEqual(report["stages"]["certificate_lookup"], "completed")

    def test_database_failure_is_visible(self):
        with patch("decompai.database.analysis.connect", side_effect=psycopg.OperationalError):
            report = self.scan(EXAMPLE.read_bytes())
        self.assertEqual(report["database"]["storage"], "failed")
        self.assertEqual(report["stages"]["database_hash"], "failed")
        self.assertEqual(report["verdict"], "недостаточно данных")
