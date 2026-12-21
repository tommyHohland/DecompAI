"""Feed fixtures contain only inert rules and synthetic indicators."""
import argparse
import hashlib
import io
import json
import logging
import os
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import Request

import test_database as fixtures
from decompai import database, feeds
from decompai.cli import analyze
from decompai.feeds import daily

DIGEST = hashlib.sha256(fixtures.EXAMPLE.read_bytes()).hexdigest()
CERT = dict(thumbprint_algorithm="SHA256", thumbprint="b" * 64,
            serial_number="1", subject_cn="Fixture", issuer_cn="Fixture CA",
            cscb_reason="FixtureFamily", cscb_listed=True)
DETECTION = dict(sha256_hash=DIGEST, signature="FixtureFamily", tags=["fixture"])


def archive(files=None):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as writer:
        for name, source in (files or {"packages/full/rules.yar": "rule inert { condition: false }"}).items():
            writer.writestr(zipfile.ZipInfo(name), source)
    return stream.getvalue()


def response(data):
    return json.dumps(data).encode()


def fixture_download(url, **kwargs):
    if url == feeds.RELEASE:
        return response(dict(tag_name="fixture-v1", assets=[dict(name=feeds.ASSET,
            browser_download_url="https://github.com/YARAHQ/yara-forge/releases/download/fixture/full.zip",
            digest="sha256:" + hashlib.sha256(archive()).hexdigest())]))
    if url == feeds.API:
        records = [DETECTION] if kwargs["fields"]["query"] == "recent_detections" else [CERT]
        return response(dict(query_status="ok", data=records))
    return archive()


class FeedTests(unittest.TestCase):
    def test_daily_boundary_and_catch_up(self):
        deadline = datetime(2026, 1, 1, 4)
        self.assertEqual(daily.last_deadline(deadline - timedelta(seconds=1)),
                         datetime(2025, 12, 31, 4))
        self.assertEqual(daily.last_deadline(deadline), deadline)
        self.assertEqual(daily.last_deadline(deadline + timedelta(hours=11)), deadline)

    def test_daily_errors_do_not_log_connection_details(self):
        with patch.object(database, "configuration", return_value={"password": "private"}), \
                patch.object(daily, "update", side_effect=ValueError("private")), \
                self.assertLogs("daily") as logs:
            self.assertEqual(daily.run_once(logging.getLogger("daily")), 2)
        self.assertNotIn("private", str(logs.output))

    def test_hours_argument_validation(self):
        self.assertEqual(feeds.hours("48"), 48)
        for value in ("0", "169", "abc", ""):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                feeds.hours(value)

    def test_api_status_and_shape(self):
        for payload in [dict(query_status="no_api_key"), {}, [],
                        dict(query_status="ok", data={}), dict(query_status="ok", data=[None])]:
            with self.subTest(payload=payload), patch.object(feeds.sources, "download", return_value=response(payload)):
                with self.assertRaises(feeds.UpdateError):
                    feeds.bazaar("test-key", "recent_detections")
        with patch.object(feeds.sources, "download", return_value=response(dict(query_status="no_results"))):
            self.assertEqual(feeds.bazaar("test-key", "recent_detections"), [])
            with self.assertRaises(feeds.UpdateError):
                feeds.bazaar("test-key", "get_cscb")

    def test_unsafe_and_invalid_archives(self):
        # Insert a literal backslash in both ZIP headers after writing. The
        # Windows ZIP writer would otherwise turn it into a valid slash.
        backslash = archive({"x/escape.yar": "x"}).replace(b"x/escape.yar", b"x\\escape.yar")
        cases = {
            "invalid ZIP": b"not zip",
            "parent directory": archive({"../escape.yar": "x"}),
            "absolute path": archive({"/absolute.yar": "x"}),
            "literal backslash": backslash,
            "no rules": archive({"README.txt": "no rules"}),
        }
        for case, blob in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(feeds.UpdateError):
                    feeds.extract_rules(blob, Path(tmp))
        with tempfile.TemporaryDirectory() as tmp:
            feeds.extract_rules(archive(), Path(tmp))
            self.assertTrue((Path(tmp) / "packages/full/rules.yar").is_file())

    def test_digest_mismatch_and_wrong_asset(self):
        for asset in [dict(name="core.zip"), dict(name=feeds.ASSET,
            browser_download_url="https://github.com/YARAHQ/yara-forge/releases/download/v/full.zip",
            digest="sha256:wrong")]:
            with tempfile.TemporaryDirectory() as tmp, patch.object(feeds.sources, "download", side_effect=[
                    response(dict(tag_name="v", assets=[asset])), archive()]):
                with self.assertRaises(feeds.UpdateError):
                    feeds.fetch_yara(Path(tmp))

    def test_key_scope_redirects_and_retry(self):
        request = Request(feeds.API, headers={"Auth-Key": "private"}, data=b"query=get_cscb")
        with self.assertRaises(feeds.UpdateError):
            feeds.SafeRedirect().redirect_request(request, None, 302, "", {}, "https://example.com/")
        with self.assertRaises(feeds.UpdateError):
            feeds.download(feeds.RELEASE, key="private")
        with patch.object(feeds.sources, "build_opener") as opener, patch.object(feeds.sources.time, "sleep"):
            opener.return_value.open.side_effect = URLError("private")
            with self.assertRaisesRegex(feeds.UpdateError, "3 попыток") as error:
                feeds.download(feeds.API, key="private", fields=dict(query="get_cscb"))
            self.assertNotIn("private", str(error.exception))
            self.assertEqual(opener.return_value.open.call_count, 3)
            sent = opener.return_value.open.call_args[0][0]
            self.assertEqual(sent.get_header("Auth-key"), "private")
            self.assertEqual(sent.data, b"query=get_cscb")
        with patch.object(feeds.sources, "build_opener") as opener:
            opener.return_value.open.side_effect = HTTPError(feeds.API, 401, "private", {}, io.BytesIO())
            with self.assertRaisesRegex(feeds.UpdateError, "HTTP 401"):
                feeds.download(feeds.API, key="private")
            self.assertEqual(opener.return_value.open.call_count, 1)

    def test_configuration_env_and_missing_key(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            path = Path(tmp) / "feeds.json"
            path.write_text('{"malwarebazaar_api_key":"file-key"}')
            self.assertEqual(feeds.configuration(path), "file-key")
            with patch.dict(os.environ, DECOMPAI_BAZAAR_API_KEY="env-key"):
                self.assertEqual(feeds.configuration(path), "env-key")
            path.write_text('[]')
            with self.assertRaises(feeds.UpdateError):
                feeds.configuration(path)
            path.unlink()
            with self.assertRaisesRegex(feeds.UpdateError, "Задайте"):
                feeds.update({}, only=["hashes"], config_path=path)


@unittest.skipUnless(os.environ.get("DECOMPAI_TEST_DATABASE") == "1", "PostgreSQL integration opt-in")
class FeedDatabaseTests(unittest.TestCase):
    setUp = fixtures.DatabaseTests.setUp
    drop_database = fixtures.DatabaseTests.drop_database

    def run_update(self, **kwargs):
        with patch.object(feeds.sources, "download", side_effect=fixture_download), \
             patch.object(feeds, "configuration", return_value="test-key"):
            return feeds.update(self.config, **kwargs)

    def test_daily_skip_and_manual_updates(self):
        since = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.run_update(only=["hashes"])
        self.assertEqual(self.run_update(since=since)["status"], "completed")
        with patch.object(feeds.sources, "download", side_effect=AssertionError("duplicate download")), \
                patch.object(feeds, "configuration", return_value="test-key"):
            self.assertEqual(feeds.update(self.config, since=since)["status"], "current")
        self.assertEqual(self.run_update()["status"], "completed")
        with database.connect() as conn:
            conn.execute("UPDATE indicator_updates SET updated_at=%s WHERE source='certificates'",
                         (since - timedelta(days=1),))
        self.assertEqual(self.run_update(since=since)["status"], "completed")

    def test_daily_retry_after_rollback(self):
        self.run_update()
        since = datetime.now(timezone.utc)
        before = self.snapshot()
        with patch.object(feeds, "import_blocklist", side_effect=feeds.UpdateError("offline")), \
                self.assertRaises(feeds.UpdateError):
            self.run_update(since=since)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.run_update(since=since)["status"], "completed")
        self.assertEqual(self.run_update(since=since)["status"], "current")

    def snapshot(self):
        with database.connect() as conn:
            return [conn.execute("SELECT row_to_json(t) AS row FROM " + table + " t ORDER BY 1::text").fetchall()
                    for table in ("known_hashes", "yara_sources", "certificate_blocklist", "indicator_updates")]

    def test_update_repeat_and_offline_correlation(self):
        first = self.run_update()
        self.assertEqual(first["sources"]["yara"]["status"], "updated")
        second = self.run_update()
        self.assertEqual(second["sources"]["yara"]["status"], "unchanged")
        with database.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM known_hashes").fetchone()["n"], 1)
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM yara_sources").fetchone()["n"], 2)
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM indicator_updates").fetchone()["n"], 3)
        with patch.object(feeds.sources, "download", side_effect=AssertionError("analysis must be offline")):
            report, _ = analyze(fixtures.EXAMPLE, self.root / "out")
        self.assertEqual(report["database"]["known_sample"]["signature"], "FixtureFamily")
        self.assertEqual(report["families"][0]["name"], "FixtureFamily")
        self.assertEqual(report["database"]["hash_source"], database.SOURCE)
        self.assertEqual(report["verdict"], "найдены признаки угрозы")
        self.assertEqual(report["database"]["storage"], "saved")
        marker = self.root / "marker.exe"
        marker.write_bytes(fixtures.EXAMPLE.read_bytes() + b"INERT-TEST-INDICATOR-90210")
        local_report, _ = analyze(marker, self.root / "out")
        self.assertTrue(any(f.get("rule_file") == "fixture.yar" for f in local_report["findings"]))
        self.assertEqual(self.run_update(force=True)["sources"]["yara"]["status"], "updated")

    def test_all_sources_rollback_on_invalid_certificate(self):
        before = self.snapshot()
        with patch.object(feeds, "configuration", return_value="test-key"), \
             patch.object(feeds.sources, "download", side_effect=fixture_download), \
             patch.object(feeds, "bazaar", side_effect=[[DETECTION], [dict(CERT, thumbprint="invalid")]]):
            with self.assertRaises(feeds.UpdateError):
                feeds.update(self.config)
        self.assertEqual(self.snapshot(), before)

    def test_bad_yara_preserves_previous_bundle(self):
        self.run_update()
        before = self.snapshot()
        def bad_rules(root):
            (root / "broken.yar").write_text("rule invalid { nope }")
            return dict(sha256="bad", release="bad")
        with patch.object(feeds, "configuration", return_value="test-key"), \
             patch.object(feeds, "fetch_yara", side_effect=bad_rules):
            with self.assertRaises(feeds.UpdateError):
                feeds.update(self.config, only=["yara"])
        self.assertEqual(self.snapshot(), before)
        with database.connect() as conn:
            self.assertEqual(conn.execute("SELECT manifest FROM yara_bundle").fetchone()["manifest"]["feed_release"], "fixture-v1")

    def test_incremental_hashes_and_authoritative_certificates(self):
        with database.connect() as conn:
            conn.execute("INSERT INTO known_hashes(sha256,source) VALUES(%s,%s)", ("a" * 64, database.SOURCE))
            conn.execute("INSERT INTO known_hashes(sha256,source) VALUES(%s,%s)", (DIGEST, database.HEURISTIC_SOURCE))
            feeds.import_blocklist(conn, [dict(CERT, thumbprint="c" * 64)])
        self.run_update(only=["hashes", "certificates"])
        with database.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM known_hashes").fetchone()["n"], 2)
            self.assertEqual(conn.execute("SELECT source FROM known_hashes WHERE sha256=%s", (DIGEST,)).fetchone()["source"], database.SOURCE)
            self.assertEqual(conn.execute("SELECT thumbprint FROM certificate_blocklist").fetchone()["thumbprint"], CERT["thumbprint"])

    def test_manual_import_invalidates_yara_skip(self):
        self.run_update()
        database.import_data(self.config, rules=self.root / "rules")
        self.assertEqual(self.run_update(only=["yara"])["sources"]["yara"]["status"], "updated")
        with database.connect() as conn:
            conn.execute("UPDATE yara_bundle SET version='old-runtime'")
        self.assertEqual(self.run_update(only=["yara"])["sources"]["yara"]["status"], "updated")

    def test_gap_warning_and_no_results(self):
        self.run_update(only=["hashes"])
        with database.connect() as conn:
            conn.execute("UPDATE indicator_updates SET updated_at=%s", (datetime.now(timezone.utc) - timedelta(days=8),))
        with patch.object(feeds, "bazaar", return_value=[]):
            result = self.run_update(only=["hashes"])
        self.assertIn("warning", result["sources"]["hashes"])
        self.assertEqual(result["sources"]["hashes"]["records"], 0)
        with database.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM known_hashes").fetchone()["n"], 1)

    def test_concurrent_update_rejected(self):
        with database.connect() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (feeds.LOCK_ID,))
            with self.assertRaisesRegex(feeds.UpdateError, "другое обновление"):
                self.run_update()
