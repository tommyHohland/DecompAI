import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from decompai.cli import analyze
from decompai.static_analysis.properties import indicators

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class PropertyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict("os.environ", DECOMPAI_DB_CONFIG="")
        env.start()
        self.addCleanup(env.stop)

    def test_arbitrary_content_with_passive_indicators(self):
        data = b"https://example.test/a 192.0.2.1 C:\\Temp\\x.exe\0" + "https://wide.test/path".encode("utf-16le")
        path = self.root / "misleading.exe"
        path.write_bytes(data)
        report, folder = analyze(path, self.root / "out")
        props = report["properties"]
        for kind in ("md5", "sha1", "sha256"):
            self.assertEqual(props["hashes"][kind], hashlib.new(kind, data).hexdigest())
        self.assertIsNone(props["pe"])
        items = props["indicators"]
        self.assertTrue(any(i["type"] == "url" and i["value"] == "https://wide.test/path" for i in items))
        self.assertTrue(any(i["type"] == "ip" and i["value"] == "192.0.2.1" for i in items))
        self.assertTrue(any(i["type"] == "path" for i in items))
        self.assertIn("https://wide.test/path", (folder / "findings.txt").read_text(encoding="utf-8"))
        self.assertEqual(report["signature_check"]["status"], "not_applicable")

    def test_pe_properties_and_overlay(self):
        path = self.root / "fixture.exe"
        path.write_bytes((EXAMPLES / "pid-x86.exe").read_bytes() + b"overlay")
        report, _ = analyze(path, self.root / "out")
        pe = report["properties"]["pe"]
        self.assertEqual(pe["machine"], 0x14c)
        self.assertIn("CUI", pe["subsystem"])
        self.assertGreater(pe["overlay"]["size"], 0)
        self.assertFalse(pe["overlay"]["includes_certificate_table"])
        self.assertTrue(all(0 <= s["entropy"] <= 8 for s in pe["sections"]))
        self.assertTrue(any(i["name"] == "GetCurrentProcessId" for i in pe["imports"]))
        self.assertIn("timestamp_note", pe)
        self.assertEqual(report["signature_check"]["status"], "unsigned")

    def test_invalid_ip_and_indicator_limit(self):
        rows = [dict(text="999.1.1.1 2001:db8::1", offset=0, encoding="ASCII")]
        self.assertEqual([i["value"] for i in indicators(rows) if i["type"] == "ip"], ["2001:db8::1"])
        rows = [dict(text="http://host%d.test/a" % i, offset=i*30, encoding="ASCII") for i in range(300)]
        self.assertEqual(len(indicators(rows)), 200)


class SignatureTests(unittest.TestCase):
    def test_signature_and_modified_file(self):
        import os
        import shutil
        import subprocess
        import sys
        from datetime import datetime, timedelta, timezone
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from decompai.static_analysis.certificates import verify_signature
        tool = shutil.which("osslsigncode")
        if not tool:
            name = "osslsigncode.exe" if os.name == "nt" else "osslsigncode"
            candidate = Path(sys.executable).with_name(name)
            tool = str(candidate) if candidate.is_file() else None
        if not tool:
            self.skipTest("osslsigncode not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DecompAI test signer")])
            now = datetime.now(timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                    .public_key(key.public_key()).serial_number(7)
                    .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
                    .sign(key, hashes.SHA256()))
            ca = root / "cert.pem"
            ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            keyfile = root / "key.pem"
            keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            signed = root / "signed.exe"
            subprocess.run([tool, "sign", "-certs", str(ca), "-key", str(keyfile),
                            "-in", str(EXAMPLES / "empty.exe"), "-out", str(signed)],
                           check=True, capture_output=True)
            with patch.dict(os.environ, DECOMPAI_CA_FILE=str(ca)):
                report = dict(properties={"pe": {}}, warnings=[], limits=[])
                verify_signature(signed, report)
                self.assertEqual(report["signature_check"]["status"], "verified", report)
                data = bytearray(signed.read_bytes())
                data[0x400] ^= 1
                signed.write_bytes(data)
                report = dict(properties={"pe": {}}, warnings=[], limits=[])
                verify_signature(signed, report)
                self.assertEqual(report["signature_check"]["status"], "verification_failed")
                self.assertTrue(report["signature_check"]["digest_mismatch"])
