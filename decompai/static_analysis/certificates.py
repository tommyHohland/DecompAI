"""Extract certificates from PE WIN_CERTIFICATE containers without executing code."""
import re
import struct

import pefile
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization.pkcs7 import load_der_pkcs7_certificates


def extract_certificates(data, report, pe=None):
    report["certificates"] = []
    report["signature_verification"] = "not_performed"
    report["stages"]["certificates"] = "skipped"
    try:
        if pe is None:
            pe = pefile.PE(data=data, fast_load=True)
    except (pefile.PEFormatError, ValueError, IndexError, OverflowError):
        return
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(directories) <= 4 or not directories[4].Size:
        report["stages"]["certificates"] = "completed"
        return
    start, size = directories[4].VirtualAddress, directories[4].Size
    end = start + size
    seen = set()
    partial = False
    try:
        if start < pe.OPTIONAL_HEADER.SizeOfHeaders or end > len(data) or size > 8 * 1024 * 1024:
            raise ValueError("Таблица сертификатов повреждена или превышает 8 МиБ.")
        count = 0
        while start < end:
            count += 1
            if count > 128 or end - start < 8:
                raise ValueError("Некорректное число или размер записей WIN_CERTIFICATE.")
            length, revision, kind = struct.unpack_from("<IHH", data, start)
            if length < 8 or start + length > end:
                raise ValueError("WIN_CERTIFICATE выходит за границы таблицы.")
            if kind == 2 and revision == 0x200:
                try:
                    certificates = load_der_pkcs7_certificates(data[start + 8:start + length])
                except (ValueError, UnsupportedAlgorithm) as exc:
                    report["warnings"].append("Сертификат: " + str(exc))
                    certificates = ()
                    partial = True
                for cert in certificates:
                    digest = cert.fingerprint(hashes.SHA256()).hex()
                    if digest in seen:
                        continue
                    if len(seen) >= 128:
                        raise ValueError("Превышен лимит 128 сертификатов.")
                    seen.add(digest)
                    report["certificates"].append(dict(
                        sha256=digest, sha1=cert.fingerprint(hashes.SHA1()).hex(),
                        serial_number=format(cert.serial_number, "x"),
                        subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(),
                        valid_from=cert.not_valid_before_utc.isoformat(),
                        valid_to=cert.not_valid_after_utc.isoformat(), offset=start,
                    ))
            else:
                # Unknown container types must not hide later PKCS#7 records.
                report["warnings"].append("Пропущена запись WIN_CERTIFICATE неизвестного типа.")
                partial = True
            start += (length + 7) & ~7
        report["stages"]["certificates"] = "partial" if partial else "completed"
    except (ValueError, OverflowError, struct.error, UnsupportedAlgorithm) as exc:
        report["warnings"].append("Сертификаты: " + str(exc))
        report["stages"]["certificates"] = "partial"


def verify_signature(path, report, pe=None):
    """Offline Authenticode verification; no CRL distribution point requests."""
    import shutil
    import sys
    import os
    import subprocess
    import tempfile
    from pathlib import Path

    info = report.get("properties", {}).get("pe")
    if info is None:
        report["signature_check"] = dict(status="not_applicable", reason="Тип содержимого не поддерживает проверку PE Authenticode.")
        return
    if pe is None:
        with pefile.PE(str(path), fast_load=True) as opened:
            dirs = opened.OPTIONAL_HEADER.DATA_DIRECTORY
            present = len(dirs) > 4 and bool(dirs[4].Size or dirs[4].VirtualAddress)
    else:
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        present = len(dirs) > 4 and bool(dirs[4].Size or dirs[4].VirtualAddress)
    check = dict(present=present, status="unsigned", reason="Таблица подписи отсутствует.")
    report["signature_check"] = check
    if not present:
        return
    tool = shutil.which("osslsigncode")
    if not tool:
        name = "osslsigncode.exe" if os.name == "nt" else "osslsigncode"
        candidates = [Path(sys.executable).with_name(name)]
        if sys.platform == "darwin":
            candidates.extend((Path("/opt/homebrew/bin/osslsigncode"), Path("/usr/local/bin/osslsigncode")))
        for candidate in candidates:
            if candidate.is_file():
                tool = str(candidate)
                break
    if not tool:
        check.update(status="unavailable", reason="Для проверки требуется osslsigncode.")
        report["warnings"].append(check["reason"])
        return
    check.update(tool="osslsigncode", revocation="not_checked",
                 reason="Офлайн-проверка с локальным хранилищем доверия. Проверка отзыва отключена.")
    command = [tool, "verify", "-ignore-cdp", "-ignore-crl", "-in", str(path)]
    if os.environ.get("DECOMPAI_CA_FILE"):
        command.extend(["-CAfile", os.environ["DECOMPAI_CA_FILE"]])
    try:
        with tempfile.TemporaryFile() as output:
            with subprocess.Popen(command,
                                  stdin=subprocess.DEVNULL, stdout=output, stderr=output) as proc:
                try:
                    code = proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
            output.seek(0)
            log = output.read(32769)
        check["output"] = log[:32768].decode("utf-8", "replace")
        check["status"] = "verified" if code == 0 else "verification_failed"
        check["digest_mismatch"] = code != 0 and bool(re.search(
            r"^Calculated message digest[ \t]*:[ \t]*[a-f0-9]{32,128}[ \t]+MISMATCH", check["output"], re.MULTILINE | re.IGNORECASE))
        check["exit_code"] = code
        report["signature_verification"] = check["status"]
        if len(log) > 32768:
            report["limits"].append("Протокол подписи ограничен 32 КиБ.")
    except (OSError, subprocess.SubprocessError):
        check.update(status="error", reason="Проверка подписи завершилась ошибкой или превысила 3 секунды.")
        report["warnings"].append(check["reason"])
