"""Read the indicator snapshot and persist findings for one analysis."""
import json

import psycopg
import yara
from psycopg.types.json import Jsonb

from ..classifier import add_evidence, add_finding
from .connection import HASH_REGISTRATION_THRESHOLD, HEURISTIC_SOURCE, configuration, connect


def prepare(report, directory):
    """Copy a consistent ruleset and hash result into one analysis snapshot."""
    report["database"] = dict(status="disabled")
    try:
        if configuration() is None:
            return
        with connect() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            hit = conn.execute("SELECT source, to_jsonb(known_hashes)->'metadata' AS metadata FROM known_hashes WHERE sha256=%s",
                               (report["sha256"],)).fetchone()
            bundle = conn.execute("SELECT compiled,manifest,version FROM yara_bundle WHERE id=1").fetchone()
        report["database"] = dict(status="completed", hash_match=bool(hit), storage="pending")
        report["stages"]["database_hash"] = "completed"
        report["database"]["hash_source"] = hit["source"] if hit else None
        if hit and hit.get("metadata"):
            report["database"]["known_sample"] = hit["metadata"]
        if bundle:
            if bundle["version"] != yara.__version__:
                raise ValueError("Версия YARA изменилась. Повторите импорт правил.")
            (directory / "external.yarc").write_bytes(bundle["compiled"])
            (directory / "external.json").write_text(json.dumps(bundle["manifest"]), encoding="utf-8")
            report["database"]["rules"] = {k: v for k, v in bundle["manifest"].items() if k != "namespaces"}
        else:
            raise ValueError("В PostgreSQL отсутствует набор YARA. Выполните импорт.")
    except (psycopg.Error, OSError, ValueError, TypeError) as exc:
        report["database"].update(status="failed")
        report["stages"]["database_hash"] = "partial" if report["database"].get("hash_match") else "failed"
        report["warnings"].append("База индикаторов недоступна или неполна (" + type(exc).__name__ + ").")



def apply_hash_match(report):
    source = report.get("database", {}).get("hash_source")
    if not source:
        return
    local = source == HEURISTIC_SOURCE
    metadata = report.get("database", {}).get("known_sample", {})
    family = metadata.get("signature") if not local else None
    ref = add_evidence(report, "postgresql", report["sha256"], type="file",
                       asm_reason="Точное совпадение SHA-256 с базой индикаторов.",
                       indicator_source=source)
    add_finding(report, "DATABASE_HEURISTIC_SHA256" if local else "DATABASE_SHA256",
                "heuristic" if local else "known_sample",
                ("SHA-256 ранее зарегистрирован по высокому рейтингу DecompAI. "
                 "Это результат локальной эвристики, требующий проверки." if local else
                 "SHA-256 присутствует в базе вредоносных образцов " + source + "."),
                [ref], source=source, scope="whole-file",
                **({"family": family} if family else {}))


def match_certificates(report):
    if report.get("database", {}).get("status") == "disabled":
        return
    try:
        with connect() as conn:
            for certificate in report.get("certificates", []):
                for algorithm, key in (("SHA256", "sha256"), ("SHA1", "sha1")):
                    row = conn.execute("""
                        SELECT * FROM certificate_blocklist WHERE algorithm=%s AND thumbprint=%s
                    """, (algorithm, certificate[key])).fetchone()
                    if not row:
                        continue
                    ref = add_evidence(report, "certificate_blocklist",
                                       "Сертификат из PKCS#7 совпал с CSCB по " + algorithm,
                                       type="file", certificate=certificate, indicator=row,
                                       asm_reason="Совпадение сертификата относится к контейнеру подписи.")
                    add_finding(report, "CSCB_" + certificate[key], "heuristic",
                                "В файле найден сертификат из блок-листа. Причина в источнике: "
                                + row["reason"] + ". Подлинность подписи файла требует отдельной проверки.",
                                [ref], source=row["source"], scope="certificate")
        report["stages"]["certificate_lookup"] = report["stages"].get("certificates", "skipped")
    except (psycopg.Error, OSError, ValueError, TypeError):
        report["stages"]["certificate_lookup"] = "failed"
        report["warnings"].append("Проверка сертификатов по PostgreSQL не завершилась.")


def register_heuristic_hash(conn, report):
    """Register high-scoring hashes without replacing imported provenance."""
    rating = report.get("heuristic") or {}
    raw_score = rating.get("raw_score", rating.get("score"))
    eligible = (rating.get("score") is not None
                and isinstance(raw_score, (int, float))
                and raw_score >= HASH_REGISTRATION_THRESHOLD)
    result = dict(status="below_threshold", threshold=HASH_REGISTRATION_THRESHOLD)
    if eligible:
        inserted = conn.execute("""
            INSERT INTO known_hashes(sha256,source) VALUES(%s,%s)
            ON CONFLICT(sha256) DO NOTHING
        """, (report["sha256"], HEURISTIC_SOURCE)).rowcount
        result["status"] = "added" if inserted else "present"
        result["source"] = conn.execute("SELECT source FROM known_hashes WHERE sha256=%s",
                                        (report["sha256"],)).fetchone()["source"]
    return result


def save_analysis(report):
    try:
        if configuration() is None or not report["sha256"]:
            return
    except (OSError, ValueError, TypeError):
        report.setdefault("database", {})["storage"] = "failed"
        report.setdefault("warnings", []).append("Не удалось прочитать конфигурацию PostgreSQL.")
        return
    try:
        state = report.setdefault("database", {})
        with connect() as conn:
            conn.execute("""
                INSERT INTO samples(sha256,size) VALUES(%s,%s)
                ON CONFLICT(sha256) DO UPDATE SET last_seen=now(), size=excluded.size
            """, (report["sha256"], report["size"]))
            state["hash_registration"] = register_heuristic_hash(conn, report)
            # Only a committed transaction may claim that the report was saved.
            snapshot = dict(report)
            snapshot["database"] = dict(state, storage="saved")
            conn.execute("""
                INSERT INTO analysis_runs(run_id,sha256,report) VALUES(%s,%s,%s)
                ON CONFLICT(run_id) DO NOTHING
            """, (report["run_id"], report["sha256"], Jsonb(snapshot)))
            for finding in report["findings"]:
                family = finding.get("family")
                if family:
                    conn.execute("""
                        INSERT INTO family_observations VALUES(%s,%s,%s,%s,%s)
                        ON CONFLICT DO NOTHING
                    """, (report["sha256"], str(family), finding["rule"],
                          finding["source"], finding["strength"]))
    except (psycopg.Error, OSError, ValueError, TypeError):
        report["database"]["storage"] = "failed"
        report["database"]["hash_registration"] = dict(status="failed",
                                                       threshold=HASH_REGISTRATION_THRESHOLD)
        report["warnings"].append("Не удалось сохранить результат анализа в PostgreSQL.")
    else:
        report["database"]["storage"] = "saved"
