"""Validate and publish a downloaded feed using the updater's transaction."""
import hashlib
import re
from contextlib import contextmanager
from pathlib import Path

import yara
from psycopg.types.json import Jsonb

from ..errors import UpdateError
from .connection import HEX256, SOURCE, HEURISTIC_SOURCE, SCHEMA, connect
from .imports import import_rules

LOCK_ID = 0x4445434F4D504149


def import_detections(conn, records):
    for row in records:
        digest = row.get("sha256_hash")
        if not isinstance(digest, str) or not HEX256.fullmatch(digest.lower()):
            raise UpdateError("MalwareBazaar: некорректный SHA-256.")
        family = row.get("signature")
        if family is not None and not isinstance(family, str):
            raise UpdateError("MalwareBazaar: некорректное семейство.")
        metadata = {k: row[k] for k in ("signature", "tags", "first_seen", "last_seen",
                    "file_name", "file_type", "file_size", "imphash", "tlsh") if k in row}
        metadata["url"] = "https://bazaar.abuse.ch/sample/" + digest.lower() + "/"
        conn.execute("""
            INSERT INTO known_hashes(sha256,source,metadata) VALUES(%s,%s,%s)
            ON CONFLICT(sha256) DO UPDATE SET source=excluded.source,
              metadata=excluded.metadata, imported_at=now()
            WHERE known_hashes.source IN (%s,%s)
        """, (digest.lower(), SOURCE, Jsonb(metadata),
              SOURCE, HEURISTIC_SOURCE))
    return dict(records=len(records))


def import_blocklist(conn, records):
    if not records:
        raise UpdateError("Получен пустой CSCB; действующий блок-лист сохранён.")
    # This is a complete snapshot: remove delisted entries from this source only.
    conn.execute("DELETE FROM certificate_blocklist WHERE source=%s", (SOURCE + " CSCB",))
    count = 0
    for row in records:
        algorithm = row.get("thumbprint_algorithm", "")
        digest = row.get("thumbprint", "")
        if not isinstance(algorithm, str) or not isinstance(digest, str):
            raise UpdateError("MalwareBazaar: некорректный отпечаток сертификата.")
        algorithm, digest = algorithm.upper().replace("-", ""), digest.lower()
        length = {"SHA256": 64, "SHA1": 40}.get(algorithm)
        if not length or not re.fullmatch("[0-9a-f]{" + str(length) + "}", digest):
            raise UpdateError("MalwareBazaar: некорректный отпечаток сертификата.")
        fields = [row.get(k) for k in ("serial_number", "subject_cn", "issuer_cn", "cscb_reason")]
        if not all(isinstance(value, str) for value in fields):
            raise UpdateError("MalwareBazaar: неполная запись CSCB.")
        listed = row.get("cscb_listed", True)
        if not isinstance(listed, bool):
            raise UpdateError("MalwareBazaar: некорректный статус CSCB.")
        if not listed:
            continue
        conn.execute("""
            INSERT INTO certificate_blocklist VALUES(%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT(algorithm,thumbprint) DO UPDATE SET
              serial_number=excluded.serial_number, subject_cn=excluded.subject_cn,
              issuer_cn=excluded.issuer_cn, reason=excluded.reason,
              source=excluded.source, metadata=excluded.metadata
        """, (algorithm, digest, *fields, SOURCE + " CSCB", Jsonb(row)))
        count += 1
    if not count:
        raise UpdateError("CSCB не содержит активных записей; действующая база сохранена.")
    return dict(records=count)


def rebuild_yara(conn, downloaded, details, manifest):
    """Compile the new Forge release together with the stored local collection."""
    # The original updater tagged the bundle and stored only Forge sources.
    old_feed = set(manifest.get("feed_paths", ()))
    if "feed_sha256" in manifest and "feed_paths" not in manifest:
        old_feed.update(manifest["namespaces"].values())

    root = downloaded.parent.resolve() / "combined"
    root.mkdir()
    # Reserve a separate directory for the release, even if a local import
    # already uses the same relative paths as files inside the zip.
    assets = [p for p in downloaded.rglob("*") if p.is_file()]
    forge_hashes = {hashlib.sha256(p.read_text(encoding="utf-8-sig").encode()).hexdigest()
                    for p in assets if p.suffix.lower() in (".yar", ".yara")}
    existing = conn.execute("SELECT path,sha256,source_text,error FROM yara_sources").fetchall()
    for row in existing:
        if row["path"] in old_feed:
            continue
        target = (root / row["path"]).resolve()
        if not target.is_relative_to(root) or target == root:
            raise UpdateError("Недопустимый путь локального правила в PostgreSQL.")
        # An initial manual import often contains the very same Forge full
        # file. Keep a single copy when adopting it into the managed feed.
        if target.name == "yara-rules-full.yar" and row["sha256"] in forge_hashes:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(row["source_text"], encoding="utf-8")

    prefix = "yara-forge"
    while (root / prefix).exists():
        prefix += "_"
    downloaded.rename(root / prefix)
    feed_paths = [(Path(prefix) / p.relative_to(downloaded)).as_posix() for p in assets]
    conn.execute("DELETE FROM yara_sources")
    try:
        summary = import_rules(conn, root)
    except (yara.Error, ValueError, OSError):
        raise UpdateError("Не удалось собрать набор YARA; прежний набор сохранён.") from None
    known_errors = {r["path"] for r in existing if r["error"] and r["path"] not in old_feed}
    if set(summary["errors"]) - known_errors:
        raise UpdateError("Появились новые ошибки компиляции YARA; прежний набор сохранён.")
    conn.execute("UPDATE yara_bundle SET manifest=manifest || %s WHERE id=1",
                 (Jsonb(dict(feed_sha256=details["sha256"], feed_release=details["release"],
                             feed_paths=feed_paths)),))
    details.update(summary, status="updated")


@contextmanager
def update_transaction(config, *, since=None, sources=()):
    with connect(config, importing=True) as conn:
        conn.autocommit = True
        # Session lock survives the short schema migration and releases on close.
        if not conn.execute("SELECT pg_try_advisory_lock(%s) AS locked", (LOCK_ID,)).fetchone()["locked"]:
            raise UpdateError("Уже выполняется другое обновление баз.")
        if since is not None:
            # Check under the same lock as publication. A second scheduler may
            # have completed the work between wake-up and taking the lock.
            conn.execute("SET lock_timeout = '3s'")
            conn.execute("SET statement_timeout = '5min'")
            if conn.execute("SELECT to_regclass('indicator_updates') AS name").fetchone()["name"]:
                rows = conn.execute("SELECT source FROM indicator_updates WHERE updated_at >= %s",
                                    (since,)).fetchall()
                if set(sources).issubset({row["source"] for row in rows}):
                    yield None
                    return
        conn.execute(SCHEMA)
        with conn.transaction():
            yield conn


def previous_update(conn, source):
    return conn.execute("SELECT updated_at,details FROM indicator_updates WHERE source=%s",
                        (source,)).fetchone()


def publish_yara(conn, downloaded, details, previous, force):
    conn.execute("SELECT pg_advisory_xact_lock(817205)")
    current = conn.execute("SELECT manifest,version FROM yara_bundle WHERE id=1").fetchone()
    if not force and previous and previous["details"].get("sha256") == details["sha256"]:
        # Manual imports can replace the bundle after a feed update.
        unchanged = (current and current["version"] == yara.__version__
                     and current["manifest"].get("feed_sha256") == details["sha256"])
    else:
        unchanged = False
    if unchanged:
        details["status"] = "unchanged"
    else:
        rebuild_yara(conn, downloaded, details, current["manifest"] if current else {})


def record_update(conn, source, started, details):
    conn.execute("""
        INSERT INTO indicator_updates(source,updated_at,details) VALUES(%s,%s,%s)
        ON CONFLICT(source) DO UPDATE SET updated_at=excluded.updated_at, details=excluded.details
    """, (source, started, Jsonb(details)))
