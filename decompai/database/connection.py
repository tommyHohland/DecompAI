"""PostgreSQL connection settings, schema and initial setup."""
import json
import os
import re
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

CONFIG = Path.home() / ".config/decompai/database.json"
HEX256 = re.compile(r"[0-9a-f]{64}")
SOURCE = "MalwareBazaar"
HEURISTIC_SOURCE = "DecompAI heuristics"
HASH_REGISTRATION_THRESHOLD = 100
SCHEMA = """
CREATE TABLE IF NOT EXISTS known_hashes (
 sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
 source text NOT NULL, imported_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE known_hashes ADD COLUMN IF NOT EXISTS metadata jsonb NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS indicator_updates (
 source text PRIMARY KEY, updated_at timestamptz NOT NULL DEFAULT now(),
 details jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS certificate_blocklist (
 algorithm text NOT NULL, thumbprint text NOT NULL, serial_number text NOT NULL,
 subject_cn text NOT NULL, issuer_cn text NOT NULL, reason text NOT NULL,
 source text NOT NULL, metadata jsonb NOT NULL,
 PRIMARY KEY (algorithm, thumbprint)
);
CREATE INDEX IF NOT EXISTS certificate_reason_idx ON certificate_blocklist(reason);
CREATE TABLE IF NOT EXISTS yara_sources (
 path text PRIMARY KEY, sha256 text NOT NULL, source_text text NOT NULL,
 error text, dependencies jsonb NOT NULL, imported_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS yara_bundle (
 id integer PRIMARY KEY CHECK (id = 1), compiled bytea NOT NULL,
 manifest jsonb NOT NULL, version text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS samples (
 sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
 size bigint, first_seen timestamptz NOT NULL DEFAULT now(),
 last_seen timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS analysis_runs (
 run_id text PRIMARY KEY, sha256 text NOT NULL REFERENCES samples(sha256),
 report jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS analysis_sha256_idx ON analysis_runs(sha256);
CREATE TABLE IF NOT EXISTS family_observations (
 sha256 text NOT NULL REFERENCES samples(sha256), family text NOT NULL,
 rule text NOT NULL, source text NOT NULL, confidence text NOT NULL,
 PRIMARY KEY (sha256, family, rule, source)
);
CREATE INDEX IF NOT EXISTS family_lookup_idx ON family_observations(family);
"""


def configuration():
    path = os.environ.get("DECOMPAI_DB_CONFIG")
    if path == "":
        return None
    file = Path(path) if path else CONFIG
    try:
        config = json.loads(file.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ValueError("Не удалось прочитать конфигурацию PostgreSQL.") from exc
    if not isinstance(config, dict):
        raise ValueError("Конфигурация PostgreSQL должна быть JSON-объектом.")
    return config


def connect(config=None, importing=False):
    params = dict(config if config is not None else configuration() or {})
    params.update(connect_timeout=3, row_factory=dict_row,
                  options="-c statement_timeout=" + ("0" if importing else "10000"))
    return psycopg.connect(**params)


def initialize(config):
    with connect(config, importing=True) as conn:
        from .ghidra_cache import SCHEMA as GHIDRA_CACHE_SCHEMA
        conn.execute(SCHEMA + GHIDRA_CACHE_SCHEMA)


def setup(config):
    from psycopg import sql
    admin = dict(config, dbname="postgres")
    with connect(admin, importing=True) as conn:
        conn.autocommit = True
        if not conn.execute("SELECT 1 FROM pg_database WHERE datname=%s", (config["dbname"],)).fetchone():
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(config["dbname"])))
    initialize(config)
    config_file = Path(os.environ.get("DECOMPAI_DB_CONFIG") or CONFIG)
    config_file.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive temporary file and atomic rename keep credentials private.
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", dir=config_file.parent, delete=False) as handle:
        json.dump(config, handle)
        temporary = Path(handle.name)
    temporary.replace(config_file)
    return config_file
