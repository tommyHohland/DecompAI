"""Transactional indicator update service for decompai db update."""
import argparse
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from ..database.feed_updates import (
    LOCK_ID, import_blocklist, import_detections, previous_update, publish_yara,
    rebuild_yara, record_update, update_transaction,
)
from .sources import (
    API, ASSET, CONFIG, MAX_DOWNLOAD, MAX_EXPANDED, RELEASE, SafeRedirect, UpdateError,
    bazaar, configuration, decode_json, download, extract_rules, fetch_yara,
)

SOURCES = ("yara", "hashes", "certificates")


def update(config, only=None, config_path=None, hours=168, force=False, *, since=None):
    selected = tuple(dict.fromkeys(only or SOURCES))
    if not set(selected).issubset(SOURCES) or not 1 <= hours <= 168:
        raise UpdateError("Укажите источники yara/hashes/certificates и --hours от 1 до 168.")
    key = configuration(config_path)
    if any(s in selected for s in ("hashes", "certificates")) and not key:
        raise UpdateError("Задайте malwarebazaar_api_key в feeds.json или DECOMPAI_BAZAAR_API_KEY.")
    result = {}
    with update_transaction(config, since=since, sources=selected) as conn, \
            tempfile.TemporaryDirectory(prefix="decompai-feeds-") as temp:
        if conn is None:
            return dict(status="current", sources={})
        root = Path(temp)
        for source in selected:
            previous = previous_update(conn, source)
            started = datetime.now(timezone.utc)
            if source == "yara":
                downloaded = root / "release"
                downloaded.mkdir()
                details = fetch_yara(downloaded)
                publish_yara(conn, downloaded, details, previous, force)
            elif source == "hashes":
                details = import_detections(conn, bazaar(key, "recent_detections", hours=hours))
                details.update(status="updated", hours=hours)
                if previous and (started - previous["updated_at"]).total_seconds() > hours * 3600:
                    details["warning"] = "Перерыв превышает окно API; пропущенный период требует полного импорта SHA-256."
                elif not previous:
                    details["warning"] = "Импортировано только окно recent_detections; для полной истории нужен full_sha256.txt."
            else:
                details = import_blocklist(conn, bazaar(key, "get_cscb"))
                details["status"] = "updated"
            record_update(conn, source, started, details)
            result[source] = details
    return dict(status="completed", sources=result)


def hours(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("ожидается целое число часов") from exc
    if not 1 <= number <= 168:
        raise argparse.ArgumentTypeError("окно должно быть от 1 до 168 часов")
    return number


def add_command(subparsers):
    parser = subparsers.add_parser("update", help="Обновить YARA Forge full и базы MalwareBazaar")
    parser.add_argument("--only", nargs="+", choices=SOURCES, help="Обновить только выбранные источники")
    parser.add_argument("--config", type=Path, help="JSON с malwarebazaar_api_key (по умолчанию ~/.config/decompai/feeds.json)")
    parser.add_argument("--hours", type=hours, metavar="1..168", default=168,
                        help="Окно recent_detections, по умолчанию 168 часов")
    parser.add_argument("--force", action="store_true", help="Перекомпилировать даже неизменившийся архив YARA")
