"""One scheduled indicator refresh, or an hourly check inside a container."""
import argparse
import logging
import time
from datetime import datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path

import psycopg

from .. import database
from . import UpdateError, update


def last_deadline(now):
    """Use local wall time so that a DST change does not move the 04:00 run."""
    today = now.replace(hour=4, minute=0, second=0, microsecond=0)
    return today if now >= today else today - timedelta(days=1)


def run_once(log):
    try:
        config = database.configuration()
        if not config:
            raise UpdateError("Нет конфигурации PostgreSQL. Проверьте DECOMPAI_DB_CONFIG.")
        # Convert the deadline itself, not the current UTC offset, to local time.
        since = last_deadline(datetime.now()).astimezone()
        result = update(config, since=since)
    except UpdateError as exc:
        log.error("Обновление отменено. %s", exc)
        return 2
    except Exception as exc:
        # Database exceptions can include connection details and input rows.
        code = exc.sqlstate if isinstance(exc, psycopg.Error) else None
        log.error("Ошибка обновления %s%s", type(exc).__name__, " " + code if code else "")
        return 2
    if result["status"] == "current":
        log.info("Все источники уже обновлены за текущий период.")
    else:
        sources = result["sources"]
        log.info("Обновление завершено. YARA %s (%s), SHA-256 %d, CSCB %d.",
                 sources["yara"]["release"], sources["yara"]["status"],
                 sources["hashes"]["records"], sources["certificates"]["records"])
        if "warning" in sources["hashes"]:
            log.warning("%s", sources["hashes"]["warning"])
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loop", action="store_true", help="Проверять расписание каждый час")
    parser.add_argument("--log", type=Path, help="Путь к журналу с ротацией")
    args = parser.parse_args()
    handler = (RotatingFileHandler(args.log, maxBytes=1024 * 1024, backupCount=2, encoding="utf-8")
               if args.log else logging.StreamHandler())
    logging.basicConfig(level=logging.INFO, handlers=[handler],
                        format="%(asctime)s %(levelname)s %(message)s")
    while True:
        status = run_once(logging.getLogger("decompai.feeds"))
        if not args.loop:
            return status
        now = datetime.now()
        time.sleep(3600 - (now.minute * 60 + now.second))


if __name__ == "__main__":
    raise SystemExit(main())
