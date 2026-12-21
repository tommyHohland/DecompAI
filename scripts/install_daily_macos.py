"""Install or remove the current user's DecompAI launch agent."""
import argparse
import os
import plistlib
import subprocess
import sys
import tempfile
from pathlib import Path

LABEL = "local.decompai.feeds"
ROOT = Path(__file__).resolve().parents[1]
LIBRARY = Path.home() / "Library"
AGENT = LIBRARY / "LaunchAgents" / (LABEL + ".plist")
VENV = LIBRARY / "Application Support" / "DecompAI" / "feeds-venv"
LOG = LIBRARY / "Logs" / "DecompAI" / "feeds.log"


def unload(domain):
    service = domain + "/" + LABEL
    check = subprocess.run(["launchctl", "print", service], capture_output=True)
    if check.returncode == 0:
        subprocess.run(["launchctl", "bootout", service], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remove", action="store_true", help="Отключить расписание и удалить plist")
    args = parser.parse_args()
    if sys.platform != "darwin" or os.getuid() == 0:
        parser.error("Запустите в macOS от имени пользователя без sudo.")
    domain = f"gui/{os.getuid()}"
    if args.remove:
        unload(domain)
        AGENT.unlink(missing_ok=True)
        return
    os.umask(0o077)
    for folder in (LOG.parent, AGENT.parent, VENV.parent):
        folder.mkdir(parents=True, exist_ok=True)
    # launchd has no need for access to Desktop or the development checkout.
    subprocess.run([sys.executable, "-m", "venv", str(VENV)], check=True)
    python = str(VENV / "bin" / "python")
    subprocess.run([python, "-m", "pip", "install", "--upgrade", str(ROOT)], check=True)
    command = [python, "-I", "-m", "decompai.feeds.daily"]
    subprocess.run([*command, "--help"], check=True, stdout=subprocess.DEVNULL)
    job = {
        "Label": LABEL,
        "ProgramArguments": [*command, "--log", str(LOG)],
        "StartCalendarInterval": {"Hour": 4, "Minute": 0},
        "ProcessType": "Background",
        "Umask": 0o077,
    }
    with tempfile.NamedTemporaryFile(dir=AGENT.parent, delete=False) as pending:
        plistlib.dump(job, pending)
    unload(domain)
    Path(pending.name).replace(AGENT)
    subprocess.run(["launchctl", "bootstrap", domain, str(AGENT)], check=True)
    print(f"Расписание установлено. Журнал {LOG}")


if __name__ == "__main__":
    main()
