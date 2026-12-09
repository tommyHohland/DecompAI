"""Build a deterministic, network-free Speakeasy configuration."""
from datetime import datetime, timezone
from typing import Any, Dict

from .backend import SandboxOptions


def _environment() -> Dict[str, str]:
    home = "C:\\Users\\user"
    temp = home + "\\AppData\\Local\\Temp"
    return {
        "allusersprofile": "C:\\ProgramData",
        "appdata": home + "\\AppData\\Roaming",
        "commonprogramfiles": "C:\\Program Files\\Common Files",
        "computername": "DESKTOP-4F2K9Q1",
        "comspec": "C:\\Windows\\system32\\cmd.exe",
        "homedrive": "C:",
        "homepath": "\\Users\\user",
        "localappdata": home + "\\AppData\\Local",
        "number_of_processors": "2",
        "os": "Windows_NT",
        "path": ("C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem;"
                 "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\"),
        "pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
        "programdata": "C:\\ProgramData",
        "programfiles": "C:\\Program Files",
        "public": "C:\\Users\\Public",
        "systemdrive": "C:",
        "systemroot": "C:\\Windows",
        "temp": temp,
        "tmp": temp,
        "username": "user",
        "userprofile": home,
        "windir": "C:\\Windows",
    }


def build_config(options: SandboxOptions, guest_name: str = "sample.exe") -> Dict[str, Any]:
    """Return a Speakeasy 2.x config.

    The configuration never enables native execution or a host mount.  The
    sample is loaded by the emulator from a temporary directory, and every
    network answer comes from the emulated DNS/HTTP/Winsock tables.
    """
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    guest_dir = "C:\\Users\\user\\Downloads"
    guest_path = guest_dir + "\\" + guest_name
    api_calls = int(options.api_calls)
    loop_calls = min(api_calls, 2000) if api_calls else 0
    memory = {
        "accesses": bool(options.deep),
        "strings": True,
        "final_contents": bool(options.deep),
        "dynamic_code_contents": {
            "enabled": bool(options.deep),
            "limit": 4 if options.deep else 1,
        },
        "freed_regions": False,
    }
    return {
        "config_version": "2.0",
        "emu_engine": "unicorn",
        "limits": {
            "per_run_time": float(options.timeout),
            "total_time": float(options.timeout),
            "api_calls": api_calls,
            "api_loop_calls": loop_calls,
            "instructions": 0,
        },
        "runs": {
            "children": bool(options.children),
            "exports": bool(options.exports),
        },
        "memory": memory,
        "code": {"coverage": bool(options.deep)},
        "apis": {"stubs": True},
        "modules": {"stubs": True},
        "exceptions": {"dispatch": True},
        "system": {
            "os_ver": {"name": "windows", "major": 10, "minor": 0, "build": 19045},
            "hostname": "DESKTOP-4F2K9Q1",
            "domain": "WORKGROUP",
            "start_time": started,
            "random_seed": 20261202,
        },
        "user": {"name": "user", "admin": False},
        "process": {
            "command_line": '"' + guest_path + '"',
            "current_dir": guest_dir,
            "env": _environment(),
        },
        "network": {
            "dns": {
                "names": {
                    "default": "203.0.113.10",
                    "localhost": "127.0.0.1",
                    "speakeasy_host": "127.0.0.1",
                },
            },
            "adapters": [{
                "name": "{00000000-0000-0000-0000-000000000000}",
                "description": "Intel(R) PRO/1000 MT Network Connection",
                "mac_address": "00-13-CE-12-34-56",
                "type": "ethernet",
                "ip_address": "192.0.2.10",
                "subnet_mask": "255.255.255.0",
                "dhcp_enabled": True,
            }],
        },
    }
