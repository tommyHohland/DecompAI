"""Explainable threat hypotheses from combinations of static capabilities.

No family names, hashes, YARA names or third-party type tags are consulted.
Imports and resolved calls describe capabilities, not execution or data flow.
"""
import re
from collections import defaultdict

from ..classifier import add_evidence, add_finding

VERSION = "2"
SOURCE = "DecompAI static threat rules v" + VERSION
NOTE = ("Типы — гипотезы по сочетаниям статических признаков, а не подтверждённое поведение. "
        "Связь аргументов API и выполнение не проверены; возможны легитимные применения. "
        "Отсутствие типа не подтверждает безопасность.")
MAX_EXAMPLES = 2  # Per capability, independent of repeated strings/imports.
KERNEL = {"kernel32.dll", "kernelbase.dll"}
ADVAPI = {"advapi32.dll"}
USER = {"user32.dll"}
WINSOCK = {"ws2_32.dll", "wsock32.dll"}

# Each entry is (human-readable capability, accepted DLLs, exact API names).
# DLL validation prevents similarly named exports in arbitrary libraries from
# impersonating Windows APIs. A/W suffixes are listed, not stripped blindly.
API_FEATURES = {
    "enumerate_files": ("обход файлов", KERNEL, {
        "FindFirstFileA", "FindFirstFileW", "FindFirstFileExA", "FindFirstFileExW"}),
    "read_files": ("чтение файлов", KERNEL, {"ReadFile", "ReadFileEx"}),
    "write_files": ("запись файлов", KERNEL, {"WriteFile", "WriteFileEx"}),
    "open_files": ("открытие файлов или устройств", KERNEL, {"CreateFileA", "CreateFileW"}),
    "seek_files": ("изменение позиции записи", KERNEL, {"SetFilePointer", "SetFilePointerEx"}),
    "encrypt": ("шифрование данных", ADVAPI | {"bcrypt.dll"}, {"CryptEncrypt", "BCryptEncrypt"}),
    "launch": ("запуск процессов", KERNEL | {"shell32.dll"}, {
        "CreateProcessA", "CreateProcessW", "WinExec", "ShellExecuteA", "ShellExecuteW",
        "ShellExecuteExA", "ShellExecuteExW"}),
    "pipes": ("каналы обмена с процессом", KERNEL, {"CreatePipe", "CreateNamedPipeA", "CreateNamedPipeW"}),
    "receive": ("приём сетевых данных", WINSOCK | {"wininet.dll", "winhttp.dll"}, {
        "recv", "recvfrom", "WSARecv", "WSARecvFrom", "InternetReadFile", "WinHttpReadData"}),
    "send": ("передача сетевых данных", WINSOCK | {"wininet.dll", "winhttp.dll"}, {
        "send", "sendto", "WSASend", "WSASendTo", "HttpSendRequestA", "HttpSendRequestW",
        "InternetWriteFile", "WinHttpSendRequest", "WinHttpWriteData"}),
    "connection": ("сетевое соединение или слушающий сокет", WINSOCK | {"wininet.dll", "winhttp.dll"}, {
        "connect", "WSAConnect", "listen", "InternetConnectA", "InternetConnectW", "WinHttpConnect"}),
    "download": ("загрузка в файл", {"urlmon.dll"}, {"URLDownloadToFileA", "URLDownloadToFileW"}),
    "own_path": ("получение пути модуля", KERNEL, {"GetModuleFileNameA", "GetModuleFileNameW"}),
    "copy": ("копирование файлов", KERNEL, {"CopyFileA", "CopyFileW", "CopyFileExA", "CopyFileExW", "CopyFile2"}),
    "shares": ("перечисление компьютеров или сетевых ресурсов", {"netapi32.dll", "mpr.dll"}, {
        "NetShareEnum", "NetServerEnum", "WNetEnumResourceA", "WNetEnumResourceW"}),
    "service_manager": ("доступ к диспетчеру служб", ADVAPI, {"OpenSCManagerA", "OpenSCManagerW"}),
    "create_service": ("создание службы", ADVAPI, {"CreateServiceA", "CreateServiceW"}),
    "start_service": ("запуск службы", ADVAPI, {"StartServiceA", "StartServiceW"}),
    "drives": ("перечисление дисков", KERNEL, {"GetLogicalDrives", "GetLogicalDriveStringsA", "GetLogicalDriveStringsW"}),
    "registry_write": ("запись в реестр", ADVAPI, {"RegSetValueExA", "RegSetValueExW", "RegSetKeyValueA", "RegSetKeyValueW"}),
    "remote_write": ("запись в память другого процесса", KERNEL | {"ntdll.dll"}, {"WriteProcessMemory", "NtWriteVirtualMemory"}),
    "remote_thread": ("создание потока в процессе", KERNEL | {"ntdll.dll"}, {
        "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread"}),
    "unprotect": ("расшифрование защищённых пользовательских данных", {"crypt32.dll"}, {"CryptUnprotectData"}),
    "keys": ("опрос состояния клавиатуры", USER, {"GetAsyncKeyState", "GetKeyState", "GetKeyboardState"}),
    "block_input": ("блокировка ввода", USER, {"BlockInput"}),
    "window_control": ("управление положением окна", USER, {"SetWindowPos"}),
    "allocate": ("выделение виртуальной памяти", KERNEL | {"ntdll.dll"}, {"VirtualAlloc", "VirtualAllocEx", "NtAllocateVirtualMemory"}),
    "protect": ("изменение защиты памяти", KERNEL | {"ntdll.dll"}, {"VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory"}),
    "resolve": ("динамическое разрешение API", KERNEL | {"ntdll.dll"}, {"GetProcAddress", "LdrGetProcedureAddress"}),
    "load_library": ("загрузка библиотек", KERNEL, {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"}),
    "thread": ("создание потока", KERNEL, {"CreateThread"}),
    "resources": ("чтение встроенных ресурсов", KERNEL, {"LoadResource"}),
    "process_read": ("чтение памяти процесса", KERNEL | {"ntdll.dll"}, {"ReadProcessMemory", "NtReadVirtualMemory"}),
    "process_open": ("открытие процесса", KERNEL, {"OpenProcess"}),
    "anti_debug": ("проверка отладчика", KERNEL, {"IsDebuggerPresent", "CheckRemoteDebuggerPresent"}),
}

# Content patterns describe actions/artifacts shared by unrelated families.
# No single string, URL, crypto import or family match is sufficient for a type.
STRING_FEATURES = {
    "recovery_damage": ("команда отключения восстановления", re.compile(
        r"\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows\b|"
        r"wmic(?:\.exe)?\s+shadowcopy\s+delete\b|"
        r"wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)\b|"
        r"bcdedit(?:\.exe)?\s+/set\s+\{[^}]{1,80}\}\s+recoveryenabled\s+no\b)", re.I)),
    "ransom_note": ("сообщение о блокировке данных с требованием оплаты", re.compile(
        r"(?:\b(?:files?|data|documents?|computer)\b[^\r\n]{0,80}\b(?:encrypted|locked|stolen)\b"
        r"[^\r\n]{0,240}\b(?:pay|payment|ransom|bitcoin|monero)\b|"
        r"\b(?:pay|payment|ransom)\b[^\r\n]{0,240}\b(?:decrypt|unlock|recover)\b"
        r"[^\r\n]{0,80}\b(?:files?|data|documents?|computer)\b)", re.I)),
    "shell": ("командная оболочка в строках", re.compile(r"\b(?:cmd\.exe|powershell(?:\.exe)?|pwsh(?:\.exe)?)\b", re.I)),
    "autorun_key": ("ключ автозапуска в строках", re.compile(
        r"Software\\(?:Wow6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?\b", re.I)),
    "admin_share": ("административный сетевой ресурс", re.compile(r"\\\\[^\\\s]{1,80}\\(?:ADMIN\$|[A-Z]\$)(?=\\|\s|$)", re.I)),
    "autorun_file": ("файл автозапуска носителя", re.compile(r"\bautorun\.inf\b", re.I)),
    "autorun_command": ("директива запуска с носителя", re.compile(r"\b(?:open|shellexecute)\s*=\s*[^\r\n]{1,120}\.exe\b", re.I)),
    "credential_store": ("путь к хранилищу учётных данных браузера", re.compile(
        r"(?:User Data\\[^\r\n]{0,100}\\(?:Login Data|Cookies)|"
        r"(?:Chrome|Edge|Chromium)\\User Data|\blogin\s+data\b)", re.I)),
    "raw_disk": ("путь к физическому диску", re.compile(r"\\\\\.\\PhysicalDrive[0-9]+\b", re.I)),
}

ENCRYPT_FILES = ("enumerate_files", "read_files", "write_files", "encrypt")
PERSIST = ("registry_write", "autorun_key")
BACKDOOR = ("connection", "receive", "send", "launch", "pipes", "shell")
STEAL = ("credential_store", "unprotect", "read_files", "connection", "send")
# Alternatives are OR; every capability within one alternative is mandatory.
RULES = {
    "encryptor": (ENCRYPT_FILES + ("ransom_note",),
                  ENCRYPT_FILES + ("recovery_damage", "launch")),
    "ransomware": (ENCRYPT_FILES + ("ransom_note",),
                   ("block_input", "window_control", "ransom_note"),
                   STEAL + ("ransom_note",)),
    "worm": (("own_path", "copy", "shares", "admin_share", "service_manager", "create_service", "start_service"),
             ("own_path", "copy", "drives", "write_files", "autorun_file", "autorun_command")),
    "backdoor": (BACKDOOR,),
    "downloader": (("download", "launch") + PERSIST,
                   ("download", "launch", "disguise"),
                   ("connection", "receive", "write_files", "launch") + PERSIST),
    "trojan": (("disguise", "remote_write", "remote_thread"),
               ("disguise", "download", "launch"),
               ("disguise",) + BACKDOOR, ("disguise",) + STEAL),
    "spyware": (STEAL,),
    "keylogger": (("keys", "write_files", "connection", "send") + PERSIST,),
    "wiper": (("raw_disk", "open_files", "write_files", "seek_files", "recovery_damage", "launch"),),
    "dropper": (("resources", "opaque_resource", "write_files", "launch", "resolve"),),
}
RULES["wiper"] += (("raw_disk_write", "write_files"),)

# Triage capabilities are useful even when there is too little information to
# assign a malware type. Each bucket contributes once, including deep analysis.
CAPABILITY_RULES = {
    "injection": ("Запись памяти и создание потока в другом процессе", 30, (("remote_write", "remote_thread"),)),
    "memory_loader": ("Подготовка памяти и динамическое разрешение API", 20,
                      (("allocate", "protect", "resolve"), ("executable_memory", "resolve"))),
    "api_staging": ("Выделение памяти, разрешение API и создание потока", 15, (("allocate", "resolve", "thread"),)),
    "process_inspection": ("Доступ к памяти другого процесса", 8, (("process_open", "process_read"),)),
    "raw_disk": ("Открытие физического диска и возможность записи", 35, (("raw_disk", "open_files", "write_files"),)),
    "resource_payload": ("Непрозрачный ресурс, запись файла и запуск", 20, (("resources", "opaque_resource", "write_files", "launch", "resolve"),)),
    "constructed_apis": ("Имена API восстанавливаются из констант кода", 15, (("constructed_apis", "resolve"),)),
    "anti_debug": ("Возможность проверки отладчика", 5, (("anti_debug",),)),
    "crypto_files": ("Обход, чтение, запись файлов и шифрование", 15, (ENCRYPT_FILES,)),
}
EXTRA_LABELS = {"raw_disk_write": "открытие физического диска с правом записи в коде",
                "executable_memory": "исполняемая защита выделенной памяти в коде",
                "opaque_resource": "нетекстовый ресурс с высокой энтропией",
                "constructed_apis": "имена API, собранные инструкциями"}


def inspect_strings(report, strings, complete=True, append=False):
    """Run inside the bounded worker, before display previews are truncated."""
    signals = list(report.get("threat_signals", [])) if append else []
    counts = defaultdict(int)
    for signal in signals:
        counts[signal["feature"]] += 1
    for row in strings:
        text = row["text"]
        scale = 2 if row["encoding"] == "UTF-16LE" else 1
        if row.get("length", 0) > len(text) * scale:
            complete = False
        for key, (label, pattern) in STRING_FEATURES.items():
            if counts[key] >= MAX_EXAMPLES:
                continue
            match = pattern.search(text)
            if match:
                counts[key] += 1
                constructed = row.get("constructed", False)
                signals.append(dict(feature=key, source="static.code.string" if constructed else "static.threat.string", type="data",
                                    fact=("Восстановлено из кода: " if constructed else "") + label + ": " + match.group()[:256],
                                    offset=row["offset"] if constructed else row["offset"] + match.start() * scale,
                                    length=len(match.group()) * scale, encoding=row["encoding"],
                                    **(dict(rva=row["rva"], text_offset=match.start(), constructed=True,
                                            instruction_rvas=row["instruction_rvas"]) if constructed else {})))
    report["threat_signals"] = signals
    report["stages"]["threat_strings"] = "completed" if complete else "partial"


def _api_name(value):
    return re.sub(r"@\d+$", "", value.rsplit("!", 1)[-1]).lstrip("_")


def _api_features(report):
    features = defaultdict(list)

    def collect(row, source, **coordinates):
        name = _api_name(row.get("name", ""))
        dll = row.get("dll", row.get("library", "")).casefold()
        for key, (label, libraries, names) in API_FEATURES.items():
            compatible = dll in libraries or (KERNEL <= libraries and dll.startswith("api-ms-win-core-"))
            if compatible and name in names and len(features[key]) < MAX_EXAMPLES:
                features[key].append(dict(source=source, type="instruction" if source == "ghidra" else "data",
                                          fact=label + ": " + dll + "!" + name, **coordinates))

    # Prefer code references when available; these still do not prove execution.
    deep = report.get("ghidra", {})
    if deep.get("status") in ("completed", "partial"):
        for function in deep.get("functions", []):
            for call in function.get("calls", []):
                if call.get("external"):
                    collect(call, "ghidra", rva=call.get("rva"), function_rva=function["rva"])
    for row in report.get("pe", {}).get("imports", []):
        collect(row, "pe.import", rva=row.get("iat_rva"), offset=row.get("offset"))
    # Names statically passed to GetProcAddress are candidates for the same
    # capability catalogue. Arbitrary strings/YARA names are not API calls.
    for call in report.get("code_features", {}).get("calls", []):
        if call["name"] != "GetProcAddress" or len(call["strings"]) < 2:
            continue
        name = call["strings"][1]
        for key, (label, _, names) in API_FEATURES.items():
            if name in names and len(features[key]) < MAX_EXAMPLES:
                features[key].append(dict(source="static.code", type="instruction",
                    fact=label + ": имя " + name + " передано GetProcAddress; результат вызова не наблюдался.",
                    rva=call["rva"], offset=call["offset"]))
    return features


def inspect(report):
    """Attach one explainable finding per matched type before classify()."""
    stages = report["stages"]
    status = "skipped" if report.get("input_status") != "supported" else (
        "completed" if all(stages.get(key) == "completed" for key in ("imports", "threat_strings"))
        and stages.get("code_features", "completed") == "completed"
        else "partial")
    stages["threat_classification"] = status
    report["threat_classification"] = dict(version=VERSION, method="static-capability-rules",
                                           status=status, note=NOTE)
    if status == "skipped":
        report["threat_classification"]["reason"] = "Классификация возможностей доступна для нативных PE x86/x64 EXE."
        return
    features = _api_features(report)
    labels = {key: value[0] for key, value in {**API_FEATURES, **STRING_FEATURES}.items()}
    labels.update(EXTRA_LABELS, disguise="маскировка имени исполняемого файла")
    for signal in report.get("threat_signals", []):
        if signal["feature"] in STRING_FEATURES:
            features[signal["feature"]].append({k: v for k, v in signal.items() if k != "feature"})
    for signal in report.get("code_features", {}).get("signals", []):
        features[signal["feature"]].append({k: v for k, v in signal.items() if k != "feature"})
    for resource in report.get("properties", {}).get("pe", {}).get("resources", []):
        if resource.get("opaque"):
            features["opaque_resource"].append(dict(source="pe.resource", type="data",
                fact=f"Ресурс {resource['type']}: {resource['size']} байт, энтропия {resource['entropy']}",
                rva=resource["rva"], offset=resource.get("offset")))
    api_names = set.union(*(spec[2] for spec in API_FEATURES.values()))
    for row in report.get("code_features", {}).get("strings", []):
        if row["text"] in api_names:
            features["constructed_apis"].append(dict(source="static.code.string", type="data",
                fact="Инструкции собирают имя API: " + row["text"], offset=row["offset"], rva=row["rva"]))
    evidence = {ev["id"]: ev for ev in report["evidence"]}
    for finding in report["findings"]:
        if finding.get("context_bucket") in ("disguise", "system_lookalike"):
            for ref in finding["evidence_ids"]:
                ev = evidence.get(ref, {})
                if ev.get("source") == "static.context":
                    features["disguise"].append(dict(existing_id=ref))
    refs_by_feature = {}
    def evidence_for(matched):
        refs = []
        for key in matched:
            if key not in refs_by_feature:
                refs_by_feature[key] = []
                for item in features[key][:MAX_EXAMPLES]:
                    ref = item.get("existing_id")
                    if not ref:
                        ref = add_evidence(report, **item,
                            asm_reason="Статический признак возможности; выполнение и связь аргументов не подтверждены.")
                    refs_by_feature[key].append(ref)
            refs.extend(refs_by_feature[key])
        return refs

    for key, (label, points, alternatives) in CAPABILITY_RULES.items():
        matched = next((keys for keys in alternatives if all(features[k] for k in keys)), None)
        if matched:
            add_finding(report, "STATIC_CAPABILITY_" + key.upper(), "heuristic",
                        label + ". " + "; ".join(labels[k] for k in matched) + ". Возможны легитимные применения.",
                        evidence_for(matched), source=SOURCE, version=VERSION, scope="static-capabilities",
                        capability_bucket=key, capabilities=list(matched), capability_points=points)
    for category, alternatives in RULES.items():
        matched = next((keys for keys in alternatives if all(features[key] for key in keys)), None)
        if not matched:
            continue
        refs = evidence_for(matched)
        add_finding(report, "STATIC_TYPE_" + category.upper(), "heuristic",
                    "Сочетание признаков: " + "; ".join(labels[key] for key in matched)
                    + ". Тип предположительный; выполнение не наблюдалось.", refs,
                    source=SOURCE, version=VERSION, scope="static-capabilities", category=category,
                    classification_method="static-capability-rules",
                    capabilities=list(matched), capability_labels=[labels[key] for key in matched])
    if not any(f.get("classification_method") == "static-capability-rules" for f in report["findings"]):
        report["threat_classification"]["reason"] = (
            "Обнаруженные возможности не дают достаточных оснований для конкретного типа угрозы."
            if any(f.get("capability_bucket") for f in report["findings"])
            else "Сочетаний признаков для определения типа угрозы не найдено.")
