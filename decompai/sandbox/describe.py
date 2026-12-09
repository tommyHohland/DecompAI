"""Build readable Russian descriptions for normalized sandbox events.

The emulator reports mostly technical API calls.  This module keeps the raw
event intact and adds a bounded ``description`` field for the UI, the JSONL
journal and the text summary.  Descriptions are generated from the normalized
event, so they never require importing Speakeasy.
"""
from typing import Any, Callable, Dict, List, Optional

from .backend import as_int, clean_text

DESCRIPTION_LIMIT = 240

# Calls that are useful for understanding a sample but usually create a lot of
# noise in a timeline.  They remain available through the "all" filter.
LOW_VALUE_APIS = {
    "beginpaint", "charnext", "charprev", "createfont", "defwindowproc",
    "deleteobject", "dispatchmessage", "endpaint", "findresource",
    "formatmessage", "freeresource", "getcommandline", "getcurrentprocess",
    "getcurrentprocessid", "getcurrentthreadid", "getdiskfreespace",
    "getdrivetype", "getfileattributes", "getlasterror", "getmodulehandle",
    "getobject", "getstartupinfo", "getstockobject", "getsystemmetrics",
    "getsystemtime", "getsystemtimeasfiletime", "getwindowlong", "initcommoncontrols",
    "getkeystate", "getasynckeystate", "sleep", "ntdelayexecution",
    "gettickcount", "queryperformancecounter",
    "loadresource", "localalloc", "localfree", "lockresource", "lstrcmp",
    "lstrcpy", "lstrlen", "muldiv", "registerclassex", "selectobject",
    "setlasterror", "showwindow", "sizeofresource", "updatewindow",
    "adjustwindowrect", "wsprintf",
}

_REGISTRY_ROOTS = {
    0x80000000: "HKEY_CLASSES_ROOT",
    0x80000001: "HKEY_CURRENT_USER",
    0x80000002: "HKEY_LOCAL_MACHINE",
    0x80000003: "HKEY_USERS",
    0x80000005: "HKEY_CURRENT_CONFIG",
}


def _text(value: Any, limit: int = 256) -> str:
    return clean_text(value, limit)


def _details(event: Dict[str, Any]) -> Dict[str, Any]:
    details = event.get("details")
    return details if isinstance(details, dict) else {}


def _args(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    args = _details(event).get("args")
    return [item for item in args if isinstance(item, dict)] if isinstance(args, list) else []


def _arg(args: List[Dict[str, Any]], *names: str) -> Optional[Dict[str, Any]]:
    wanted = {name.lower() for name in names}
    for item in args:
        name = item.get("name")
        if isinstance(name, str) and name.lower() in wanted:
            return item
    return None


def _arg_text(args: List[Dict[str, Any]], *names: str) -> str:
    item = _arg(args, *names)
    if item is None:
        return ""
    display = item.get("display")
    if display is None:
        return ""
    text = _text(display, 256)
    if text in ("", "0x0") and item.get("type") in ("ptr", "handle") \
            and not item.get("value"):
        return ""
    return text


def _arg_int(args: List[Dict[str, Any]], *names: str) -> Optional[int]:
    item = _arg(args, *names)
    if item is None:
        return None
    value = as_int(item.get("value"))
    if value is None:
        value = as_int(item.get("display"))
    return value


def _return_value(event: Dict[str, Any]) -> Optional[int]:
    return as_int(_details(event).get("return_value"))


# Success rules for APIs that return a status instead of only data.  A missing
# return value keeps the neutral wording, so older reports stay readable.
_RESULT_RULES: Dict[str, str] = {
    "createfile": "handle",
    "createfile2": "handle",
    "writefile": "bool",
    "writefileex": "bool",
    "readfile": "bool",
    "readfileex": "bool",
    "closehandle": "bool",
    "deletefile": "bool",
    "copyfile": "bool",
    "copyfileex": "bool",
    "movefile": "bool",
    "movefileex": "bool",
    "createdirectory": "bool",
    "createdirectoryex": "bool",
    "removedirectory": "bool",
    "createprocess": "bool",
    "createprocessasuser": "bool",
    "createprocessinternal": "bool",
    "shellexecute": "shellexecute",
    "shellexecuteex": "bool",
    "winexec": "winexec",
    "loadlibrary": "handle",
    "loadlibraryex": "handle",
    "freelibrary": "bool",
    "getprocaddress": "address",
    "createthread": "handle",
    "openprocess": "handle",
    "virtualallocex": "address",
    "virtualalloc": "address",
    "writeprocessmemory": "bool",
    "createremotethread": "handle",
    "regcreatekey": "error",
    "regcreatekeyex": "error",
    "regopenkey": "error",
    "regopenkeyex": "error",
    "regsetvalueex": "error",
    "regqueryvalueex": "error",
    "regdeletekey": "error",
    "regdeletekeyex": "error",
    "regdeletevalue": "error",
    "regenumkey": "error",
    "regenumvalue": "error",
    "reglistsubkeys": "error",
    "gethostbyname": "address",
    "getaddrinfo": "error",
    "dnsquery": "error",
    "internetopenurl": "handle",
    "urldownloadtofile": "hresult",
    "internetopen": "handle",
    "httpopenrequest": "handle",
    "httpsendrequest": "bool",
    "winhttpopenrequest": "handle",
    "winhttpsendrequest": "bool",
    "winhttpconnect": "handle",
    "wsastartup": "error",
    "socket": "socket",
    "connect": "socket_error",
    "send": "socket_bytes",
    "recv": "socket_bytes",
    "createtoolhelp32snapshot": "handle",
    "process32first": "bool",
    "process32next": "bool",
    "findwindow": "handle",
    "getforegroundwindow": "handle",
    "messagebox": "bool",
    "createwindowex": "handle",
    "setwindowtext": "bool",
    "textout": "bool",
    "drawtext": "bool",
    "openscmanager": "handle",
    "createservice": "handle",
    "openservice": "handle",
    "startservice": "bool",
    "controlservice": "bool",
    "cryptacquirecontext": "bool",
    "cryptencrypt": "bool",
    "cryptdecrypt": "bool",
    "cryptcreatehash": "bool",
    "crypthashdata": "bool",
    "cryptderivekey": "bool",
    "setcurrentdirectory": "bool",
    "gettemppath": "length",
    "getwindowsdirectory": "length",
    "getsystemdirectory": "length",
    "getmodulefilename": "length",
    "getcommandline": "address",
    "getfileattributes": "file_attributes",
    "createevent": "handle",
    "setevent": "bool",
    "waitforsingleobject": "wait",
    "getmodulehandle": "handle",
    "findresource": "handle",
    "loadresource": "handle",
    "lockresource": "address",
    "freeresource": "bool",
    "getstockobject": "handle",
    "getobject": "bool",
    "createfont": "handle",
    "beginpaint": "handle",
    "endpaint": "bool",
    "translatemessage": "bool",
    "registerclassex": "bool",
    "adjustwindowrect": "bool",
    "updatewindow": "bool",
    "showwindow": "bool",
    "initcommoncontrols": "none",
}

# Failure wording is kept in Russian and mirrors the success labels above.  A
# handler only switches to it when the API returned a value covered by
# ``_RESULT_RULES``; reports without return values keep the neutral wording.
_FAILURE_TEXT: Dict[str, str] = {
    "createfile": "Не удалось открыть файл",
    "createfile2": "Не удалось открыть файл",
    "writefile": "Не удалось записать данные в файл",
    "writefileex": "Не удалось записать данные в файл",
    "readfile": "Не удалось прочитать данные из файла",
    "readfileex": "Не удалось прочитать данные из файла",
    "closehandle": "Не удалось закрыть handle",
    "deletefile": "Не удалось удалить файл",
    "copyfile": "Не удалось скопировать файл",
    "copyfileex": "Не удалось скопировать файл",
    "movefile": "Не удалось переместить файл",
    "movefileex": "Не удалось переместить файл",
    "createdirectory": "Не удалось создать папку",
    "createdirectoryex": "Не удалось создать папку",
    "removedirectory": "Не удалось удалить папку",
    "createprocess": "Не удалось запустить процесс",
    "createprocessasuser": "Не удалось запустить процесс",
    "createprocessinternal": "Не удалось запустить процесс",
    "shellexecute": "Не удалось открыть приложение",
    "shellexecuteex": "Не удалось открыть приложение",
    "winexec": "Не удалось запустить процесс",
    "loadlibrary": "Не удалось загрузить библиотеку",
    "loadlibraryex": "Не удалось загрузить библиотеку",
    "freelibrary": "Не удалось выгрузить библиотеку",
    "getprocaddress": "Не удалось получить адрес функции",
    "createthread": "Не удалось создать поток",
    "openprocess": "Не удалось открыть процесс",
    "virtualallocex": "Не удалось выделить память в процессе",
    "virtualalloc": "Не удалось выделить память",
    "writeprocessmemory": "Не удалось записать данные в память процесса",
    "createremotethread": "Не удалось создать поток в чужом процессе",
    "regcreatekey": "Не удалось создать раздел реестра",
    "regcreatekeyex": "Не удалось создать раздел реестра",
    "regopenkey": "Не удалось открыть раздел реестра",
    "regopenkeyex": "Не удалось открыть раздел реестра",
    "regsetvalueex": "Не удалось записать значение реестра",
    "regqueryvalueex": "Не удалось прочитать значение реестра",
    "regdeletekey": "Не удалось удалить раздел реестра",
    "regdeletekeyex": "Не удалось удалить раздел реестра",
    "regdeletevalue": "Не удалось удалить значение реестра",
    "regenumkey": "Не удалось прочитать список разделов реестра",
    "regenumvalue": "Не удалось прочитать список значений реестра",
    "reglistsubkeys": "Не удалось прочитать подразделы реестра",
    "gethostbyname": "Не удалось разрешить DNS-имя",
    "getaddrinfo": "Не удалось выполнить DNS-запрос",
    "dnsquery": "Не удалось выполнить DNS-запрос",
    "internetopenurl": "Не удалось открыть URL",
    "urldownloadtofile": "Не удалось скачать файл",
    "internetopen": "Не удалось открыть сеанс WinINet",
    "httpopenrequest": "Не удалось создать HTTP-запрос",
    "httpsendrequest": "Не удалось отправить HTTP-запрос",
    "winhttpopenrequest": "Не удалось создать HTTP-запрос",
    "winhttpsendrequest": "Не удалось отправить HTTP-запрос",
    "winhttpconnect": "Не удалось подключиться к серверу",
    "wsastartup": "Не удалось инициализировать сеть",
    "socket": "Не удалось создать сокет",
    "connect": "Не удалось подключиться к сети",
    "send": "Не удалось отправить данные через сокет",
    "recv": "Не удалось получить данные через сокет",
    "createtoolhelp32snapshot": "Не удалось создать снимок процессов",
    "process32first": "Не удалось перечислить процессы",
    "process32next": "Не удалось перечислить процессы",
    "findwindow": "Не удалось найти окно",
    "getforegroundwindow": "Не удалось получить активное окно",
    "messagebox": "Не удалось показать сообщение",
    "createwindowex": "Не удалось создать окно",
    "setwindowtext": "Не удалось изменить заголовок окна",
    "textout": "Не удалось нарисовать текст",
    "drawtext": "Не удалось нарисовать текст",
    "openscmanager": "Не удалось открыть менеджер служб",
    "createservice": "Не удалось создать службу",
    "openservice": "Не удалось открыть службу",
    "startservice": "Не удалось запустить службу",
    "controlservice": "Не удалось управлять службой",
    "cryptacquirecontext": "Не удалось инициализировать криптопровайдер",
    "cryptencrypt": "Не удалось зашифровать данные",
    "cryptdecrypt": "Не удалось расшифровать данные",
    "cryptcreatehash": "Не удалось создать хеш",
    "crypthashdata": "Не удалось добавить данные в хеш",
    "cryptderivekey": "Не удалось вывести ключ",
    "setcurrentdirectory": "Не удалось сменить текущую папку",
    "gettemppath": "Не удалось получить путь к временной папке",
    "getwindowsdirectory": "Не удалось получить папку Windows",
    "getsystemdirectory": "Не удалось получить системную папку",
    "getmodulefilename": "Не удалось получить путь к файлу",
    "getcommandline": "Не удалось получить командную строку",
    "getfileattributes": "Не удалось получить атрибуты файла",
    "createevent": "Не удалось создать событие синхронизации",
    "setevent": "Не удалось установить событие",
    "waitforsingleobject": "Не удалось дождаться объекта",
    "getmodulehandle": "Не удалось получить дескриптор модуля",
    "findresource": "Не удалось найти ресурс",
    "loadresource": "Не удалось загрузить ресурс",
    "lockresource": "Не удалось заблокировать ресурс",
    "freeresource": "Не удалось освободить ресурс",
    "getstockobject": "Не удалось получить стандартный объект GDI",
    "getobject": "Не удалось получить параметры объекта GDI",
    "createfont": "Не удалось создать шрифт",
    "beginpaint": "Не удалось начать отрисовку окна",
    "endpaint": "Не удалось закончить отрисовку окна",
    "registerclassex": "Не удалось зарегистрировать класс окна",
    "adjustwindowrect": "Не удалось скорректировать размер окна",
    "updatewindow": "Не удалось обновить окно",
    "showwindow": "Не удалось показать окно",
}


def _result_ok(rule: str, value: int) -> bool:
    if rule == "bool":
        return value != 0
    if rule == "handle":
        return value not in (0, -1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
    if rule == "error":
        return value == 0
    if rule == "address":
        return value != 0
    if rule == "shellexecute":
        return value > 32
    if rule == "winexec":
        return value > 31
    if rule == "socket":
        return value not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
    if rule == "socket_error":
        return value not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
    if rule == "socket_bytes":
        return value not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
    if rule == "hresult":
        return (value & 0xFFFFFFFF) < 0x80000000
    if rule == "file_attributes":
        return value not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
    if rule == "wait":
        return value not in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
    if rule == "length":
        return value != 0
    return True


def _result(event: Dict[str, Any], success: str, failure: str) -> str:
    """Choose the wording for the API result, if its return rule is known."""
    key = _api_key(_text(event.get("subject"), 256))
    rule = _RESULT_RULES.get(key) if key else None
    if rule is None:
        return success
    value = _return_value(event)
    if value is None:
        return success
    return success if _result_ok(rule, value) else failure


def _size_text(value: Any) -> str:
    number = as_int(value)
    if number is None:
        return ""
    if number < 1024:
        return "%d байт" % number
    if number < 1048576:
        return ("%.1f КиБ" % (number / 1024.0)).replace(".", ",")
    return ("%.1f МиБ" % (number / 1048576.0)).replace(".", ",")


def _join_path(root: str, child: str) -> str:
    if not root:
        return child
    if not child:
        return root
    return root.rstrip("\\/") + "\\" + child.lstrip("\\/")


def _registry_root(value: str) -> str:
    if not value:
        return ""
    upper = value.upper()
    if upper.startswith("HKEY_"):
        return value
    number = as_int(value)
    return _REGISTRY_ROOTS.get(number, value) if number is not None else value


def _registry_key(args: List[Dict[str, Any]]) -> str:
    root = _registry_root(_arg_text(args, "hKey", "hkey"))
    subkey = _arg_text(args, "lpSubKey", "lpsubkey")
    if not subkey:
        return root
    if root and not subkey.upper().startswith(root.upper()):
        return _join_path(root, subkey)
    return subkey


def _registry_value(args: List[Dict[str, Any]]) -> str:
    key = _registry_key(args)
    name = _arg_text(args, "lpValueName", "lpvaluename", "lpvalue")
    if key and name and not key.upper().endswith(("\\" + name).upper()):
        return _join_path(key, name)
    return key or name


def _file_verb(args: List[Dict[str, Any]], failed: bool = False) -> str:
    disposition = _arg_text(args, "dwCreationDisposition", "dwcreationdisposition").upper()
    if "CREATE_NEW" in disposition or "CREATE_ALWAYS" in disposition \
            or "OPEN_ALWAYS" in disposition:
        return "Не удалось создать файл" if failed else "Создал файл"
    if "TRUNCATE_EXISTING" in disposition:
        return "Не удалось перезаписать файл" if failed else "Перезаписал файл"
    return "Не удалось открыть файл" if failed else "Открыл файл"


def _file_flags(args: List[Dict[str, Any]]) -> str:
    parts: List[str] = []
    access = _arg_text(args, "dwDesiredAccess", "dwdesiredaccess")
    if access:
        if "GENERIC_WRITE" in access.upper():
            parts.append("запись")
        if "GENERIC_READ" in access.upper():
            parts.append("чтение")
    disposition = _arg_text(args, "dwCreationDisposition", "dwcreationdisposition")
    if disposition:
        parts.append(disposition)
    return ", ".join(parts)


def _handle_value(args: List[Dict[str, Any]], *names: str) -> Optional[int]:
    return _arg_int(args, *names)


def _handle_target(handle: Optional[int], handles: Dict[int, str]) -> str:
    return handles.get(handle, "") if handle is not None else ""


def _preview_args(event: Dict[str, Any]) -> str:
    parts = []
    for item in _args(event)[:2]:
        name = _text(item.get("name"), 64)
        display = _text(item.get("display"), 128)
        if name and display and display != "0x0":
            parts.append(name + "=" + display)
    return " (" + ", ".join(parts) + ")" if parts else ""


def _simple(label: str, *names: str) -> Callable[[List[Dict[str, Any]], Dict[str, Any], Dict[int, str]], str]:
    def handler(args: List[Dict[str, Any]], event: Dict[str, Any],
                handles: Dict[int, str]) -> str:
        value = _arg_text(args, *names)
        success = label + (": " + value if value else "")
        key = _api_key(_text(event.get("subject"), 256))
        failure_label = _FAILURE_TEXT.get(key) if key else None
        if not failure_label:
            return success
        failure = failure_label + (": " + value if value else "")
        return _result(event, success, failure)
    return handler


def _create_file(args: List[Dict[str, Any]], event: Dict[str, Any],
                 handles: Dict[int, str]) -> str:
    path = _arg_text(args, "lpFileName", "lpfilename")
    flags = _file_flags(args)
    suffix = (": " + path if path else "") + (" (" + flags + ")" if flags else "")
    return _result(event, _file_verb(args) + suffix, _file_verb(args, failed=True) + suffix)


def _write_file(args: List[Dict[str, Any]], event: Dict[str, Any],
                handles: Dict[int, str]) -> str:
    size = _size_text(_arg_int(args, "nNumberOfBytesToWrite", "nnumberofbytestowrite"))
    target = _handle_target(_handle_value(args, "hFile", "hfile"), handles)
    handle = "" if target else _arg_text(args, "hFile", "hfile")
    suffix = ""
    if target:
        suffix = " в файл: " + target
    elif handle:
        suffix = " (handle " + handle + ")"
    payload = " " + size if size else " данные"
    return _result(event, "Записал" + payload + suffix,
                   "Не удалось записать" + payload + suffix)


def _read_file(args: List[Dict[str, Any]], event: Dict[str, Any],
               handles: Dict[int, str]) -> str:
    size = _size_text(_arg_int(args, "nNumberOfBytesToRead", "nnumberofbytestoread"))
    target = _handle_target(_handle_value(args, "hFile", "hfile"), handles)
    handle = "" if target else _arg_text(args, "hFile", "hfile")
    suffix = ""
    if target:
        suffix = " из файла: " + target
    elif handle:
        suffix = " (handle " + handle + ")"
    payload = " " + size if size else " данные"
    return _result(event, "Прочитал" + payload + suffix,
                   "Не удалось прочитать" + payload + suffix)


def _close_file(args: List[Dict[str, Any]], event: Dict[str, Any],
                handles: Dict[int, str]) -> str:
    handle = _handle_value(args, "hObject", "hobject")
    target = _handle_target(handle, handles)
    if target:
        success = "Закрыл файл: " + target
        failure = "Не удалось закрыть файл: " + target
    else:
        display = _arg_text(args, "hObject", "hobject")
        success = "Закрыл handle" + (": " + display if display else "")
        failure = "Не удалось закрыть handle" + (": " + display if display else "")
    return _result(event, success, failure)


def _copy_file(args: List[Dict[str, Any]], event: Dict[str, Any],
               handles: Dict[int, str]) -> str:
    source = _arg_text(args, "lpExistingFileName", "lpexistingfilename")
    target = _arg_text(args, "lpNewFileName", "lpnewfilename")
    suffix = (": " + source + " → " + target if source and target
              else ": " + (source or target) if source or target else "")
    return _result(event, "Скопировал файл" + suffix,
                   "Не удалось скопировать файл" + suffix)


def _move_file(args: List[Dict[str, Any]], event: Dict[str, Any],
               handles: Dict[int, str]) -> str:
    source = _arg_text(args, "lpExistingFileName", "lpexistingfilename")
    target = _arg_text(args, "lpNewFileName", "lpnewfilename")
    suffix = (": " + source + " → " + target if source and target
              else ": " + (source or target) if source or target else "")
    return _result(event, "Переместил файл" + suffix,
                   "Не удалось переместить файл" + suffix)


def _create_process(args: List[Dict[str, Any]], event: Dict[str, Any],
                    handles: Dict[int, str]) -> str:
    command = _arg_text(args, "lpCommandLine", "lpcommandline",
                        "lpApplicationName", "lpapplicationname",
                        "lpCmdLine", "lpcmdline")
    suffix = ": " + command if command else ""
    return _result(event, "Запустил процесс" + suffix,
                   "Не удалось запустить процесс" + suffix)


def _shell_execute(args: List[Dict[str, Any]], event: Dict[str, Any],
                   handles: Dict[int, str]) -> str:
    target = _arg_text(args, "lpFile", "lpfile")
    parameters = _arg_text(args, "lpParameters", "lpparameters")
    suffix = (": " + target + " " + parameters if target and parameters
              else ": " + target if target else "")
    return _result(event, "Открыл приложение" + suffix,
                   "Не удалось открыть приложение" + suffix)


def _open_process(args: List[Dict[str, Any]], event: Dict[str, Any],
                  handles: Dict[int, str]) -> str:
    pid = _arg_int(args, "dwProcessId", "dwprocessid")
    suffix = " PID %d" % pid if pid is not None else ""
    return _result(event, "Открыл процесс" + suffix,
                   "Не удалось открыть процесс" + suffix)


def _virtual_alloc_ex(args: List[Dict[str, Any]], event: Dict[str, Any],
                      handles: Dict[int, str]) -> str:
    size = _size_text(_arg_int(args, "dwSize", "dwsize"))
    suffix = (" " + size if size else " память") + " в процессе"
    return _result(event, "Выделил" + suffix, "Не удалось выделить" + suffix)


def _write_process_memory(args: List[Dict[str, Any]], event: Dict[str, Any],
                          handles: Dict[int, str]) -> str:
    size = _size_text(_arg_int(args, "nSize", "nsize"))
    suffix = (" " + size if size else " данные") + " в память процесса"
    return _result(event, "Записал" + suffix, "Не удалось записать" + suffix)


def _reg_create(args: List[Dict[str, Any]], event: Dict[str, Any],
                handles: Dict[int, str]) -> str:
    key = _registry_key(args)
    suffix = ": " + key if key else ""
    return _result(event, "Создал раздел реестра" + suffix,
                   "Не удалось создать раздел реестра" + suffix)


def _reg_open(args: List[Dict[str, Any]], event: Dict[str, Any],
              handles: Dict[int, str]) -> str:
    key = _registry_key(args)
    suffix = ": " + key if key else ""
    return _result(event, "Открыл раздел реестра" + suffix,
                   "Не удалось открыть раздел реестра" + suffix)


def _reg_write(args: List[Dict[str, Any]], event: Dict[str, Any],
               handles: Dict[int, str]) -> str:
    key = _registry_value(args)
    suffix = ": " + key if key else ""
    return _result(event, "Записал значение реестра" + suffix,
                   "Не удалось записать значение реестра" + suffix)


def _reg_read(args: List[Dict[str, Any]], event: Dict[str, Any],
              handles: Dict[int, str]) -> str:
    key = _registry_value(args)
    suffix = ": " + key if key else ""
    return _result(event, "Прочитал значение реестра" + suffix,
                   "Не удалось прочитать значение реестра" + suffix)


def _reg_delete_key(args: List[Dict[str, Any]], event: Dict[str, Any],
                    handles: Dict[int, str]) -> str:
    key = _registry_key(args)
    suffix = ": " + key if key else ""
    return _result(event, "Удалил раздел реестра" + suffix,
                   "Не удалось удалить раздел реестра" + suffix)


def _reg_delete_value(args: List[Dict[str, Any]], event: Dict[str, Any],
                      handles: Dict[int, str]) -> str:
    key = _registry_value(args)
    suffix = ": " + key if key else ""
    return _result(event, "Удалил значение реестра" + suffix,
                   "Не удалось удалить значение реестра" + suffix)


def _dns(args: List[Dict[str, Any]], event: Dict[str, Any],
         handles: Dict[int, str]) -> str:
    query = _arg_text(args, "name", "pNodeName", "pszName", "lpHostName", "query") \
        or _text(event.get("subject"), 256)
    response = _text(_details(event).get("response"), 256)
    suffix = (": " + query if query else "") + (" → " + response if response else "")
    return _result(event, "Запросил DNS" + suffix,
                   "Не удалось разрешить DNS-имя" + suffix)


def _http(args: List[Dict[str, Any]], event: Dict[str, Any],
          handles: Dict[int, str]) -> str:
    details = _details(event)
    method = _text(details.get("method") or _arg_text(args, "lpszVerb", "pwszVerb"), 32)
    server = _text(details.get("server"), 200)
    port = details.get("port")
    path = _text(details.get("path") or _arg_text(args, "lpszObjectName", "pwszObjectName"), 240)
    if not method:
        method = _text(_arg_text(args, "lpszVerb", "pwszVerb"), 32)
    if not server:
        server = _text(_arg_text(args, "lpszServerName", "pwszServerName", "pswzServerName"), 200)
    if server and port:
        server += ":" + str(port)
    target = server + path if server and path else (server or path)
    text = "Отправил HTTP-запрос"
    if method:
        text += ": " + method
    if target:
        text += " " + target
    return _result(event, text, "Не удалось выполнить HTTP-запрос" + (": " + target if target else ""))


def _url(args: List[Dict[str, Any]], event: Dict[str, Any],
         handles: Dict[int, str]) -> str:
    value = _arg_text(args, "lpszUrl", "szURL", "url")
    suffix = ": " + value if value else ""
    return _result(event, "Открыл URL" + suffix, "Не удалось открыть URL" + suffix)


def _download(args: List[Dict[str, Any]], event: Dict[str, Any],
              handles: Dict[int, str]) -> str:
    target = _arg_text(args, "szURL", "url")
    destination = _arg_text(args, "szFileName", "filename")
    if target and destination:
        suffix = ": " + target + " → " + destination
    else:
        suffix = ": " + (target or destination) if target or destination else ""
    return _result(event, "Скачал файл" + suffix, "Не удалось скачать файл" + suffix)


def _sleep(args: List[Dict[str, Any]], event: Dict[str, Any],
           handles: Dict[int, str]) -> str:
    milliseconds = _arg_int(args, "dwMilliseconds", "dwmilliseconds")
    return "Приостановился" + (" на %d мс" % milliseconds if milliseconds is not None else "")


def _get_key_state(args: List[Dict[str, Any]], event: Dict[str, Any],
                   handles: Dict[int, str]) -> str:
    key = _arg_text(args, "nVirtKey", "nvirtkey", "vKey")
    return "Проверил состояние клавиши" + (": " + key if key else "")


def _message_box(args: List[Dict[str, Any]], event: Dict[str, Any],
                 handles: Dict[int, str]) -> str:
    text = _arg_text(args, "lpText", "lptext")
    caption = _arg_text(args, "lpCaption", "lpcaption")
    suffix = (": " + text if text else "") \
        + (" (" + caption + ")" if caption and caption != text else "")
    return _result(event, "Показал сообщение" + suffix,
                   "Не удалось показать сообщение" + suffix)


def _create_window(args: List[Dict[str, Any]], event: Dict[str, Any],
                   handles: Dict[int, str]) -> str:
    name = _arg_text(args, "lpWindowName", "lpwindowname")
    class_name = _arg_text(args, "lpClassName", "lpclassname")
    suffix = (": " + name if name else "") \
        + (" (класс " + class_name + ")" if class_name else "")
    return _result(event, "Создал окно" + suffix,
                   "Не удалось создать окно" + suffix)


def _window_text(args: List[Dict[str, Any]], event: Dict[str, Any],
                 handles: Dict[int, str]) -> str:
    text = _arg_text(args, "lpString", "lpstring")
    suffix = ": " + text if text else ""
    return _result(event, "Изменил заголовок окна" + suffix,
                   "Не удалось изменить заголовок окна" + suffix)


def _text_out(args: List[Dict[str, Any]], event: Dict[str, Any],
              handles: Dict[int, str]) -> str:
    text = _arg_text(args, "lpString", "lpstring")
    suffix = ": " + text if text else ""
    return _result(event, "Нарисовал текст" + suffix,
                   "Не удалось нарисовать текст" + suffix)


def _wait(args: List[Dict[str, Any]], event: Dict[str, Any],
          handles: Dict[int, str]) -> str:
    milliseconds = _arg_int(args, "dwMilliseconds", "dwmilliseconds")
    suffix = (" %d мс" % milliseconds) if milliseconds is not None else ""
    return _result(event, "Ожидал объект" + suffix,
                   "Не удалось дождаться объекта" + suffix)


def _exit_process(args: List[Dict[str, Any]], event: Dict[str, Any],
                  handles: Dict[int, str]) -> str:
    code = _arg_int(args, "uExitCode", "uexitcode")
    return "Завершил процесс" + (" с кодом %d" % code if code is not None else "")


def _create_service(args: List[Dict[str, Any]], event: Dict[str, Any],
                    handles: Dict[int, str]) -> str:
    name = _arg_text(args, "lpServiceName", "lpservicename")
    path = _arg_text(args, "lpBinaryPathName", "lpbinpathname")
    suffix = (": " + name if name else "") + (" (" + path + ")" if path else "")
    return _result(event, "Создал службу" + suffix,
                   "Не удалось создать службу" + suffix)


# Keys are lower-case API names without the trailing A/W.  A trailing A/W is
# stripped only when the resulting name has a handler, so APIs ending in a
# natural letter are not damaged.
_API_HANDLERS: Dict[str, Callable[[List[Dict[str, Any]], Dict[str, Any], Dict[int, str]], str]] = {
    "createfile": _create_file,
    "createfile2": _create_file,
    "writefile": _write_file,
    "writefileex": _write_file,
    "readfile": _read_file,
    "readfileex": _read_file,
    "closehandle": _close_file,
    "deletefile": _simple("Удалил файл", "lpFileName"),
    "copyfile": _copy_file,
    "copyfileex": _copy_file,
    "movefile": _move_file,
    "movefileex": _move_file,
    "createdirectory": _simple("Создал папку", "lpPathName"),
    "createdirectoryex": _simple("Создал папку", "lpNewDirectory", "lpPathName"),
    "removedirectory": _simple("Удалил папку", "lpPathName"),
    "createprocess": _create_process,
    "createprocessasuser": _create_process,
    "createprocessinternal": _create_process,
    "shellexecute": _shell_execute,
    "shellexecuteex": _shell_execute,
    "winexec": _simple("Запустил процесс", "lpCmdLine"),
    "loadlibrary": _simple("Загрузил библиотеку", "lpLibFileName"),
    "loadlibraryex": _simple("Загрузил библиотеку", "lpLibFileName"),
    "freelibrary": _simple("Выгрузил библиотеку"),
    "getprocaddress": _simple("Получил адрес функции", "lpProcName"),
    "createthread": _simple("Создал поток"),
    "openprocess": _open_process,
    "virtualallocex": _virtual_alloc_ex,
    "virtualalloc": _simple("Выделил память"),
    "writeprocessmemory": _write_process_memory,
    "createremotethread": _simple("Создал поток в чужом процессе"),
    "regcreatekey": _reg_create,
    "regcreatekeyex": _reg_create,
    "regopenkey": _reg_open,
    "regopenkeyex": _reg_open,
    "regsetvalueex": _reg_write,
    "regqueryvalueex": _reg_read,
    "regdeletekey": _reg_delete_key,
    "regdeletekeyex": _reg_delete_key,
    "regdeletevalue": _reg_delete_value,
    "regenumkey": _simple("Прочитал список разделов реестра", "lpSubKey"),
    "regenumvalue": _simple("Прочитал список значений реестра", "lpValueName"),
    "reglistsubkeys": _simple("Прочитал подразделы реестра"),
    "gethostbyname": _dns,
    "getaddrinfo": _dns,
    "dnsquery": _dns,
    "internetopenurl": _url,
    "urldownloadtofile": _download,
    "internetopen": _simple("Открыл сеанс WinINet", "lpszAgent"),
    "httpopenrequest": _http,
    "httpsendrequest": _http,
    "winhttpopenrequest": _http,
    "winhttpsendrequest": _http,
    "winhttpconnect": _simple("Подключился к серверу", "pswzServerName"),
    "wsastartup": _simple("Инициализировал сеть"),
    "socket": _simple("Создал сокет"),
    "connect": _simple("Подключился к сети"),
    "send": _simple("Отправил данные через сокет"),
    "recv": _simple("Получил данные через сокет"),
    "isdebuggerpresent": _simple("Проверил наличие отладчика"),
    "checkremotedebuggerpresent": _simple("Проверил удалённую отладку"),
    "ntqueryinformationprocess": _simple("Запросил сведения о процессе"),
    "sleep": _sleep,
    "ntdelayexecution": _simple("Приостановился"),
    "gettickcount": _simple("Прочитал системный таймер"),
    "queryperformancecounter": _simple("Прочитал высокоточный таймер"),
    "getcomputername": _simple("Получил имя компьютера"),
    "getusername": _simple("Получил имя пользователя"),
    "getsysteminfo": _simple("Получил сведения о системе"),
    "globalmemorystatusex": _simple("Получил сведения о памяти"),
    "getversionex": _simple("Получил версию Windows"),
    "createtoolhelp32snapshot": _simple("Создал снимок процессов"),
    "process32first": _simple("Перечислил процессы"),
    "process32next": _simple("Перечислил процессы"),
    "findwindow": _simple("Искал окно", "lpClassName", "lpWindowName"),
    "getforegroundwindow": _simple("Получил активное окно"),
    "getkeystate": _get_key_state,
    "getasynckeystate": _get_key_state,
    "messagebox": _message_box,
    "createwindowex": _create_window,
    "setwindowtext": _window_text,
    "sendmessage": _simple("Отправил сообщение окну"),
    "postmessage": _simple("Отправил сообщение окну"),
    "textout": _text_out,
    "drawtext": _text_out,
    "openscmanager": _simple("Открыл менеджер служб"),
    "createservice": _create_service,
    "openservice": _simple("Открыл службу", "lpServiceName"),
    "startservice": _simple("Запустил службу"),
    "controlservice": _simple("Управлял службой"),
    "cryptacquirecontext": _simple("Инициализировал криптопровайдер"),
    "cryptencrypt": _simple("Зашифровал данные"),
    "cryptdecrypt": _simple("Расшифровал данные"),
    "cryptcreatehash": _simple("Создал хеш"),
    "crypthashdata": _simple("Добавил данные в хеш"),
    "cryptderivekey": _simple("Вывел ключ"),
    "exitprocess": _exit_process,
    "terminateprocess": _exit_process,
    "setcurrentdirectory": _simple("Сменил текущую папку", "lpPathName"),
    "gettemppath": _simple("Получил путь к временной папке"),
    "getwindowsdirectory": _simple("Получил папку Windows"),
    "getsystemdirectory": _simple("Получил системную папку"),
    "getmodulefilename": _simple("Получил путь к файлу"),
    "getcommandline": _simple("Получил командную строку"),
    "getstartupinfo": _simple("Получил параметры запуска"),
    "getfileattributes": _simple("Получил атрибуты файла", "lpFileName"),
    "getdrivetype": _simple("Определил тип диска", "lpRootPathName"),
    "createevent": _simple("Создал событие синхронизации"),
    "setevent": _simple("Установил событие"),
    "waitforsingleobject": _wait,
    "getlasterror": _simple("Прочитал код последней ошибки"),
    "setlasterror": _simple("Установил код последней ошибки"),
    "formatmessage": _simple("Сформировал текст ошибки"),
    "lstrlen": _simple("Вычислил длину строки"),
    "lstrcpy": _simple("Скопировал строку"),
    "lstrcmp": _simple("Сравнил строки"),
    "wsprintf": _simple("Сформировал строку"),
    "charprev": _simple("Перешёл к предыдущему символу"),
    "muldiv": _simple("Выполнил арифметику"),
    "localalloc": _simple("Выделил локальную память", "uBytes"),
    "localfree": _simple("Освободил локальную память"),
    "getmodulehandle": _simple("Получил дескриптор модуля", "lpModuleName"),
    "findresource": _simple("Нашёл ресурс", "lpName"),
    "loadresource": _simple("Загрузил ресурс"),
    "lockresource": _simple("Заблокировал ресурс"),
    "freeresource": _simple("Освободил ресурс"),
    "sizeofresource": _simple("Получил размер ресурса"),
    "getsystemmetrics": _simple("Получил системную метрику", "nIndex"),
    "getstockobject": _simple("Получил стандартный объект GDI"),
    "selectobject": _simple("Выбрал объект GDI"),
    "getobject": _simple("Получил параметры объекта GDI"),
    "createfont": _simple("Создал шрифт"),
    "beginpaint": _simple("Начал отрисовку окна"),
    "endpaint": _simple("Закончил отрисовку окна"),
    "getmessage": _simple("Получил сообщение из очереди"),
    "dispatchmessage": _simple("Передал сообщение окну"),
    "translatemessage": _simple("Обработал сообщение клавиатуры"),
    "defwindowproc": _simple("Обработал сообщение по умолчанию"),
    "registerclassex": _simple("Зарегистрировал класс окна"),
    "adjustwindowrect": _simple("Скорректировал размер окна"),
    "updatewindow": _simple("Обновил окно"),
    "showwindow": _simple("Показал окно"),
    "initcommoncontrols": _simple("Инициализировал общие элементы управления"),
    "getwindowlong": _simple("Получил параметр окна"),
}


def _api_key(subject: str) -> Optional[str]:
    if not subject:
        return None
    name = subject.rsplit(".", 1)[-1].lower()
    if name in _API_HANDLERS:
        return name
    if len(name) > 1 and name[-1] in ("a", "w") and name[:-1] in _API_HANDLERS:
        return name[:-1]
    return None


def _api_description(event: Dict[str, Any], handles: Dict[int, str]) -> str:
    subject = _text(event.get("subject"), 256)
    key = _api_key(subject)
    if key is None:
        return "Вызвал " + (subject or "API") + _preview_args(event)
    text = _API_HANDLERS[key](_args(event), event, handles)
    return text or ("Вызвал " + (subject or "API"))


def describe_event(event: Dict[str, Any], handles: Optional[Dict[int, str]] = None) -> str:
    """Return one bounded Russian sentence for a normalized event."""
    if not isinstance(event, dict):
        return ""
    handles = handles or {}
    event_type = _text(event.get("type"), 32)
    action = _text(event.get("action"), 32)
    details = _details(event)
    subject = _text(event.get("subject"), 256)

    if event_type == "api":
        return _api_description(event, handles)

    if event_type == "file":
        path = _text(details.get("path") or subject, 240)
        if action == "directory_create":
            return "Создал папку" + (": " + path if path else "")
        if action == "directory_delete":
            return "Удалил папку" + (": " + path if path else "")
        if action == "create":
            flags = details.get("open_flags") or details.get("access_flags") or []
            flag_text = ", ".join(_text(item, 48) for item in flags if item)
            return "Создал файл" + (": " + path if path else "") \
                + (" (" + flag_text + ")" if flag_text else "")
        if action == "open":
            return "Открыл файл" + (": " + path if path else "")
        if action == "write":
            return "Записал файл" + (": " + path if path else "")
        if action == "read":
            return "Прочитал файл" + (": " + path if path else "")
        if action == "delete":
            return "Удалил файл" + (": " + path if path else "")
        if action == "drop":
            size = _size_text(details.get("size"))
            state = "сохранён" if details.get("stored") else "не сохранён"
            return "Извлёк файл" + (": " + path if path else "") \
                + (" (" + size + ", " + state + ")" if size else " (" + state + ")")
        return "Файловое событие" + (": " + path if path else "")

    if event_type == "process" and action == "create":
        command = _text(details.get("command_line") or details.get("path") or subject, 240)
        return "Запустил процесс" + (": " + command if command else "")

    if event_type == "registry":
        path = _text(details.get("path") or subject, 240)
        value_name = _text(details.get("value_name"), 128)
        target = _join_path(path, value_name) if path and value_name else (path or value_name)
        labels = {
            "create_key": "Создал раздел реестра",
            "open_key": "Открыл раздел реестра",
            "read_value": "Прочитал значение реестра",
            "write_value": "Записал значение реестра",
            "delete_key": "Удалил раздел реестра",
            "delete_value": "Удалил значение реестра",
            "list_subkeys": "Прочитал подразделы реестра",
        }
        return labels.get(action, "Обращение к реестру") + (": " + target if target else "")

    if event_type == "network":
        if action == "dns":
            query = _text(details.get("query") or subject, 240)
            response = _text(details.get("response"), 240)
            return "Запросил DNS" + (": " + query if query else "") \
                + (" → " + response if response else "")
        if action == "http":
            details_copy = dict(details)
            details_copy["server"] = details.get("server") or subject
            return _http([], {"details": details_copy, "subject": subject}, handles)
        server = _text(details.get("server") or subject, 240)
        proto = _text(details.get("proto"), 64)
        return "Сетевой обмен" + (": " + server if server else "") \
            + (" (" + proto + ")" if proto else "")

    if event_type == "module" and action == "load":
        name = _text(details.get("name") or details.get("path") or subject, 240)
        return "Загрузил модуль" + (": " + name if name else "")

    if event_type == "thread":
        if action == "inject":
            return "Внедрил поток в процесс"
        return "Создал поток" + (": " + subject if subject else "")

    if event_type == "memory":
        size = _size_text(details.get("size"))
        address = _text(details.get("address") or details.get("base"), 64)
        labels = {
            "alloc": "Выделил память",
            "write": "Записал данные в память",
            "read": "Прочитал данные из памяти",
            "protect": "Изменил защиту памяти",
            "free": "Освободил память",
        }
        text = labels.get(action, "Операция с памятью")
        if size:
            text += ": " + size
        if address:
            text += (" " if size else ": ") + address
        return text

    if event_type == "exception":
        return "Исключение" + (": " + subject if subject else "")

    if event_type == "error":
        message = _text(details.get("message") or details.get("type") or subject, 240)
        api = _text(details.get("api_name"), 128)
        limit = details.get("limit")
        text = "Ошибка API " + api if api else "Ошибка эмулятора"
        if message:
            text += ": " + message
        if limit is not None:
            text += " (лимит %s)" % limit
        return text

    return (event_type or "Событие") + (": " + subject if subject else "")


def is_notable(event: Dict[str, Any]) -> bool:
    """Whether an event belongs to the default, meaningful timeline."""
    if not isinstance(event, dict):
        return False
    if event.get("type") != "api":
        return True
    key = _api_key(_text(event.get("subject"), 256))
    return key is not None and key not in LOW_VALUE_APIS


def _observe_handles(event: Dict[str, Any], handles: Dict[int, str]) -> None:
    """Track file handles so WriteFile/ReadFile can name the target file."""
    event_type = event.get("type")
    action = event.get("action")
    details = _details(event)
    if event_type == "api":
        key = _api_key(_text(event.get("subject"), 256))
        if key in ("createfile", "createfile2"):
            path = _arg_text(_args(event), "lpFileName", "lpfilename")
            handle = as_int(details.get("return_value"))
            if path and handle not in (None, 0, 0xFFFFFFFF):
                handles[handle] = path
        elif key == "closehandle":
            handle = _handle_value(_args(event), "hObject", "hobject")
            if handle is not None:
                handles.pop(handle, None)
    elif event_type == "file" and action in ("create", "open"):
        path = _text(details.get("path"), 256)
        handle = as_int(details.get("handle"))
        if path and handle not in (None, 0, 0xFFFFFFFF):
            handles[handle] = path


def annotate_events(events: List[Dict[str, Any]]) -> None:
    """Add ``description`` and ``notable`` to every event in place."""
    handles: Dict[int, str] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        event["description"] = _text(describe_event(event, handles), DESCRIPTION_LIMIT).strip()
        event["notable"] = is_notable(event)
        _observe_handles(event, handles)
