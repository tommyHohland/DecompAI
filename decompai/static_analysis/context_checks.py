"""Passive filename and command-content checks inspired by Glassbox's triage approach.
Independent implementation; never executes or opens extracted content.
"""
import base64
import re
from ..classifier import add_evidence, add_finding

SOURCE = 'DecompAI context checks v1 (inspired by Glassbox)'
DOCUMENT = re.compile(r'\.(?:pdf|docx?|xlsx?|pptx?|txt|jpg|png|zip|rar)\s*\.(?:exe|scr|com|bat|cmd|js|vbs|hta)$', re.I)
ENCODED = re.compile(r'\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,160}?\s-(?:e|enc|encodedcommand)\s+([A-Za-z0-9+/=]{20,})', re.I)
TOOLS = re.compile(r'\b(?:mshta(?:\.exe)?[\s\"\x27]+(?:https?://|javascript:|vbscript:)|certutil(?:\.exe)?\s+[^\r\n]{0,100}-(?:urlcache|decode)\b|regsvr32(?:\.exe)?\s+[^\r\n]{0,100}/i:https?://)', re.I)


SYSTEM_EXES = ("svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "csrss.exe",
               "smss.exe", "spoolsv.exe", "rundll32.exe", "explorer.exe")

def resembles_system_name(name):
    name = name.casefold()
    if name in SYSTEM_EXES or not name.endswith(".exe"):
        return None
    for target in SYSTEM_EXES:
        if len(name) != len(target):
            continue
        differences = [i for i, char in enumerate(name) if char != target[i]]
        if len(differences) == 1:
            return target
        if len(differences) == 2:
            a, b = differences
            if b == a + 1 and name[a] == target[b] and name[b] == target[a]:
                return target
    return None


def finding(report, key, description, fact, **coordinates):
    ref = add_evidence(report, 'static.context', fact, type='data',
                       asm_reason='Статический признак; выполнение не наблюдалось.', **coordinates)
    add_finding(report, 'CONTEXT_' + key.upper(), 'heuristic', description, [ref],
                source=SOURCE, scope='static-content', context_bucket=key)


def inspect_strings(report, strings, complete=True):
    """Check analysis text in the worker and keep only bounded evidence."""
    report['stages']['context_strings'] = 'completed' if complete else 'partial'
    seen = set()
    for row in strings:
        text = row['text']
        scale = 2 if row['encoding'] == 'UTF-16LE' else 1
        if row.get('length', 0) > len(text) * scale:
            report['stages']['context_strings'] = 'partial'
        for key, pattern, description in (
            ('encoded_command', ENCODED, 'В строках файла есть PowerShell с закодированной командой.'),
            ('system_tool', TOOLS, 'В строках файла есть команда системного инструмента для загрузки или декодирования данных.'),
        ):
            match = pattern.search(text)
            if not match or key in seen:
                continue
            seen.add(key)
            offset = row['offset'] + match.start() * scale
            finding(report, key, description, match.group()[:512], offset=offset)
            if key == 'encoded_command':
                if match.end() == len(text) and row.get('length', 0) > len(text) * scale:
                    report.setdefault('context_notes', []).append('Команда выходит за пределы извлечённой строки.')
                    continue
                try:
                    decoded = base64.b64decode(match.group(1), validate=True).decode('utf-16le')
                    report.setdefault('decoded_commands', []).append(dict(
                        text=decoded[:2048].replace('\x00', r'\u0000'), source_offset=offset, executed=False))
                except (ValueError, UnicodeError):
                    report.setdefault('context_notes', []).append('Команда Base64 усечена или не является UTF-16LE.')
    report.setdefault('context_notes', []).append(
        'Команды проверяются только в извлечённых строках; документация и тестовые данные могут давать совпадения.')
    if report['stages']['context_strings'] == 'partial':
        report['context_notes'].append('Часть строк не проверена из-за лимитов извлечения; покрытие контекстных проверок неполное.')


def inspect(report):
    if report.get('input_status') == 'unread':
        report['stages']['context'] = 'skipped'
        return
    properties = report.get('properties', {})
    # New worker reports already contain content findings from the longer
    # analysis text. Do not rescan their display-only previews in the parent.
    if 'context_strings' not in report['stages']:
        inspect_strings(report, properties.get('strings', []), complete='strings' in properties)
    report['stages']['context'] = report['stages']['context_strings']
    name = report['filename']
    if DOCUMENT.search(name) or '\u202e' in name:
        finding(report, 'disguise', 'Имя файла может скрывать исполняемое расширение.', name)
    similar = resembles_system_name(name)
    if similar:
        finding(report, 'system_lookalike', 'Имя похоже на имя системной программы Windows.', name + ' → ' + similar)
