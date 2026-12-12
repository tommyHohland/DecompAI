"""Map observations about one sample to explicit, traceable threat hypotheses."""
from collections import defaultdict

CLASSES = {"worm": "червь", "trojan": "троян", "rootkit": "руткит",
           "encryptor": "шифровальщик", "ransomware": "вымогатель", "wiper": "вайпер",
           "backdoor": "бэкдор", "downloader": "загрузчик", "spyware": "стилер",
           "keylogger": "кейлоггер"}
CLASSES["dropper"] = "дроппер"
# Normalized observation API for the future collector. Sources identify sensors,
# record_id identifies the original event (reformatting one event adds no proof).
BEHAVIORS = {
    "process_access": "запись журнала доступа к процессу",
    "file_change": "событие изменения файла",
    "process_create": "событие создания процесса",
    "registry_change": "событие изменения реестра",
    "network_connection": "событие сетевой активности",
    "remote_copy_same_hash": "копирование того же образца на другую машину",
    "autonomous_remote_start": "самостоятельный запуск этой копии на целевой машине",
    "user_authorized_copy": "подтверждённое ручное распространение",
    "verified_declared_purpose": "проверенное заявленное назначение программы",
    "concealed_action_conflicts": "подтверждённое скрытое действие вопреки заявленному назначению",
    "documented_action": "действие предусмотрено подтверждённым назначением",
    "object_present": "независимое наблюдение существования объекта",
    "object_concealed": "наблюдение сокрытия того же объекта",
    "normal_visibility_filter": "подтверждена штатная фильтрация объекта",
}
# All facts must refer to the same sample and subject (copy, purpose or object).
BEHAVIOR_RULES = {
    "worm": ("remote_copy_same_hash", "autonomous_remote_start", "user_authorized_copy"),
    "trojan": ("verified_declared_purpose", "concealed_action_conflicts", "documented_action"),
    "rootkit": ("object_present", "object_concealed", "normal_visibility_filter"),
}


def add_evidence(report, source, fact, **fields):
    key = f"E-{len(report['evidence']) + 1:04}"
    report["evidence"].append(dict(id=key, source=source, fact=fact, **fields))
    return key


def add_finding(report, rule, kind, description, refs, **fields):
    fields.setdefault("version", "1")
    fields.setdefault("scope", "observations" if kind == "behavior" else "native-pe")
    fields.setdefault("source", "DecompAI, локальные правила v1")
    fields["strength"] = {"known_sample": "высокая", "behavior": "средняя",
                          "test": "учебная", "information": "информационная"}.get(kind, "низкая")
    key = f"F-{len(report['findings']) + 1:04}"
    report["findings"].append(dict(id=key, rule=rule, kind=kind, description=description,
                                   evidence_ids=list(dict.fromkeys(refs)), **fields))
    return key


def add_behavior_findings(report, observations):
    """Consume already verified, normalized observations scoped to this report."""
    groups = defaultdict(lambda: defaultdict(list))
    seen = set()
    for obs in observations:
        kind = obs["kind"]
        if kind not in BEHAVIORS or not report["sha256"] or obs["sha256"] != report["sha256"]:
            continue
        if not all(obs.get(k) for k in ("subject", "record_id", "source")):
            continue
        identity = (obs["source"], obs["record_id"])
        key = (identity, kind, obs["subject"])
        if key in seen:
            continue
        seen.add(key)
        ref = add_evidence(report, obs["source"], BEHAVIORS[kind], type="event",
                           subject=obs["subject"], record_id=obs["record_id"], behavior=kind,
                           mode=obs.get("mode", "unspecified"))
        groups[obs["subject"]][kind].append((identity, ref))
    for subject, facts in groups.items():
        for category, (left, right, veto) in BEHAVIOR_RULES.items():
            if veto in facts:
                continue
            pairs = ((a, b) for a in facts[left] for b in facts[right]
                     if a[0] != b[0] and (category != "rootkit" or a[0][0] != b[0][0]))
            pair = next(pairs, None)
            if pair:
                add_finding(report, "BEHAVIOR_" + category.upper(), "behavior",
                            BEHAVIORS[left] + " + " + BEHAVIORS[right],
                            [item[1] for item in pair], category=category, subject=subject)


def classify(report):
    groups = defaultdict(list)
    families = defaultdict(list)
    for finding in report["findings"]:
        if finding.get("category") in CLASSES:
            groups[finding["category"]].append(finding)
        family = finding.get("family")
        if family:
            families[family].append(finding)
    report["families"] = [
        dict(name=name, confidence="высокая" if any(
            f["kind"] == "known_sample" for f in findings) else "низкая",
             finding_ids=[f["id"] for f in findings])
        for name, findings in sorted(families.items())
    ]
    report["classes"] = []
    for category, findings in sorted(groups.items()):
        kinds = {f["kind"] for f in findings}
        if "known_sample" in kinds:
            confidence, basis = "высокая", "точная идентификация известного файла"
        elif "behavior" in kinds:
            confidence, basis = "средняя", "согласованные наблюдения одного объекта"
        else:
            confidence, basis = "низкая", "сочетание статических признаков возможностей программы"
        report["classes"].append(dict(category=category, name=CLASSES[category],
                                      confidence=confidence, basis=basis,
                                      finding_ids=[f["id"] for f in findings],
                                      indicators=list(dict.fromkeys(label for f in findings
                                          for label in f.get("capability_labels", [])))))


def decide(report):
    kinds = {f["kind"] for f in report["findings"]}
    if "known_sample" in kinds:
        rule = next(f["rule"] for f in report["findings"] if f["kind"] == "known_sample")
        return "найдены признаки угрозы", "static_complete", "Точное совпадение по правилу " + rule
    suspicious = bool(kinds & {"family_hint", "heuristic", "behavior"}) or any(
        item["points"] > 0 for item in report.get("heuristic", {}).get("contributions", [])
    )
    if report["input_status"] != "supported":
        verdict = "требует проверки" if suspicious else "недостаточно данных"
        return verdict, "stop", report["input_reason"]
    if suspicious:
        return "требует проверки", "needs_sandbox", "Есть признаки, требующие проверки в песочнице."
    if report["warnings"]:
        return "недостаточно данных", "needs_sandbox", "Покрытие статического анализа ограничено."
    return "признаков не обнаружено", "needs_sandbox", "Специфичных совпадений не найдено."
