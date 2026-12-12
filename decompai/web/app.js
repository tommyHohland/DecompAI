"use strict";

const byId = id => document.getElementById(id);
const stageNames = [
  ["context", "Имя и команды в содержимом", "STATIC"],
  ["database_hash", "База SHA-256", "Индикаторы"],
  ["external_yara", "Загруженные правила", "YARA"],
  ["certificate_lookup", "Блок-лист сертификатов", "CSCB"],
  ["headers", "Структура файла", "PE"],
  ["imports", "Таблица импорта", "IAT"],
  ["strings", "Строки файла", "ASCII / UTF-16"],
  ["disassembly", "Дизассемблирование", "ASM"],
  ["code_features", "Константы и возможности кода", "STATIC"],
  ["threat_classification", "Определение типа угрозы", "STATIC"],
  ["ghidra", "Углублённый разбор", "Ghidra"],
  ["sandbox", "Песочница Speakeasy", "Эмуляция"],
];
const stateNames = {
  waiting: ["·", "Ожидание"], skipped: ["–", "Пропущено"],
  completed: ["✓", "Выполнено"], partial: ["~", "Частично"], failed: ["!", "Ошибка"],
  timeout: ["!", "Лимит времени"], limit: ["!", "Остановлено по лимиту"], unavailable: ["–", "Недоступно"],
};
let report = null;
let busy = false;
let selectedFile = null;
let deepMode = false;
let sandboxMode = false;
let reportMode = "quick";
let sandboxReady = false;
let sandboxEventsCache = {runId: null, events: []};
let engine = null;
let functionJob = null;
const functionErrors = new Map();

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function empty(text) { return element("p", text, "empty"); }
function formatSize(size) {
  if (size == null) return "—";
  if (size < 1024) return size + " Б";
  const mb = size >= 1048576;
  return (size / (mb ? 1048576 : 1024)).toLocaleString("ru-RU", { maximumFractionDigits: 2 }) + (mb ? " МиБ" : " КиБ");
}
function hex(value) { return value == null ? "—" : "0x" + value.toString(16).toUpperCase(); }
function capitalize(value) { return value.charAt(0).toUpperCase() + value.slice(1); }
function usePanel(id) {
  for (const tab of document.querySelectorAll(".tab")) {
    const active = id === tab.dataset.panel;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-pressed", String(active));
    byId(tab.dataset.panel).hidden = !active;
  }
}
for (const tab of document.querySelectorAll(".tab")) tab.onclick = () => usePanel(tab.dataset.panel);
for (const link of document.querySelectorAll('a[href="#stages"]')) link.onclick = () => usePanel("detection");

function nativePE() {
  return ["x86", "AMD64"].includes(report?.pe?.architecture);
}
function updateAnalyzeButton() {
  const sandbox = byId("sandbox-optin").checked && sandboxReady;
  byId("deep-label").textContent = sandbox ? "Полный анализ" : "Углублённый анализ";
  const button = byId("deep-analyze");
  button.disabled = busy || !report || !selectedFile || !engine?.available || !nativePE();
  button.title = !report ? "Сначала загрузите файл"
    : !nativePE() ? "Доступно для нативных x86/x64 PE"
    : sandbox ? "Ghidra + Speakeasy: эмулятор, не граница безопасности"
    : "Ghidra без запуска загруженной программы";
  const repeat = byId("reanalyze");
  const deepRepeat = reportMode === "deep";
  repeat.disabled = busy || !report || !selectedFile || (deepRepeat && (!engine?.available || !nativePE()));
  repeat.title = busy ? "Идёт анализ"
    : !report ? "Сначала загрузите файл"
    : !selectedFile ? "Файл больше не выбран в этой вкладке"
    : deepRepeat && !engine?.available ? "Ghidra недоступна для повторного анализа"
    : "Повторить анализ того же файла" + (deepRepeat ? " с Ghidra" : "");
  byId("sandbox-note").hidden = !sandbox;
}

function showStages() {
  const rows = stageNames.map(([key, label, code]) => {
    const status = report ? report.stages[key] || "skipped" : "waiting";
    const [icon, name] = stateNames[status] || ["!", status];
    const row = element("div", undefined, "stage");
    const title = element("span", label);
    title.append(element("code", code));
    const badge = element("span", undefined, "state " + status);
    badge.append(element("b", icon), name);
    row.append(title, badge);
    return row;
  });
  byId("stages").replaceChildren(...rows);
  byId("stage-summary").textContent = stageNames.length + " этапов";
}

function jumpToFinding(id) {
  usePanel("evidence");
  const node = byId("proof-" + id);
  node.open = true;
  node.querySelector("summary").focus();
  node.scrollIntoView({block: "center"});
}

function renderThreatTypes(parent, result) {
  parent.replaceChildren(element("h2", "Типы угроз", "panel-title"));
  if (!result) {
    parent.append(empty(busy ? "Определение типа угрозы…" : "Тип угрозы появится после проверки файла."));
    return;
  }
  const classes = result.classes || [];
  if (!classes.length) parent.append(empty("Тип угрозы не установлен."));
  for (const item of classes) {
    const card = element("div", undefined, "threat-type");
    card.append(element("strong", capitalize(item.name) + " · гипотеза"),
      element("span", "Уверенность: " + item.confidence, "tag"), element("p", item.basis));
    if (item.indicators?.length) card.append(element("p", "Признаки: " + item.indicators.join("; ") + "."));
    for (const id of item.finding_ids || []) {
      if (!(result.findings || []).some(f => f.id === id)) continue;
      const link = element("button", id + " · доказательства →", "proof-link");
      link.onclick = () => jumpToFinding(id);
      card.append(link);
    }
    parent.append(card);
  }
  const info = result.threat_classification;
  if (!info) parent.append(empty("Отчёт создан прежней версией. Для определения типа перезапустите сервер и выполните реанализ."));
  if (info?.status === "partial") parent.append(empty("Классификация частичная: часть импортов, строк или кода недоступна."));
  if (info?.reason) parent.append(empty(info.reason));
  if (info?.note) parent.append(empty(info.note));
}

function showDetection() {
  const sandbox = report?.sandbox;
  const sandboxStatus = sandbox?.status;
  const insufficient = sandbox?.data_status === "insufficient"
    || sandbox?.anti_analysis?.data_status === "insufficient";
  const suffix = sandboxStatus === "completed"
    ? insufficient ? " Недостаточно данных: песочница не наблюдала выполнение программы."
      : " Песочница Speakeasy выполнена."
    : sandboxStatus === "limit" ? " Песочница Speakeasy остановлена по лимиту; результаты частичные."
    : sandboxStatus === "unavailable" ? " Недостаточно данных: песочница Speakeasy недоступна."
    : sandboxStatus === "failed" ? (insufficient
      ? " Недостаточно данных: песочница не наблюдала выполнение программы."
      : " Песочница Speakeasy завершилась ошибкой.")
    : report?.route === "needs_sandbox" ? " Песочница не запускалась." : "";
  byId("notice").lastElementChild.textContent = report
    ? report.reason + suffix
    : busy ? "Идёт статический анализ файла на этом компьютере."
           : "Файл анализируется на этом компьютере без запуска программы.";
  const matches = byId("matches");
  matches.replaceChildren();
  if (report?.findings.length) {
    const list = element("div", undefined, "finding");
    for (const finding of report.findings) {
      const line = element("div", undefined, "finding-body");
      const button = element("button", finding.rule + " →", "proof-link");
      button.onclick = () => jumpToFinding(finding.id);
      if (finding.family) line.append(element("strong", finding.family + " "));
      line.append(button, element("span", finding.strength, "tag"), element("p", finding.description));
      list.append(line);
    }
    matches.append(list);
  }
  if (report?.database?.storage) {
    const text = report.database.storage === "saved"
      ? "Результат сохранён в истории анализа PostgreSQL."
      : "Сохранение результата в PostgreSQL не завершилось.";
    matches.append(element("p", text, "empty"));
    const registration = report.database.hash_registration;
    if (registration) {
      const messages = {
        added: "SHA-256 добавлен в базу индикаторов: локальная эвристика DecompAI.",
        present: "SHA-256 уже есть в базе индикаторов. Источник: " + registration.source + ".",
        below_threshold: "Порог автодобавления SHA-256 в индикаторы: " + registration.threshold + " баллов.",
        failed: "Не удалось сохранить SHA-256 в базе индикаторов.",
      };
      if (messages[registration.status]) matches.append(element("p", messages[registration.status], "empty"));
    }
  }
  showStages();
}

function detailList(parent, title, items) {
  if (!items.length) return;
  const group = element("details", undefined, "detail-group");
  const list = element("ul");
  for (const value of items) list.append(element("li", value));
  group.append(element("summary", title + " (" + items.length + ")"), list);
  parent.append(group);
}
function showDetails() {
  const body = byId("detail-content");
  body.replaceChildren();
  if (!report) return body.append(empty("После проверки здесь появятся метаданные и структура файла."));
  const properties = report.properties || {};
  const pe = properties.pe || report.pe;
  const values = [
    ["Имя", report.filename], ["SHA-256", report.sha256 || "Не вычислен"],
    ["SHA-1", properties.hashes?.sha1 || "—"], ["MD5", properties.hashes?.md5 || "—"],
    ["Тип содержимого", properties.content_type || "—"],
    ["Размер", formatSize(report.size)], ["Формат", [pe.architecture, pe.image_kind].filter(Boolean).join(" ") || "Не определён"],
    ["Покрытие", report.input_reason],
  ];
  if (pe.entry_rva != null) values.push(["Точка входа (RVA)", hex(pe.entry_rva)]);
  if (pe.subsystem) values.push(["Подсистема", pe.subsystem]);
  if (pe.timestamp_utc) values.push(["Метка времени PE", pe.timestamp_utc + " · " + pe.timestamp_note]);
  if (pe.export_count != null) values.push(["Количество экспортов", String(pe.export_count)]);
  if (pe.overlay) {
    const scope = pe.overlay.includes_certificate_table
      ? "область после секций, включая таблицу сертификатов" : "область после секций";
    values.push(["Overlay", hex(pe.overlay.offset) + " · " + formatSize(pe.overlay.size) + " · энтропия " + pe.overlay.entropy + " · " + scope]);
  }
  if (report.signature_check) {
    const labels = {verified: "Проверка пройдена", verification_failed: "Проверка не пройдена",
      unsigned: "Подпись отсутствует", unavailable: "Проверка недоступна",
      not_applicable: "Неприменимо", error: "Ошибка проверки"};
    values.push(["Подпись", (labels[report.signature_check.status] || report.signature_check.status) + " · " + report.signature_check.reason]);
  }
  const table = element("dl");
  for (const [label, value] of values) table.append(element("dt", label), element("dd", value));
  body.append(table);
  detailList(body, "Сертификаты в подписи", (report.certificates || []).map(c =>
    c.subject + " · " + c.issuer + " · SHA-256 " + c.sha256));

  detailList(body, "Секции PE", (pe.sections || []).map(s => s.name + " · " + s.rights + " · RVA " + hex(s.rva) + " · " + formatSize(s.raw_size) + " · virtual " + s.virtual_size + " · энтропия " + (s.entropy ?? "—")));
  detailList(body, "Импорты", (pe.imports || []).map(i => i.dll + "!" + (i.name || "#" + i.ordinal) + " · IAT " + hex(i.iat_rva)));
  detailList(body, "Экспорты", (pe.exports || []).map(e => (e.name || "#" + e.ordinal) + " · " + hex(e.rva) + (e.forwarder ? " → " + e.forwarder : "")));
  detailList(body, "Ресурсы", (pe.resources || []).map(r => r.type + " · " + r.name + " · язык " + r.language + " · " + formatSize(r.size)));
  detailList(body, "Потенциальные индикаторы", (properties.indicators || []).map(i => i.type + " · " + i.value + " · " + hex(i.offset)));
  if (properties.indicator_scope) body.append(empty(properties.indicator_scope));
  if (report.signature_check?.output) detailList(body, "Протокол проверки подписи", [report.signature_check.output]);
  detailList(body, "Декодированные команды (не выполнялись)", (report.decoded_commands || []).map(c => hex(c.source_offset) + " · " + c.text));
  detailList(body, "Ограничения контекстных проверок", report.context_notes || []);
  detailList(body, "Строки", (properties.strings || pe.strings || []).map(s =>
    hex(s.offset) + " · " + s.encoding + (s.truncated ? " · фрагмент" : "") + " · " + s.text));
  detailList(body, "Ограничения и предупреждения", [...report.warnings, ...report.limits, ...(pe.parser_warnings || [])]);
}

function showEvidence() {
  const list = byId("evidence-content");
  list.replaceChildren();
  if (!report) return list.append(empty("После проверки здесь появятся сработавшие правила и связанные с ними байты."));
  if (!report.findings.length) return list.append(empty("В отчёте нет находок. " + report.reason));
  const evidence = new Map(report.evidence.map(e => [e.id, e]));
  for (const finding of report.findings) {
    const card = element("details", undefined, "finding");
    card.id = "proof-" + finding.id;
    const title = element("summary", finding.id + " · " + finding.rule);
    title.append(element("span", finding.strength, "tag"));
    const body = element("div", undefined, "finding-body");
    body.append(element("p", finding.description));
    for (const ref of finding.evidence_ids) {
      const ev = evidence.get(ref);
      const proof = element("div", undefined, "proof");
      proof.append(element("b", ev.id + " · " + ev.source), element("p", ev.fact));
      const coord = [];
      if (ev.offset != null) coord.push("Смещение " + hex(ev.offset));
      if (ev.rva != null) coord.push("RVA " + hex(ev.rva));
      if (ev.section) coord.push("Секция " + ev.section);
      if (coord.length) proof.append(element("code", coord.join(" · ")));
      if (ev.asm_reason) proof.append(element("small", ev.asm_reason));
      for (const site of ev.asm_sites || []) {
        proof.append(element("small", site.explanation));
        const lines = site.lines.map(r => [r.rva === site.rva ? ">" : " ", r.section, hex(r.rva), hex(r.offset), r.bytes, r.asm].join("  "));
        proof.append(element("pre", lines.join("\n")));
      }
      body.append(proof);
    }
    card.append(title, body);
    list.append(card);
  }
}

function showHeuristic() {
  const rating = report?.heuristic;
  const levels = {low: "Низкий", elevated: "Повышенный", high: "Высокий", very_high: "Очень высокий", unavailable: "Недостаточно данных"};
  byId("heuristic-score").textContent = rating?.score ?? "—";
  byId("heuristic-meter").className = "heuristic-meter " + (rating?.level || "unavailable");
  byId("heuristic-level").textContent = rating ? levels[rating.level] || "" : "";
  const localMatch = (report?.findings || []).some(f => f.rule === "DATABASE_HEURISTIC_SHA256");
  const description = rating ? "Баллы подозрительных признаков, не вероятность заражения. Низкий балл не подтверждает безопасность." : (busy
    ? deepMode ? "Ghidra восстанавливает функции и связи вызовов. Лимит — 120 секунд." : "Собираем статические признаки файла…"
    : "Оценка подозрительных признаков появится после проверки файла.");
  byId("heuristic-description").textContent = description + (localMatch
    ? " SHA-256 совпал с ранее зарегистрированным локальной эвристикой: баллы за это не начисляются, файл требует проверки." : "");
  const coverage = rating?.coverage;
  byId("heuristic-coverage").textContent = coverage
    ? "Покрытие эвристики: " + coverage.completed + " из " + coverage.total + " проверок завершено. " + (coverage.status === "limited"
      ? "Покрытие ограничено." : "Проверки завершены; скрытый и упакованный код может остаться недоступным.") : "";
  const breakdown = byId("heuristic-breakdown");
  breakdown.replaceChildren();
  if (rating) {
    const details = element("details");
    details.append(element("summary", "Из чего складывается рейтинг · методика v" + rating.version));
    details.append(empty("Повторения в одной группе не суммируются. Для YARA учитывается наибольший вес. Сведения о процессах и путях Windows доступны только из журнала событий."));
    if (!rating.contributions.length) details.append(empty("Баллы по доступным проверкам не начислены. Это не заключение о безопасности файла."));
    for (const item of rating.contributions) {
      const row = element("div", undefined, "score-row");
      row.append(element("b", (item.points > 0 ? "+" : "") + item.points), element("span", item.label));
      const refs = element("div");
      for (const id of item.finding_ids) {
        const link = element("button", id + " →", "proof-link");
        link.onclick = () => jumpToFinding(id);
        refs.append(link);
      }
      for (const fact of item.facts) refs.append(element("small", fact));
      row.append(refs);
      details.append(row);
    }
    if (rating.score === 0 && rating.raw_score < 0) details.append(empty("Сумма " + rating.raw_score + " баллов. Нижняя граница шкалы — 0."));
    if (rating.raw_score > 100) details.append(empty("Сумма " + rating.raw_score + " баллов ограничена шкалой 100."));
    if (coverage.gaps.length) details.append(empty("Не завершены полностью: " + coverage.gaps.join(", ") + "."));
    detailList(details, "Ограничения оценки", coverage.constraints);
    breakdown.append(details);
  }
  byId("engine-status").textContent = busy && deepMode
    ? sandboxMode ? "Ghidra + Speakeasy · анализ…" : "Ghidra · анализируем код…"
    : engine?.available ? "Ghidra " + engine.version + " · до 120 с"
    : engine ? "Ghidra не настроена · см. README" : "Ghidra · проверяем доступность";
  updateAnalyzeButton();
}

function renderFunctionCode(parent, fn) {
  if (fn?.assembly?.length) {
    const listing = element("details", undefined, "detail-group");
    listing.append(element("summary", fn.assembly_truncated ? "ASM · первые " + fn.assembly.length + " инструкций" : "ASM"),
      element("pre", fn.assembly.map(line => hex(line.rva) + "  " + line.asm).join("\n")));
    parent.append(listing);
  }
  if (fn?.decompiled) {
    const code = element("details", undefined, "detail-group");
    code.append(element("summary", fn.decompiled_truncated ? "C-псевдокод · сокращён" : "C-псевдокод"), element("pre", fn.decompiled));
    parent.append(code);
  } else parent.append(empty(fn?.decompile_error || "C-псевдокод ещё не получен. Запросите декомпиляцию этой функции."));
}

function paintFunctionRequest(slot) {
  const rva = Number(slot.dataset.rva);
  const result = report?.ghidra?.function_details?.[rva];
  const fn = result?.functions?.[0] || report?.ghidra?.functions?.find(item => item.rva === rva);
  slot.replaceChildren();
  const button = element("button", functionJob === rva ? "Декомпилируем…" : result ? "Повторить декомпиляцию" : "Декомпилировать по RVA", "proof-link");
  button.disabled = busy || !selectedFile || !engine?.available;
  button.hidden = result?.status === "completed";
  button.onclick = () => decompileFunction(rva);
  slot.append(button);
  const status = element("p", functionJob === rva ? "Получаем ASM и C-псевдокод выбранной функции. До 120 секунд."
    : functionErrors.get(rva) || result?.reason || "");
  status.setAttribute("role", "status");
  slot.append(status);
  if (result) detailList(slot, "Ограничения декомпиляции", result.limits || []);
  if (result?.log_tail) detailList(slot, "Протокол Ghidra", [result.log_tail]);
  renderFunctionCode(slot, fn);
}

function mountFunctionRequest(parent, node) {
  if (node.kind === "api" || !Number.isInteger(node.rva)) return;
  const slot = element("div", undefined, "function-request");
  slot.dataset.rva = node.rva;
  parent.append(slot);
  paintFunctionRequest(slot);
}

function refreshFunctionRequests() {
  document.querySelectorAll(".function-request").forEach(paintFunctionRequest);
}

async function decompileFunction(rva) {
  if (busy || !report || !selectedFile) return;
  const original = report;
  busy = true;
  functionJob = rva;
  functionErrors.delete(rva);
  byId("browse").disabled = true;
  showHeuristic();
  refreshFunctionRequests();
  try {
    const response = await fetch("/api/decompile", {method: "POST", headers: {
      "Content-Type": "application/octet-stream", "X-Report-Id": original.run_id,
      "X-Function-RVA": hex(rva),
    }, body: selectedFile});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Не удалось получить код функции.");
    if (report === original) {
      original.ghidra.function_details ||= {};
      original.ghidra.function_details[rva] = result;
    }
  } catch (err) {
    functionErrors.set(rva, err instanceof TypeError ? "Связь с анализатором прервана. Повторите запрос." : err.message);
  } finally {
    busy = false;
    functionJob = null;
    byId("browse").disabled = false;
    showHeuristic();
    refreshFunctionRequests();
  }
}

function showGhidra() {
  const body = byId("ghidra-content");
  body.replaceChildren();
  const deep = report?.ghidra;
  if (!deep) return body.append(empty("Загрузите файл и выберите «Углублённый анализ». Здесь появится граф вызовов. Код выбранной функции можно получить по кнопке «Декомпилировать по RVA»."));
  body.append(element("p", deep.reason, "notice"));
  if (deep.cache?.status === "hit") body.append(empty("Результат Ghidra загружен из БД: " + deep.elapsed_seconds + " с. Повторный запуск Ghidra не потребовался."));
  if (deep.cache?.status === "saved") body.append(empty("Список функций и связи вызовов сохранены в БД для повторного анализа."));
  if (deep.cache?.status === "unavailable") body.append(empty("Кэш Ghidra в БД недоступен. Результат текущего анализа сохранён в отчёте."));
  if (deep.function_count != null) {
    body.append(empty("Всего функций с учётом внешних: " + deep.function_count + " · разобрано функций в файле: " + deep.exported_functions
      + " · разрешённых ссылок вызова: " + (deep.call_count ?? "—")
      + " · неразрешённых вызовов: " + deep.unresolved_calls));
    body.append(empty("ASM и C-псевдокод доступны по кнопке «Декомпилировать по RVA» в карточке функции. Ссылки вызовов не доказывают выполнение и значения аргументов."));
  }
  detailList(body, "Ограничения Ghidra", deep.limits || []);
  if (deep.log_tail) detailList(body, "Протокол ошибки Ghidra", [deep.log_tail]);
  const graphSlot = element("div");
  body.append(graphSlot);
  for (const fn of deep.functions || []) {
    const card = element("details", undefined, "finding");
    card.id = "ghidra-fn-" + fn.rva;
    card.append(element("summary", fn.name + " · RVA " + hex(fn.rva) + " · " + fn.calls.length + " ссылок вызовов"));
    const content = element("div", undefined, "finding-body");
    detailList(content, "Вызовы", fn.calls.map(c => hex(c.rva) + " → " + (c.library ? c.library + "!" : "") + c.name));
    mountFunctionRequest(content, fn);
    card.append(content);
    body.append(card);
  }
  if (["completed", "partial"].includes(deep.status)) renderCallGraph(graphSlot, deep, report.findings);
}

const SANDBOX_FILTERS = [
  ["notable", "Значимые действия"],
  ["all", "Все"],
  ["file", "Файлы"],
  ["registry", "Реестр"],
  ["process", "Процессы"],
  ["network", "Сеть"],
  ["api", "API"],
  ["error", "Ошибки"],
];
const SANDBOX_CATEGORIES = {
  api: "API", file: "Файл", registry: "Реестр", process: "Процесс",
  network: "Сеть", thread: "Поток", memory: "Память", module: "Модуль",
  exception: "Исключение", error: "Ошибка",
};
const LEGACY_LOW_VALUE_APIS = new Set([
  "beginpaint", "charnext", "charprev", "createfont", "defwindowproc", "deleteobject",
  "dispatchmessage", "endpaint", "findresource", "formatmessage", "freeresource",
  "getcommandline", "getcurrentprocess", "getcurrentprocessid", "getcurrentthreadid",
  "getdiskfreespace", "getdrivetype", "getfileattributes", "getlasterror",
  "getmodulehandle", "getobject", "getstartupinfo", "getstockobject", "getsystemmetrics",
  "getsystemtime", "getsystemtimeasfiletime", "getwindowlong", "initcommoncontrols",
  "loadresource", "localalloc", "localfree", "lockresource", "lstrcmp", "lstrcpy",
  "lstrlen", "muldiv", "registerclassex", "selectobject", "setlasterror", "showwindow",
  "sizeofresource", "updatewindow", "adjustwindowrect", "wsprintf",
  "getkeystate", "getasynckeystate", "sleep", "ntdelayexecution", "gettickcount",
  "queryperformancecounter",
]);

function sandboxCategory(event) {
  return SANDBOX_CATEGORIES[event.type] || event.type || "Событие";
}

function sandboxApiKey(event) {
  const name = String(event.subject || "").split(".").pop().toLowerCase();
  return name.length > 1 && (name.endsWith("a") || name.endsWith("w")) ? name.slice(0, -1) : name;
}

function sandboxNotable(event) {
  if (event.notable !== undefined) return event.notable !== false;
  if (event.type !== "api") return true;
  return !LEGACY_LOW_VALUE_APIS.has(sandboxApiKey(event));
}

function sandboxLegacyDescription(event) {
  const details = event.details || {};
  const subject = event.subject || "";
  const path = details.path || subject;
  const actions = {
    directory_create: ["Создал папку", path],
    directory_delete: ["Удалил папку", path],
    create: ["Создал файл", path],
    open: ["Открыл файл", path],
    write: ["Записал файл", path],
    read: ["Прочитал файл", path],
    delete: ["Удалил файл", path],
    drop: ["Извлёк файл", path],
  };
  if (event.type === "file" && actions[event.action]) {
    const [verb, target] = actions[event.action];
    return verb + (target ? ": " + target : "");
  }
  if (event.type === "process" && event.action === "create") {
    return "Запустил процесс" + (details.command_line || path ? ": " + (details.command_line || path) : "");
  }
  if (event.type === "registry") {
    const labels = {
      create_key: "Создал раздел реестра", open_key: "Открыл раздел реестра",
      read_value: "Прочитал значение реестра", write_value: "Записал значение реестра",
      delete_key: "Удалил раздел реестра", delete_value: "Удалил значение реестра",
      list_subkeys: "Прочитал подразделы реестра",
    };
    const target = [path, details.value_name].filter(Boolean).join("\\");
    return (labels[event.action] || "Обращение к реестру") + (target ? ": " + target : "");
  }
  if (event.type === "network") {
    if (event.action === "dns") {
      return "Запросил DNS" + (details.query || path ? ": " + (details.query || path) : "")
        + (details.response ? " → " + details.response : "");
    }
    return "Сетевое обращение" + (subject ? ": " + subject : "");
  }
  if (event.type === "module") return "Загрузил модуль" + (subject ? ": " + subject : "");
  if (event.type === "thread") return event.action === "inject" ? "Внедрил поток в процесс" : "Создал поток";
  if (event.type === "memory") {
    const labels = {alloc: "Выделил память", write: "Записал данные в память", read: "Прочитал данные из памяти",
      protect: "Изменил защиту памяти", free: "Освободил память"};
    const size = details.size != null ? details.size + " байт" : "";
    return (labels[event.action] || "Операция с памятью") + (size ? ": " + size : "");
  }
  if (event.type === "error") {
    return "Ошибка" + (details.message ? ": " + details.message : subject ? ": " + subject : "");
  }
  if (event.type === "api") {
    const args = Array.isArray(details.args)
      ? details.args.slice(0, 2).map(a => (a.name || "arg") + "=" + (a.display ?? a.value ?? "?")).join(", ")
      : "";
    return "Вызвал " + (subject || "API") + (args ? " (" + args + ")" : "");
  }
  return [event.type || "Событие", event.action, subject].filter(Boolean).join(": ");
}

function sandboxDescription(event) {
  if (typeof event.description === "string" && event.description.trim()) return event.description;
  return sandboxLegacyDescription(event);
}

function sandboxLimitText(limit) {
  const names = {
    api_call_limit: "лимит API-вызовов",
    api_loop_limit: "лимит повторных API-вызовов",
    instruction_limit: "лимит инструкций",
    per_run_time_limit: "лимит времени запуска",
    total_time_limit: "общий лимит времени",
    memory_limit: "лимит памяти",
    parent_timeout: "тайм-аут эмуляции",
    parent_memory_limit: "лимит памяти процесса",
  };
  let text = names[limit.type] || limit.type || "лимит";
  if (limit.limit != null) text += " · значение " + limit.limit;
  if (limit.api) text += " · последний API " + limit.api;
  return text;
}

function sandboxCanonicalAction(text) {
  let value = String(text || "").trim();
  value = value.split(" → ")[0].trim();
  value = value.replace(/\s+\((?:[^()]*?(?:CREATE_|GENERIC_|OPEN_|TRUNCATE_|запись|чтение)[^()]*)\)\s*$/, "").trim();
  return value;
}

function sandboxDetailsText(event) {
  const details = event.details || {};
  const parts = [];
  if (event.type === "api" && Array.isArray(details.args) && details.args.length) {
    parts.push(details.args.map(a => (a.name || "arg") + "=" + (a.display ?? a.value ?? "?")).join(", "));
  } else {
    for (const key of ["path", "command_line", "value_name", "query", "response", "server",
      "method", "proto", "open_flags", "access_flags", "size", "sha256", "stored_name",
      "message", "api_name", "limit"]) {
      const value = details[key];
      if (value == null || value === "") continue;
      parts.push(key + "=" + (Array.isArray(value) ? value.join(", ") : String(value)));
    }
  }
  if (details.return_value != null) parts.push("return=" + details.return_value);
  if (!parts.length && Object.keys(details).length) parts.push(JSON.stringify(details));
  return parts.join(" · ").slice(0, 300);
}

function sandboxKeyActions(events) {
  const selected = new Map();
  const order = [];
  for (const event of events) {
    let key = false;
    if (["file", "registry", "process", "network", "error"].includes(event.type)) key = true;
    else if (event.type === "thread" && event.action === "inject") key = true;
    else if (event.type === "api" && event.notable !== false) {
      key = /^(Запустил процесс|Открыл приложение|Создал службу|Проверил наличие отладчика|Открыл URL|Запросил DNS|Зашифровал|Расшифровал|Внедрил поток|Создал поток в чужом процессе)/.test(sandboxDescription(event));
    }
    if (!key) continue;
    const action = sandboxCanonicalAction(sandboxDescription(event));
    if (!action) continue;
    if (!selected.has(action)) {
      selected.set(action, event);
      order.push(action);
    } else if (selected.get(action).type === "api" && event.type !== "api") {
      selected.set(action, event);
    }
  }
  return order.slice(0, 12).map(action => selected.get(action));
}

function sandboxEventCalls(event) {
  const calls = event && event.details ? event.details.calls : null;
  const value = typeof calls === "number" ? calls : Number(calls);
  return Number.isFinite(value) && value > 0 ? value : 1;
}

function sandboxGroupCalls(events) {
  return events.reduce((total, event) => total + sandboxEventCalls(event), 0);
}

function renderSandboxEvents(events, slot) {
  slot.replaceChildren();
  if (!events.length) return slot.append(empty("Событий в журнале нет."));
  const counters = new Map();
  for (const event of events) {
    if (event.type === "api") {
      counters.set(event.subject, (counters.get(event.subject) || 0) + sandboxEventCalls(event));
    }
  }
  const top = [...counters.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
  if (top.length) detailList(slot, "Частые API", top.map(([name, count]) => name + " · " + count));

  const keyActions = sandboxKeyActions(events);
  if (keyActions.length) {
    const block = element("div", undefined, "key-actions");
    block.append(element("h3", "Ключевые действия"));
    const list = element("ol");
    for (const event of keyActions) {
      const item = element("li");
      item.append(element("span", "#" + (event.seq ?? "—"), "event-seq"), element("span", sandboxDescription(event)));
      list.append(item);
    }
    block.append(list);
    slot.append(block);
  }

  const structured = new Set(events.filter(event => event.type !== "api")
    .map(event => sandboxCanonicalAction(sandboxDescription(event))).filter(Boolean));
  const isDerivedApi = event => event.type === "api"
    && structured.has(sandboxCanonicalAction(sandboxDescription(event)));

  let filter = "notable";
  const toolbar = element("div", undefined, "event-toolbar");
  const buttons = new Map();
  for (const [value, label] of SANDBOX_FILTERS) {
    const button = element("button", label, "event-filter");
    button.type = "button";
    button.dataset.filter = value;
    button.onclick = () => { filter = value; paint(); };
    buttons.set(value, button);
    toolbar.append(button);
  }
  const count = element("span", "", "event-count");
  toolbar.append(count);
  slot.append(toolbar);
  const tableSlot = element("div");
  slot.append(tableSlot);

  function matches(event) {
    if (filter === "all") return true;
    if (filter === "notable") return sandboxNotable(event) && !isDerivedApi(event);
    if (filter === "api") return event.type === "api";
    if (filter === "error") return event.type === "error";
    return event.type === filter;
  }

  function paint() {
    for (const [value, button] of buttons) button.setAttribute("aria-pressed", String(value === filter));
    const filtered = events.filter(matches);
    count.textContent = "Событий: " + filtered.length + " из " + events.length;
    tableSlot.replaceChildren();
    if (!filtered.length) {
      tableSlot.append(empty("В этом фильтре событий нет."));
      return;
    }
    const groups = [];
    for (const event of filtered) {
      const text = sandboxDescription(event);
      const key = [event.type, event.action, event.type === "api" ? event.subject || "" : "", text].join("|");
      const last = groups[groups.length - 1];
      if (last && last.key === key) {
        last.events.push(event);
        last.last = event;
      } else {
        groups.push({key, events: [event], first: event, last: event});
      }
    }
    const shown = groups.slice(0, 800);
    const scroll = element("div", undefined, "event-scroll");
    const table = element("table", undefined, "event-table");
    const head = element("tr");
    for (const title of ["#", "Что произошло", "Категория", "API / тип", "Детали"]) head.append(element("th", title));
    const thead = element("thead");
    thead.append(head);
    table.append(thead);
    const rows = element("tbody");
    for (const group of shown) {
      const event = group.first;
      const description = element("td", undefined, "event-description");
      description.append(element("span", sandboxDescription(event)));
      const repeats = sandboxGroupCalls(group.events);
      if (repeats > 1) description.append(element("span", "× " + repeats, "event-repeat"));
      const category = sandboxCategory(event);
      const categoryCell = element("td");
      categoryCell.append(element("span", category, "event-category cat-" + (event.type || "other")));
      const api = event.type === "api" ? event.subject
        : event.type === "error" ? ((event.details || {}).api_name || "error")
        : [event.type, event.action].filter(Boolean).join(".");
      const row = element("tr");
      row.append(element("td", String(event.seq ?? "—"), "event-seq"), description, categoryCell,
        element("td", api || "—", "event-api"), element("td", sandboxDetailsText(event)));
      rows.append(row);
    }
    table.append(rows);
    scroll.append(table);
    tableSlot.append(scroll);
    if (groups.length > shown.length) {
      tableSlot.append(empty("Показаны первые " + shown.length + " строк из " + groups.length
        + ". Полный журнал — в events.jsonl."));
    }
  }
  paint();
}

async function loadSandboxEvents(runId, slot) {
  if (sandboxEventsCache.runId !== runId) {
    slot.append(empty("Загружаем журнал событий…"));
    try {
      const response = await fetch("/sandbox/" + runId + "/events.jsonl");
      if (!response.ok) throw new Error("Не удалось загрузить журнал событий.");
      const text = await response.text();
      const events = [];
      for (const line of text.split("\n")) {
        if (!line.trim()) continue;
        try { events.push(JSON.parse(line)); } catch { /* Ignore a truncated final line. */ }
      }
      sandboxEventsCache = {runId, events};
    } catch (error) {
      slot.replaceChildren(empty(error.message || "Журнал событий недоступен."));
      return;
    }
  }
  if (report?.sandbox?.run_id === runId) renderSandboxEvents(sandboxEventsCache.events, slot);
}

function showSandbox() {
  const body = byId("sandbox-content");
  body.replaceChildren();
  const sandbox = report?.sandbox;
  if (!report) return body.append(empty("Загрузите файл и выберите «Полный анализ» с включённой песочницей."));
  if (!sandbox) return body.append(empty("Песочница не запускалась."));
  body.append(element("p", sandbox.reason || "", "notice"));
  if (sandbox.status === "skipped" || sandbox.run_id == null) return;
  const [icon, label] = stateNames[sandbox.status] || ["!", sandbox.status || "неизвестно"];
  const backend = sandbox.backend || {};
  const counts = sandbox.counts || {};
  const anti = sandbox.anti_analysis || {};
  const antiText = anti.data_status === "insufficient"
    ? "Недостаточно данных"
    : anti.suspected ? "возможно · уверенность " + (anti.confidence || "low") : "не обнаружено";
  const values = [
    ["Статус", icon + " " + label],
    ["Backend", backend.name ? backend.name + " " + (backend.version || "") + " · " + (backend.mode || "emulation") : "—"],
    ["Время эмуляции", Number(sandbox.runtime_seconds || 0).toFixed(3).replace(".", ",") + " с"],
    ["События", String(sandbox.event_count ?? 0) + (sandbox.events_truncated ? " · обрезано" : "")],
    ["API-вызовы", String(sandbox.api_calls ?? "—")],
    ["Взаимодействия", String(sandbox.interaction_count ?? "—")],
    ["Файлы / реестр / процессы / сеть", [counts.file, counts.registry, counts.process, counts.network].map(v => v ?? 0).join(" / ")],
    ["Анти-анализ", antiText],
  ];
  if (sandbox.execution_limit) values.push(["Ограничение", sandboxLimitText(sandbox.execution_limit)]);
  if (sandbox.partial) values.push(["Результаты", "частичные"]);
  if (sandbox.emulator?.arch) values.push(["Архитектура эмулятора", sandbox.emulator.arch]);
  if (sandbox.isolation?.network) values.push(["Сеть", sandbox.isolation.network]);
  const table = element("dl");
  for (const [key, value] of values) table.append(element("dt", key), element("dd", value));
  body.append(table);
  if (anti.reasons?.length) detailList(body, "Причины анти-анализа", anti.reasons.map(r => r.message + (r.severity ? " · " + r.severity : "")));
  if (anti.caveats?.length) detailList(body, "Ограничения интерпретации", anti.caveats);
  if (anti.recommendation) body.append(empty("Рекомендация: " + anti.recommendation));
  if (sandbox.dropped_files?.length) detailList(body, "Упавшие файлы", sandbox.dropped_files.map(f =>
    f.path + " · " + formatSize(f.size) + " · SHA-256 " + (f.sha256 || "—") + (f.stored ? " · сохранён" : " · не сохранён")));
  if (sandbox.warnings?.length) detailList(body, "Предупреждения", sandbox.warnings);
  if (sandbox.errors?.length) detailList(body, "Ошибки", sandbox.errors.map(e =>
    (e.api_name ? e.api_name + ": " : "") + (e.message || e.type || "ошибка")));
  if (/^[a-f0-9]{32}$/.test(sandbox.run_id)) {
    const links = element("div", undefined, "sandbox-links");
    links.append(element("span", "Артефакты: "));
    for (const name of ["sandbox.json", "events.jsonl", "summary.txt", "trace.json"]) {
      const link = element("a", name);
      link.href = "/sandbox/" + sandbox.run_id + "/" + name;
      link.download = "";
      links.append(link);
    }
    body.append(links);
    body.append(element("h2", "События эмуляции", "panel-title"));
    const slot = element("div");
    body.append(slot);
    loadSandboxEvents(sandbox.run_id, slot);
  }
}

function updateReport(file) {
  renderThreatTypes(byId("threat-types"), report);
  let status = "Ожидание файла", tone = "";
  if (busy) {
    status = sandboxMode ? "Полный анализ: Ghidra + песочница…" : deepMode ? "Углублённый анализ Ghidra…" : "Анализируем файл…";
    tone = "busy";
  }
  if (report) {
    status = capitalize(report.verdict);
    if (report.findings.some(f => f.kind === "known_sample")) tone = "bad";
    else if (report.verdict === "признаков не обнаружено") tone = "good";
    else tone = "warn";
  }
  byId("status").lastElementChild.textContent = status;
  byId("status").className = tone;
  byId("gauge").className = "gauge " + tone;
  const count = report?.findings.length;
  byId("count").textContent = count ?? "—";
  const nouns = {one: "находка", few: "находки", many: "находок"};
  byId("gauge").lastElementChild.textContent = nouns[new Intl.PluralRules("ru").select(count ?? 0)];
  byId("filename").textContent = report?.filename || file?.name || "Файл не выбран";
  byId("digest").textContent = report?.sha256 || "—";
  byId("copy").hidden = !report?.sha256;
  byId("size").textContent = formatSize(report?.size ?? file?.size);
  byId("exports").hidden = !report;
  if (report) {
    const root = "/reports/" + report.run_id;
    byId("json-export").href = root + "/report.json";
    byId("txt-export").href = root + "/findings.txt";
  }
  showDetection();
  showDetails();
  showEvidence();
  showHeuristic();
  showGhidra();
  showSandbox();
}

function showError(text) {
  byId("error").textContent = text;
  byId("error").hidden = !text;
}
async function analyzeFiles(files, mode = "quick") {
  if (busy || !files.length) return;
  if (files.length !== 1) return showError("Выберите один файл для проверки.");
  const file = files[0];
  if (file.size > 32 * 1024 * 1024) return showError("Файл превышает лимит 32 МиБ. Выберите файл меньшего размера.");
  showError("");
  const useSandbox = mode === "deep" && byId("sandbox-optin").checked && sandboxReady;
  const sameFile = Boolean(selectedFile && file && selectedFile.name === file.name
    && selectedFile.size === file.size
    && (selectedFile.lastModified === undefined || file.lastModified === undefined
      || selectedFile.lastModified === file.lastModified));
  const previous = sameFile ? report : null;
  const previousMode = reportMode;
  const previousDeepMode = deepMode;
  const previousSandboxMode = sandboxMode;
  selectedFile = file;
  functionErrors.clear();
  deepMode = mode === "deep";
  sandboxMode = useSandbox;
  if (!sameFile) report = null;
  busy = true;
  byId("browse").disabled = true;
  usePanel("detection");
  updateReport(file);
  const start = performance.now();
  const tick = () => { byId("elapsed").textContent = ((performance.now() - start) / 1000).toFixed(1).replace(".", ",") + " с"; };
  tick();
  const timer = setInterval(tick, 150);
  try {
    const response = await fetch("/api/analyze", {method: "POST", headers: {
      "Content-Type": "application/octet-stream", "X-File-Name": encodeURIComponent(file.name),
      "X-Analysis-Mode": mode, "X-Sandbox": useSandbox ? "1" : "0",
    }, body: file});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Ошибка анализа.");
    report = result;
    reportMode = mode;
    if (mode === "deep") usePanel(useSandbox ? "sandbox-panel" : "ghidra-panel");
  } catch (err) {
    report = previous;
    reportMode = previousMode;
    deepMode = previousDeepMode;
    sandboxMode = previousSandboxMode;
    showError(err instanceof TypeError ? "Связь с локальным анализатором прервана. Повторите загрузку." : err.message);
  } finally {
    clearInterval(timer);
    if (report) tick(); else byId("elapsed").textContent = "";
    busy = false;
    byId("browse").disabled = false;
    updateReport();
  }
}

function reanalyze() {
  if (!selectedFile || !report || busy) return;
  analyzeFiles([selectedFile], reportMode);
}

byId("browse").onclick = () => byId("file").click();
byId("reanalyze").onclick = reanalyze;
byId("deep-analyze").onclick = () => { if (selectedFile) analyzeFiles([selectedFile], "deep"); };
byId("sandbox-optin").onchange = () => updateAnalyzeButton();
byId("file").onchange = e => {
  const files = Array.from(e.target.files);
  e.target.value = "";
  analyzeFiles(files);
};
const drop = byId("drop");
for (const event of ["dragover", "drop"]) document.addEventListener(event, e => e.preventDefault());
let dragDepth = 0;
drop.ondragenter = e => { e.preventDefault(); dragDepth++; if (!busy) drop.classList.add("over"); };
drop.ondragleave = () => { if (--dragDepth <= 0) drop.classList.remove("over"); };
drop.ondragover = e => { e.preventDefault(); e.dataTransfer.dropEffect = busy ? "none" : "copy"; };
drop.ondrop = e => { e.preventDefault(); dragDepth = 0; drop.classList.remove("over"); analyzeFiles(e.dataTransfer.files); };
byId("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(byId("digest").textContent);
    byId("copy").title = "Скопировано";
    setTimeout(() => byId("copy").title = "Скопировать SHA-256", 1500);
  } catch { showError("Скопируйте хеш из поля SHA-256 вручную."); }
};

updateReport();
fetch("/api/engine").then(r => { if (!r.ok) throw new Error(); return r.json(); })
  .then(value => { engine = value; showHeuristic(); refreshFunctionRequests(); })
  .catch(() => { engine = {available: false}; showHeuristic(); });
fetch("/api/sandbox").then(r => { if (!r.ok) throw new Error(); return r.json(); })
  .then(value => {
    sandboxReady = value.ready === true;
    const option = byId("sandbox-optin");
    option.disabled = !sandboxReady;
    if (!sandboxReady) option.checked = false;
    const version = value.speakeasy?.version ? " " + value.speakeasy.version : "";
    byId("sandbox-status").textContent = sandboxReady
      ? "Speakeasy" + version + " · эмуляция, до 30 с"
      : value.python?.supported === false ? "Speakeasy требует Python 3.10+"
      : "Speakeasy не установлен · optional extra";
    byId("sandbox-status").title = (value.notes || []).join(" ");
    updateAnalyzeButton();
  })
  .catch(() => {
    sandboxReady = false;
    byId("sandbox-optin").disabled = true;
    byId("sandbox-status").textContent = "Speakeasy · готовность не определена";
    updateAnalyzeButton();
  });
