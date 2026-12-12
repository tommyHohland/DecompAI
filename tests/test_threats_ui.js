const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.textContent = ''; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
}
function harness() {
  const context = vm.createContext({document: {
    createElement: tag => new Element(tag), getElementById: () => new Element('div'), querySelectorAll: () => [],
  }});
  const source = fs.readFileSync(path.join(__dirname, '../decompai/web/app.js'), 'utf8');
  vm.runInContext(source.slice(0, source.indexOf('byId("browse").onclick')), context);
  return context;
}
function textOf(node) { return [node.textContent, ...node.children.map(textOf)].join(' '); }

test('types, rationale and working evidence links are visible together', () => {
  const context = harness();
  const parent = new Element('section');
  context.renderThreatTypes(parent, {classes: [
    {name: 'шифровальщик', confidence: 'низкая', basis: 'Статические признаки',
      indicators: ['обход файлов', 'шифрование данных'], finding_ids: ['F-1']},
    {name: 'вымогатель', confidence: 'низкая', basis: 'Требование оплаты', finding_ids: ['F-2']},
  ], findings: [{id: 'F-1'}, {id: 'F-2'}], threat_classification: {note: 'Выполнение не подтверждено.'}});
  const text = textOf(parent);
  assert.match(text, /Шифровальщик · гипотеза/);
  assert.match(text, /Вымогатель · гипотеза/);
  assert.match(text, /Уверенность: низкая/);
  assert.match(text, /Признаки: обход файлов; шифрование данных/);
  assert.match(text, /Выполнение не подтверждено/);
  context.jumpToFinding = id => { context.selected = id; };
  const card = parent.children.find(n => n.className === 'threat-type');
  card.children.find(n => n.tag === 'button').onclick();
  assert.equal(context.selected, 'F-1');
});

test('unknown, partial, unsupported and old reports have explicit states', () => {
  const context = harness();
  const parent = new Element('section');
  context.renderThreatTypes(parent, null);
  assert.match(textOf(parent), /после проверки файла/);
  context.renderThreatTypes(parent, {});
  assert.match(textOf(parent), /Тип угрозы не установлен/);
  context.renderThreatTypes(parent, {classes: [], threat_classification: {status: 'partial'}});
  assert.match(textOf(parent), /Классификация частичная/);
  context.renderThreatTypes(parent, {classes: [], threat_classification: {status: 'skipped', reason: 'Неподдерживаемый формат'}});
  assert.match(textOf(parent), /Неподдерживаемый формат/);
  assert.doesNotMatch(textOf(parent), /Классификация частичная/);
  context.renderThreatTypes(parent, {classes: [{name: 'руткит', confidence: 'средняя', basis: 'Наблюдения', finding_ids: []}]});
  assert.match(textOf(parent), /Руткит/);
});

test('untrusted labels stay text and missing findings do not create broken links', () => {
  const context = harness();
  const parent = new Element('section');
  const name = '<img src=x onerror=alert(1)>';
  context.renderThreatTypes(parent, {classes: [{name, confidence: 'низкая', basis: '<script>',
    indicators: ['<b>content</b>'], finding_ids: ['missing']}], findings: []});
  const card = parent.children.find(n => n.className === 'threat-type');
  assert.equal(card.children[0].textContent, name + ' · гипотеза');
  assert.equal(card.children.filter(n => n.tag === 'button').length, 0);
  assert.equal(card.children.filter(n => n.tag === 'img' || n.tag === 'script').length, 0);
});
