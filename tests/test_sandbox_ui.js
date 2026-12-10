// Run with: node --test tests/test_sandbox_ui.js
const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.dataset = {};
    this.textContent = '';
    this.className = '';
  }

  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this[name] = value; }
}

function harness() {
  const context = vm.createContext({
    document: {
      createElement: tag => new Element(tag),
      getElementById: () => new Element('div'),
      querySelectorAll: () => [],
    },
  });
  const source = fs.readFileSync(path.join(__dirname, '../decompai/web/app.js'), 'utf8');
  vm.runInContext(source.slice(0, source.indexOf('byId("browse").onclick')), context);
  return context;
}

function textOf(node) {
  if (!node) return '';
  const children = Array.isArray(node.children) ? node.children.map(textOf).join(' ') : '';
  return [node.textContent || '', children].filter(Boolean).join(' ');
}

test('sandbox counters sum repeated calls with a fallback of one', () => {
  const context = harness();
  assert.equal(context.sandboxEventCalls({type: 'api'}), 1);
  assert.equal(context.sandboxEventCalls({details: {calls: 20}}), 20);
  assert.equal(context.sandboxEventCalls({details: {calls: '7'}}), 7);
  assert.equal(context.sandboxEventCalls({details: {calls: 0}}), 1);
  assert.equal(context.sandboxGroupCalls([
    {details: {calls: 20}}, {details: {calls: 2}}, {},
  ]), 23);
});

test('sandbox API summary and repeat badge use calls from details', () => {
  const context = harness();
  const slot = new Element('div');
  context.renderSandboxEvents([{
    seq: 7,
    type: 'api',
    action: 'call',
    subject: 'kernel32.GetKeyState',
    description: 'Вызвал kernel32.GetKeyState',
    notable: true,
    details: {calls: 20, args: []},
  }], slot);
  const text = textOf(slot);
  assert.match(text, /kernel32\.GetKeyState · 20/);
  assert.match(text, /× 20/);
  assert.doesNotMatch(text, /× 1(?:\s|$)/);
});
