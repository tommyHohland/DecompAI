// Run with: node --test tests/test_reanalysis.js
const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

function harness(fetchImpl) {
  const elements = new Map();
  const element = () => ({});
  for (const id of ["sandbox-optin", "browse", "elapsed", "deep-label", "deep-analyze",
                    "sandbox-note", "reanalyze"]) {
    elements.set(id, element());
  }
  const context = vm.createContext({
    document: {
      getElementById: id => elements.get(id) || element(),
      querySelectorAll: () => [],
    },
    performance: {now: () => 0},
    setInterval: () => 1,
    clearInterval: () => {},
    fetch: fetchImpl,
  });
  const source = fs.readFileSync(path.join(__dirname, '../decompai/web/app.js'), 'utf8');
  vm.runInContext(source.slice(0, source.indexOf('byId("browse").onclick')), context);
  vm.runInContext('updateReport = () => {}; usePanel = () => {}; showError = () => {};', context);
  const run = code => vm.runInContext(code, context);
  return {elements, run};
}

test('reanalysis repeats the selected file in the last successful mode', async () => {
  const h = harness(async () => ({ok: true, json: async () => ({run_id: 'first'})}));
  await h.run('analyzeFiles([{name: "sample.exe", size: 10}], "quick")');
  assert.equal(h.run('reportMode'), 'quick');

  h.run('sandboxReady = true');
  h.elements.get('sandbox-optin').checked = true;
  await h.run('analyzeFiles([selectedFile], "deep")');
  assert.equal(h.run('reportMode'), 'deep');
  assert.equal(h.run('sandboxMode'), true);

  h.run('analyzeFiles = (files, mode) => { globalThis.sent = {files, mode}; }');
  h.run('reanalyze()');
  const sent = h.run('sent');
  assert.equal(sent.mode, 'deep');
  assert.equal(sent.files.length, 1);
  assert.equal(sent.files[0].name, 'sample.exe');
});

test('reanalysis does nothing without a report, file, or while busy', () => {
  const h = harness(async () => ({ok: true, json: async () => ({})}));
  h.run('analyzeFiles = () => { globalThis.calls = (globalThis.calls || 0) + 1; }');
  h.run('selectedFile = {name: "sample.exe"}; busy = false');

  h.run('report = null');
  h.run('reanalyze()');
  h.run('report = {run_id: "report"}; busy = true');
  h.run('reanalyze()');
  assert.equal(h.run('globalThis.calls || 0'), 0);

  h.run('busy = false; reportMode = "quick"');
  h.run('reanalyze()');
  assert.equal(h.run('globalThis.calls'), 1);
});

test('failed reanalysis keeps the previous report and retry available', async () => {
  let calls = 0;
  const firstReport = {run_id: 'first', pe: {architecture: 'AMD64'}, findings: [],
                       stages: {}, classes: [], evidence: []};
  const h = harness(async () => {
    calls += 1;
    if (calls === 1) return {ok: true, json: async () => firstReport};
    return {ok: false, json: async () => ({error: 'сбой анализа'})};
  });
  h.run('engine = {available: true}');
  await h.run('analyzeFiles([{name: "sample.exe", size: 10}], "quick")');
  const first = h.run('report');
  assert.equal(h.run('reportMode'), 'quick');

  await h.run('analyzeFiles([selectedFile], "quick")');
  assert.equal(h.run('report'), first);
  assert.equal(h.run('reportMode'), 'quick');
  h.run('updateAnalyzeButton()');
  assert.equal(h.elements.get('reanalyze').disabled, false);
});

test('button stays disabled until a report and the original file are available', () => {
  const h = harness(async () => ({ok: true, json: async () => ({})}));
  h.run('report = null; selectedFile = null; busy = false; reportMode = "quick"; updateAnalyzeButton()');
  assert.equal(h.elements.get('reanalyze').disabled, true);

  h.run('report = {pe: {architecture: "AMD64"}}; selectedFile = {name: "sample.exe"}; updateAnalyzeButton()');
  assert.equal(h.elements.get('reanalyze').disabled, false);
});
