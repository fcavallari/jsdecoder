// The code around the sandbox that decides when a run is over: the CLI's worker host, the page's run
// and format logic, and the referrer a visit claims. No sample runs in these tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeInSandbox } from '../bin/sandbox-host.js';
import { formatInWorker } from '../bin/format-host.js';
import { startAnalysisRun, startSandboxRun, startFormatRun, editorFormatter, editorCleaner, referrerOption, watchSandboxSettings } from '../web/runs.js';
import { emulate, analyzeWithEmulation } from '../src/emulate.js';

const cli = fileURLToPath(new URL('../bin/jsdecoder.js', import.meta.url));
const stuck = { workerUrl: new URL('./fixtures/stuck-worker.js', import.meta.url), killMarginMs: 150 };

// --- the CLI's worker host ---------------------------------------------------------------------

test('a worker that stops answering is ended and the report it handed over is returned', async () => {
  // The margin is long enough for the worker thread to start and hand over on a loaded machine.
  const report = await analyzeInSandbox('fetch("https://c.example.net/a");', {}, 50, { ...stuck, killMarginMs: 3000 });
  assert.equal(report.marker, 'from the worker', 'the static analysis is not repeated on the main thread');
  assert.deepEqual(report.emulation, { ran: false, stopped: 'killed', truncated: false, events: [], diagnostics: ['the sandbox stopped responding and was terminated'] });
  assert.deepEqual(report.verdict.reasons, ['Emulation did not finish, so only static findings are shown.']);
});

test('a worker ended before it handed anything over falls back to a static analysis', async () => {
  const report = await analyzeInSandbox('fetch("https://c.example.net/a");', { handOver: false }, 50, stuck);
  assert.equal(report.emulation.stopped, 'killed');
  assert.ok(report.findings.some((finding) => finding.id === 'network-request'));
});

test('a worker that cannot start is reported as an error, with static findings', async () => {
  const report = await analyzeInSandbox('eval(x);', {}, 50, { workerUrl: new URL('./fixtures/no-such-worker.js', import.meta.url), killMarginMs: 5000 });
  assert.equal(report.emulation.stopped, 'error');
  assert.ok(report.findings.some((finding) => finding.id === 'dynamic-code-execution'));
});

// --- the CLI's format worker ---------------------------------------------------------------------

// Stand-in workers written inline, so no file is added: each answers as told and then never yields.
const inlineWorker = (body) => new URL(`data:text/javascript,${encodeURIComponent(`import { parentPort } from 'node:worker_threads';\n${body}`)}`);
const unformatted = { code: 'var a=1', changed: false, layers: [{ depth: 1, via: 'eval', line: 1, code: 'var b=2' }, { depth: 1, via: 'eval', line: 1, code: 'var c=3' }] };

test('a format worker that never answers is ended and the code is left unformatted', async () => {
  const started = Date.now();
  const result = await formatInWorker(unformatted, 'javascript', { timeoutMs: 100, workerUrl: inlineWorker('for (;;) {}') });
  assert.equal(result.stopped, 'timeout');
  assert.deepEqual(result.deobfuscated, unformatted);
  assert.ok(Date.now() - started < 3000);
});

test('pieces that arrived before the format deadline are kept', async () => {
  const body = "parentPort.postMessage({ piece: { index: -1, code: 'var a = 1;' } });\nparentPort.postMessage({ piece: { index: 1, code: 'var c = 3;' } });\nfor (;;) {}";
  const result = await formatInWorker(unformatted, 'javascript', { timeoutMs: 1500, workerUrl: inlineWorker(body) });
  assert.equal(result.stopped, 'timeout');
  assert.equal(result.deobfuscated.code, 'var a = 1;');
  assert.deepEqual(result.deobfuscated.layers.map((layer) => layer.code), ['var b=2', 'var c = 3;']);
  assert.deepEqual(unformatted.layers.map((layer) => layer.code), ['var b=2', 'var c=3'], 'the input is not changed');
});

test('a format worker that fails is reported as an error, with the code unformatted', async () => {
  const result = await formatInWorker(unformatted, 'javascript', { timeoutMs: 5000, workerUrl: inlineWorker("throw new Error('boom');") });
  assert.equal(result.stopped, 'error');
  assert.deepEqual(result.deobfuscated, unformatted);
});

test('the format worker formats every piece within its budget', async () => {
  const result = await formatInWorker({ code: 'function f(a,b){return a}', changed: false, layers: [{ depth: 1, via: 'eval', line: 1, code: 'function g(x){return x}' }] }, 'javascript');
  assert.equal(result.stopped, false);
  assert.ok(result.deobfuscated.code.includes('function f(a, b) {'));
  assert.ok(result.deobfuscated.layers[0].code.includes('function g(x) {'));
});

// --- the page's static analysis run --------------------------------------------------------------

function fakeAnalysisRun(overrides = {}) {
  const posted = [];
  const worker = { terminated: 0, terminate() { this.terminated++; }, postMessage(message) { posted.push(message); } };
  const run = startAnalysisRun({ createWorker: () => worker, text: 'const value = 1;', ...overrides });
  return { ...run, worker, posted };
}

test('static analysis delivers one report and terminates its worker', async () => {
  const { result, worker, posted, cancel } = fakeAnalysisRun();
  const report = { risk: 'none' };
  assert.deepEqual(posted, [{ source: 'const value = 1;' }]);
  worker.onmessage({ data: { report } });
  cancel();
  worker.onmessage({ data: { report: { risk: 'high' } } });
  assert.equal(await result, report);
  assert.equal(worker.terminated, 1);
});

test('cancelling static analysis terminates the worker and discards a late report', async () => {
  const { result, worker, cancel } = fakeAnalysisRun();
  cancel();
  cancel();
  worker.onmessage({ data: { report: { risk: 'high' } } });
  worker.onerror();
  assert.equal(await result, null);
  assert.equal(worker.terminated, 1);
});

test('static analysis reports worker failures and timeouts', async () => {
  const failed = fakeAnalysisRun();
  failed.worker.onmessage({ data: { error: 'source exceeds the limit' } });
  await assert.rejects(failed.result, /source exceeds the limit/);
  assert.equal(failed.worker.terminated, 1);

  const broken = fakeAnalysisRun();
  broken.worker.onerror();
  await assert.rejects(broken.result, /worker could not finish/);
  assert.equal(broken.worker.terminated, 1);

  const silent = fakeAnalysisRun({ timeoutMs: 20 });
  await assert.rejects(silent.result, /analysis did not answer/);
  assert.equal(silent.worker.terminated, 1);

  const cannotStart = fakeAnalysisRun({ createWorker() { throw new Error('Cannot create worker'); } });
  await assert.rejects(cannotStart.result, /Cannot create worker/);
});

// --- the page's sandbox run ----------------------------------------------------------------------

function fakeRun(overrides = {}) {
  const log = { ended: [], reports: [], terminated: 0, posted: [] };
  const worker = { terminate() { log.terminated++; }, postMessage(message) { log.posted.push(message); } };
  let text = 'var a = 1;';
  const cancel = startSandboxRun({
    createWorker: () => worker,
    text,
    currentText: () => text,
    onReport: (report) => log.reports.push(report),
    onEnd: (message, state) => log.ended.push([message, state]),
    ...overrides,
  });
  return { log, worker, cancel, edit(next) { text = next; } };
}

test('a sandbox run delivers its report once and ends its worker', () => {
  const { log, worker } = fakeRun({ options: { referrer: '' } });
  assert.deepEqual(log.posted, [{ source: 'var a = 1;', options: { referrer: '' } }]);
  worker.onmessage({ data: { report: { risk: 'none' } } });
  worker.onmessage({ data: { report: { risk: 'high' } } }); // a late second answer is ignored
  assert.deepEqual(log.reports, [{ risk: 'none' }]);
  assert.deepEqual(log.ended, [[undefined, undefined]]);
  assert.equal(log.terminated, 1);
});

test('cancelling a sandbox run ends the worker and drops its report', () => {
  const { log, worker, cancel } = fakeRun();
  cancel();
  cancel();
  worker.onmessage({ data: { report: { risk: 'high' } } });
  assert.deepEqual(log.reports, []);
  assert.deepEqual(log.ended, [['The source changed, so the sandbox run was stopped.', undefined]]);
  assert.equal(log.terminated, 1);
});

test('changing sandbox settings cancels the run and discards its late report', () => {
  for (const [surface, action] of [['rows', 'input'], ['rows', 'click'], ['addButton', 'click'], ['referrer', 'input']]) {
    const { log, worker, cancel } = fakeRun();
    const inputs = Object.fromEntries(['rows', 'addButton', 'referrer'].map((name) => [name, { addEventListener(type, handler) { this[type] = handler; } }]));
    watchSandboxSettings({ ...inputs, cancel });
    inputs[surface][action]({ target: { closest: () => true } });
    worker.onmessage({ data: { report: { risk: 'high' } } });
    assert.deepEqual(log.reports, []);
    assert.match(log.ended[0][0], /settings changed/);
    assert.equal(log.terminated, 1);
  }
});

test('a report for text that is no longer in the box is not shown', () => {
  const { log, worker, edit } = fakeRun();
  edit('var b = 2;');
  worker.onmessage({ data: { report: { risk: 'high' } } });
  assert.deepEqual(log.reports, []);
  assert.match(log.ended[0][0], /source changed/);
});

test('a sandbox that fails, cannot start or never answers ends as an error', async () => {
  const failed = fakeRun();
  failed.worker.onmessage({ data: { error: 'boom' } });
  assert.deepEqual(failed.log.ended, [['The sandbox failed: boom. Static findings are shown.', 'error']]);
  const broken = fakeRun();
  broken.worker.onerror();
  assert.equal(broken.log.ended[0][1], 'error');
  const silent = fakeRun({ timeoutMs: 20 });
  await new Promise((resolve) => setTimeout(resolve, 80));
  assert.match(silent.log.ended[0][0], /did not answer/);
  assert.equal(silent.log.terminated, 1);
});

// --- the page's format run -----------------------------------------------------------------------

function fakeFormatRun(overrides = {}) {
  const log = { pieces: [], ended: [], terminated: 0, posted: [] };
  const worker = { terminate() { log.terminated++; }, postMessage(message) { log.posted.push(message); } };
  const cancel = startFormatRun({
    createWorker: () => worker,
    deobfuscated: unformatted,
    inputKind: 'javascript',
    onPiece: (piece) => log.pieces.push(piece),
    onEnd: (stopped) => log.ended.push(stopped),
    ...overrides,
  });
  return { log, worker, cancel };
}

test('a format run applies pieces as they arrive and ends its worker when done', () => {
  const { log, worker } = fakeFormatRun();
  assert.deepEqual(log.posted, [{ deobfuscated: unformatted, inputKind: 'javascript' }]);
  worker.onmessage({ data: { piece: { index: -1, code: 'var a = 1;' } } });
  assert.deepEqual(log.pieces, [{ index: -1, code: 'var a = 1;' }], 'a piece is applied before the run is over');
  assert.deepEqual(log.ended, []);
  worker.onmessage({ data: { piece: { index: 0, code: 'var b = 2;' } } });
  worker.onmessage({ data: { done: true } });
  worker.onmessage({ data: { piece: { index: 1, code: 'late' } } }); // ignored after the end
  assert.deepEqual(log.pieces.map((piece) => piece.index), [-1, 0]);
  assert.deepEqual(log.ended, [false]);
  assert.equal(log.terminated, 1);
});

test('a format run forwards optional reading simplification to the worker', () => {
  const {log, cancel} = fakeFormatRun({options: {simplify: true}});
  assert.equal(log.posted[0].options?.simplify, true);
  cancel();
});

test('copy cleanup previews only completed results for the unchanged editor text', () => {
  let text = 'copied source';
  const previews = [];
  const workers = [];
  const cleaner = editorCleaner({
    createWorker() { const worker = {postMessage() {}, terminate() {}}; workers.push(worker); return worker; },
    currentText: () => text,
    onPreview: result => previews.push(result),
    onError: error => assert.fail(error),
  });
  cleaner.start();
  workers[0].onmessage({data: {piece: {cleanup: {code: 'cleaned source', edits: [{}]}}}});
  assert.equal(previews.length, 0);
  workers[0].onmessage({data: {done: true}});
  assert.equal(previews[0].original, 'copied source');
  assert.equal(previews[0].code, 'cleaned source');
  cleaner.start();
  text = 'edited meanwhile';
  workers[1].onmessage({data: {piece: {cleanup: {code: 'stale', edits: []}}}});
  workers[1].onmessage({data: {done: true}});
  assert.equal(previews.length, 1);
  cleaner.cancel();
});

test('cancelling a format run ends its worker and ignores what it sends later', () => {
  const { log, worker, cancel } = fakeFormatRun();
  worker.onmessage({ data: { piece: { index: -1, code: 'var a = 1;' } } });
  cancel();
  cancel();
  worker.onmessage({ data: { piece: { index: 0, code: 'var b = 2;' } } });
  worker.onmessage({ data: { done: true } });
  assert.equal(log.pieces.length, 1);
  assert.deepEqual(log.ended, ['cancelled']);
  assert.equal(log.terminated, 1);
});

test('a format run that overruns its time is ended and ignores what it sends later', async () => {
  const { log, worker } = fakeFormatRun({ timeoutMs: 20 });
  await new Promise((resolve) => setTimeout(resolve, 80));
  assert.deepEqual(log.ended, ['timeout']);
  assert.equal(log.terminated, 1);
  worker.onmessage({ data: { piece: { index: -1, code: 'var a = 1;' } } });
  assert.deepEqual(log.pieces, []);
});

test('a format run that fails or cannot start ends as an error', () => {
  const failed = fakeFormatRun();
  failed.worker.onmessage({ data: { error: 'boom' } });
  assert.deepEqual(failed.log.ended, ['error']);
  assert.equal(failed.log.terminated, 1);
  const broken = fakeFormatRun();
  broken.worker.onerror();
  assert.deepEqual(broken.log.ended, ['error']);
  assert.equal(broken.log.terminated, 1);
});

test('the editor cancels superseded jobs and applies only the current result', () => {
  let text = 'var a=1;';
  const workers = [];
  const applied = [];
  const errors = [];
  const formatter = editorFormatter({
    currentText: () => text,
    createWorker() {
      const worker = { terminate() { this.terminated = true; }, postMessage() {} };
      workers.push(worker);
      return worker;
    },
    apply: value => applied.push(value),
    onError: () => errors.push('error'),
  });
  function finish(worker) {
    worker.onmessage({ data: { piece: { index: -1, code: 'var a = 1;' } } });
    worker.onmessage({ data: { done: true } });
  }
  formatter.start();
  formatter.start();
  assert.equal(workers[0].terminated, true);
  workers[0].onerror();
  finish(workers[0]);
  assert.deepEqual(applied, []);
  finish(workers[1]);
  assert.deepEqual(applied, ['var a = 1;']);
  formatter.start();
  text = 'var typed=2;';
  finish(workers[2]);
  assert.equal(applied.length, 1);
  formatter.start();
  formatter.cancel();
  assert.equal(workers[3].terminated, true);
  workers[3].onerror();
  assert.deepEqual(errors, []);
  formatter.start();
  workers[4].onerror();
  assert.deepEqual(errors, ['error']);
});

// --- the referrer a visit claims ----------------------------------------------------------------

test('the referrer field keeps the default when empty and reads none as no referrer', () => {
  assert.deepEqual(referrerOption('  '), {});
  assert.deepEqual(referrerOption(' None '), { referrer: '' });
  assert.deepEqual(referrerOption('https://www.bing.com/search'), { referrer: 'https://www.bing.com/search' });
});

test('a sample that branches on the referrer shows the path the chosen referrer takes', async () => {
  const sample = `var from = document.referrer;
    if (!from) { /* direct visit: stay quiet */ }
    else if (from.indexOf('facebook') >= 0) fetch('https://c.example.net/social');
    else fetch('https://c.example.net/search');`;
  const urls = async (options) => (await emulate(sample, options)).events.map((event) => event.url);
  assert.deepEqual(await urls({}), ['https://c.example.net/search']);
  assert.deepEqual(await urls({ referrer: 'https://www.facebook.com/' }), ['https://c.example.net/social']);
  assert.deepEqual(await urls({ referrer: '' }), []);
  const report = await analyzeWithEmulation(sample, { referrer: 'https://www.facebook.com/' });
  assert.ok(report.indicators.urls.includes('https://c.example.net/social'));
  await assert.rejects(() => emulate(sample, { referrer: 'javascript:alert(1)' }), TypeError);
  await assert.rejects(() => emulate(sample, { referrer: 'not a url' }), TypeError);
});

test('the CLI takes --referrer only with --emulate and only an http address or none', () => {
  const sample = "if (document.referrer.indexOf('facebook') >= 0) fetch('https://c.example.net/social'); else if (document.referrer) fetch('https://c.example.net/search');";
  const run = (...args) => spawnSync(process.execPath, [cli, 'analyze', '-', '--json', ...args], { input: sample, encoding: 'utf8', timeout: 30000 });
  const urls = (result) => JSON.parse(result.stdout).emulation.events.map((event) => event.url);
  assert.deepEqual(urls(run('--emulate', '--referrer', 'https://www.facebook.com/')), ['https://c.example.net/social']);
  assert.deepEqual(urls(run('--emulate', '--referrer', 'none')), []);
  assert.deepEqual(urls(run('--emulate')), ['https://c.example.net/search']);
  assert.notEqual(run('--referrer', 'https://www.facebook.com/').status, 0);
  assert.notEqual(run('--emulate', '--referrer', 'ftp://files.example.net/').status, 0);
  assert.notEqual(run('--emulate', '--referrer').status, 0);
});
