// The code around the sandbox that decides when a run is over: the CLI's worker host, the page's run
// and format logic, and the referrer a visit claims. No sample runs in these tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeInSandbox } from '../bin/sandbox-host.js';
import { startSandboxRun, formatUnlessChanged, referrerOption } from '../web/runs.js';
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

test('a format result is applied only to the text it was made from', async () => {
  let text = 'var a=1;';
  const applied = [];
  const settle = (edit) => formatUnlessChanged({
    currentText: () => text,
    format: async (input) => { edit(); return `${input} // formatted`; },
    apply: (value) => applied.push(value),
  });
  assert.equal(await settle(() => {}), true);
  assert.deepEqual(applied, ['var a=1; // formatted']);
  assert.equal(await settle(() => { text = 'var typed=2;'; }), false);
  assert.equal(applied.length, 1);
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
