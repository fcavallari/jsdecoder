import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { analyzeSync as analyze, decodeStaticStrings } from '../src/index.js';
import * as publicApi from '../src/index.js';
import { createReport, addFinding } from '../src/report.js';

const ids = (source) => analyze(source).findings.map(({ id }) => id);
const cli = new URL('../bin/jsdecoder.js', import.meta.url).pathname;
const run = (args, input) => spawnSync(process.execPath, [cli, ...args], { input, encoding: 'utf8' });

test('public report shape and exports follow the documented contract', () => {
  assert.deepEqual(Object.keys(publicApi).sort(), ['RULES', 'analyze', 'analyzeSync', 'beautify', 'cleanCopyEscapes', 'decodeStaticStrings', 'decryptEmbeddedStrings', 'defang', 'deobfuscate', 'extractIndicators', 'formatReadable']);
  const report = analyze('eval(value)');
  assert.deepEqual(report.metadata, { sourceBytes: 11, parsed: true, diagnostics: ['Some dynamically executed code could not be resolved statically.'] });
  assert.deepEqual(Object.keys(report.findings[0]).filter((key) => !['location', 'evidence'].includes(key)).sort(),
    ['description', 'id', 'severity', 'title']);
  assert.equal(report.findings[0].id, 'dynamic-code-execution');
});

test('configurable byte bound measures UTF-8 bytes exactly', () => {
  assert.equal(analyze('é', { maxSourceBytes: 2 }).metadata.sourceBytes, 2);
  assert.throws(() => analyze('é', { maxSourceBytes: 1 }), /1 bytes/);
  assert.throws(() => analyze('x', { maxSourceBytes: 0 }), /0 bytes/);
});

test('analysis applies an explicitly raised source bound to static decoding', () => {
  const source = ' '.repeat(2 * 1024 * 1024 + 1);
  const report = analyze(source, { maxSourceBytes: source.length });
  assert.equal(report.metadata.sourceBytes, source.length);
  assert.equal(report.metadata.parsed, true);
});

test('report helpers reject nested values that JSON would omit or coerce', () => {
  assert.throws(() => createReport('', { nested: { bad: undefined } }), TypeError);
  assert.throws(() => createReport('', { nested: [NaN] }), TypeError);
  const report = createReport('');
  assert.throws(() => addFinding(report, { nested: [() => {}] }), TypeError);
  assert.throws(() => addFinding(report, { nested: { symbol: Symbol('x') } }), TypeError);
  assert.throws(() => addFinding(report, { nested: { [Symbol('key')]: 'hidden' } }), TypeError);
  assert.throws(() => addFinding(report, { nested: new Array(1) }), TypeError);
  const sparseWithProperty = [];
  sparseWithProperty.length = 1;
  sparseWithProperty.extra = 'value';
  assert.throws(() => createReport('', { nested: sparseWithProperty }), TypeError);
});

test('risk reflects the highest finding severity', () => {
  assert.equal(analyze('eval(value)').risk, 'high');
  assert.equal(analyze("new WebSocket('wss://example.test')").risk, 'medium');
});

test('generic methods, properties and bare script creation are not suspicious', () => {
  const source = "custom.open(); custom.send(); custom.localStorage; document.createElement('script'); img.src = remote;";
  assert.deepEqual(ids(source), []);
});

test('actual browser API receivers and script source assignment are detected', () => {
  assert.ok(ids("navigator.sendBeacon('/collect', data); window.localStorage.getItem('x');")
    .includes('network-request'));
  assert.ok(ids("navigator.sendBeacon('/collect', data); window.localStorage.getItem('x');")
    .includes('sensitive-browser-data'));
  assert.ok(ids("const script = document.createElement('script'); script.src = remote;")
    .includes('script-injection'));
});

test('obfuscation detects character codes, dense escapes and high entropy encoded literals', () => {
  assert.ok(ids('String.fromCharCode(65, 66, 67)').includes('obfuscation'));
  assert.ok(ids("const x = '\\x41\\x42\\x43\\x44\\x45\\x46';").includes('obfuscation'));
  const encoded = Buffer.from('crypto.getRandomValues(new Uint8Array(48));').toString('base64');
  assert.ok(ids(`const payload = '${encoded}';`).includes('obfuscation'));
});

test('ordinary words and URLs do not cause Base64 diagnostics; repetitive payloads are bounded', () => {
  const ordinary = decodeStaticStrings("const word = 'ordinarywords'; const url = 'https://example.test/path';");
  assert.deepEqual(ordinary.diagnostics, []);
  const repeated = decodeStaticStrings(Array.from({ length: 3000 }, () => "'SGVsbG8gZnJvbSBzdGF0aWMgZGF0YQ=='").join(';'));
  assert.equal(repeated.decodedStrings.length, 1024);
  assert.deepEqual(repeated.diagnostics, ['Decoded string count limit reached']);
});

test('no more than 32 decoding diagnostics are kept', () => {
  // Four literals fill the 1 MiB of decoded output, so each one after them is refused with its own message.
  // The invalid literal is counted apart and reported last, so it would be the 33rd.
  const full = `'${Buffer.from('a'.repeat(256 * 1024)).toString('base64')}'`;
  const refused = "'SGVsbG8gZnJvbSBzdGF0aWMgZGF0YQ=='";
  const invalid = "'SGVsbG8gZnJvbSBzdGF0aWMgZGF0YQ='";
  const decode = (count) => decodeStaticStrings([invalid, ...Array(4).fill(full), ...Array(count).fill(refused)].join(';'));
  const { decodedStrings, diagnostics } = decode(40);
  assert.equal(decodedStrings.length, 4);
  assert.equal(diagnostics.length, 32);
  assert.ok(diagnostics.every((message) => message.includes('1 MiB aggregate decoded limit reached')));
  // One place fewer taken, and the invalid literal is reported.
  const room = decode(31).diagnostics;
  assert.equal(room.length, 32);
  assert.match(room.at(-1), /^Skipped invalid Base64 literal/);
});

test('CLI pretty, max-bytes and decode JSON modes preserve streams and exits', () => {
  const pretty = run(['analyze', '-', '--pretty'], 'eval(value)');
  assert.equal(pretty.status, 0, pretty.stderr);
  const report = JSON.parse(pretty.stdout);
  assert.equal(report.findings[0].id, 'dynamic-code-execution');
  assert.equal(pretty.stdout, `${JSON.stringify(report, null, 2)}\n`);
  assert.equal(run(['analyze', '-', '--json'], 'eval(value)').stdout, `${JSON.stringify(report)}\n`);
  const limit = run(['analyze', '-', '--max-bytes', '1'], 'é');
  assert.equal(limit.status, 2);
  assert.equal(limit.stdout, '');
  const decoded = run(['decode', '-', '--json'], "const x='SGVsbG8gZnJvbSBzdGF0aWMgZGF0YQ==';");
  assert.equal(decoded.status, 0, decoded.stderr);
  assert.equal(JSON.parse(decoded.stdout).decodedStrings[0].decoded, 'Hello from static data');
});
