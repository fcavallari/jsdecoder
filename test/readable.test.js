import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze, formatReadable } from '../src/index.js';

const minified = 'function f(a,b){if(a){return b}return a+b}';

test('formats minified code that had nothing to decode', async () => {
  const report = analyze(minified);
  assert.equal(report.deobfuscated.changed, false);
  const formatted = await formatReadable(report.deobfuscated);
  assert.ok(formatted.code.split('\n').length > 3);
  assert.ok(formatted.code.includes('function f(a, b) {'));
});

test('formats each decoded layer', async () => {
  const encoded = Buffer.from('function g(x){return x*2}').toString('base64');
  const report = analyze(`eval(atob("${encoded}"))`);
  const layers = report.deobfuscated.layers;
  assert.equal(layers.length, 1);
  const formatted = await formatReadable(report.deobfuscated);
  assert.equal(formatted.layers.length, 1);
  assert.ok(formatted.layers[0].code.includes('function g(x) {\n  return x * 2;'));
  assert.equal(formatted.layers[0].via, layers[0].via);
  assert.equal(formatted.layers[0].depth, layers[0].depth);
  assert.equal(formatted.layers[0].line, layers[0].line);
});

test('keeps a piece prettier cannot parse', async () => {
  const formatted = await formatReadable({ code: 'var = ;', changed: true, layers: [{ depth: 1, via: 'eval', line: 1, code: 'if (' }] });
  assert.equal(formatted.code, 'var = ;');
  assert.equal(formatted.layers[0].code, 'if (');
});

test('formats each script of an HTML page on its own', async () => {
  const page = '<script>let a=1;function h(){return a}</script><script>let a=2</script><button onclick="go();return false">x</button>';
  const { deobfuscated } = analyze(page);
  const headers = deobfuscated.code.split('\n').filter((line) => /^\/\/ .*, line \d+$/.test(line));
  assert.ok(headers.length >= 3);
  const formatted = await formatReadable(deobfuscated);
  assert.deepEqual(formatted.code.split('\n').filter((line) => /^\/\/ .*, line \d+$/.test(line)), headers);
  assert.ok(formatted.code.includes('function h() {\n  return a;'));
});

test('formatReadable keeps CRLF and splits a CRLF HTML page', async () => {
  const page = '<script>\r\nlet a=1;\r\nfunction h(){return a}\r\n</script>\r\n<script>\r\nlet b=2;\r\nfunction k(){return b}\r\n</script>';
  const { deobfuscated } = analyze(page);
  const isHeader = (line) => /^\/\/ .*, line \d+$/.test(line);
  assert.equal(deobfuscated.code.split('\n').filter(isHeader).length, 2);
  const formatted = await formatReadable(deobfuscated);
  assert.equal(formatted.code.split('\n').filter(isHeader).length, 2);
  assert.ok(formatted.code.includes('function h() {'));
  assert.ok(formatted.code.includes('function k() {'));
  const body = formatted.code.split('\n\n').find((section) => section.includes('function h() {'));
  assert.ok(body.includes('\r\n'), JSON.stringify(body));
});

test('formatting keeps string contents',async () => {
  const formatted = await formatReadable({ code: '', changed: true, layers: [{ depth: 1, via: 'eval', line: 1, code: "fetch('https://example.test/a?b=1')" }] });
  assert.ok(formatted.layers[0].code.includes('"https://example.test/a?b=1"'));
});

test('empty code passes through', async () => {
  const formatted = await formatReadable({ code: '', changed: false, layers: [] });
  assert.equal(formatted.code, '');
  assert.deepEqual(formatted.layers, []);
});

test('does not mutate its input', async () => {
  const input = { code: minified, changed: true, layers: [{ depth: 1, via: 'eval', line: 1, code: 'function g(x){return x*2}' }] };
  const before = structuredClone(input);
  const formatted = await formatReadable(input);
  assert.deepEqual(input, before);
  assert.notEqual(formatted, input);
  assert.notEqual(formatted.layers[0], input.layers[0]);
});

test('analysis is unchanged by formatting', async () => {
  const before = analyze(minified);
  const findings = JSON.stringify(before.findings);
  const indicators = JSON.stringify(before.indicators);
  await formatReadable(before.deobfuscated);
  const after = analyze(minified);
  assert.equal(JSON.stringify(after.findings), findings);
  assert.equal(JSON.stringify(after.indicators), indicators);
});
