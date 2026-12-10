import test from 'node:test';
import assert from 'node:assert/strict';
import { parse } from 'acorn';
import { analyze, formatReadable } from '../src/index.js';
import { formatEach } from '../src/readable.js';

const minified = 'function f(a,b){if(a){return b}return a+b}';
const base64 = (text) => Buffer.from(text).toString('base64');

// The tree the analyzer reads, without positions or raw text, so two spellings of one program compare equal.
function tree(code, layer = false) {
  const options = { ecmaVersion: 'latest', allowHashBang: true, allowReturnOutsideFunction: layer };
  let ast;
  try {
    ast = parse(code, { ...options, sourceType: 'module' });
  } catch {
    ast = parse(code, { ...options, sourceType: 'script' });
  }
  return JSON.stringify(ast, (key, value) => (['start', 'end', 'loc', 'range', 'raw'].includes(key) ? undefined : value));
}

test('formats minified code that had nothing to decode', async () => {
  const report = analyze(minified);
  assert.equal(report.deobfuscated.changed, false);
  const formatted = await formatReadable(report.deobfuscated, report.input.kind);
  assert.ok(formatted.code.split('\n').length > 3);
  assert.ok(formatted.code.includes('function f(a, b) {'));
});

test('formats each decoded layer', async () => {
  const report = analyze(`eval(atob("${base64('function g(x){return x*2}')}"))`);
  const layers = report.deobfuscated.layers;
  assert.equal(layers.length, 1);
  const formatted = await formatReadable(report.deobfuscated, report.input.kind);
  assert.equal(formatted.layers.length, 1);
  assert.ok(formatted.layers[0].code.includes('function g(x) {\n  return x * 2;'));
  assert.equal(formatted.layers[0].via, layers[0].via);
  assert.equal(formatted.layers[0].depth, layers[0].depth);
  assert.equal(formatted.layers[0].line, layers[0].line);
});

test('keeps a piece prettier cannot parse', async () => {
  const formatted = await formatReadable({ code: 'var = ;', changed: true, layers: [{ depth: 1, via: 'eval', line: 1, code: 'if (' }] }, 'javascript');
  assert.equal(formatted.code, 'var = ;');
  assert.equal(formatted.layers[0].code, 'if (');
});

test('the main code is left as it is unless the input is JavaScript', async () => {
  const deobfuscated = { code: minified, changed: false, layers: [{ depth: 1, via: 'eval', line: 1, code: 'function g(x){return x*2}' }] };
  for (const kind of [undefined, 'html', 'something else']) {
    const formatted = await formatReadable(deobfuscated, kind);
    assert.equal(formatted.code, minified, String(kind));
    assert.ok(formatted.layers[0].code.includes('function g(x) {'), String(kind));
  }
  assert.ok((await formatReadable(deobfuscated, 'javascript-url')).code.includes('function f(a, b) {'));
});

test('plain JavaScript with a header-shaped comment is formatted whole, keeping its meaning', async () => {
  const input = 'a = b\n\n// x, line 1\n(c)';
  const formatted = await formatReadable({ code: input, changed: false, layers: [] }, 'javascript');
  assert.notEqual(formatted.code, input);
  assert.equal(tree(formatted.code), tree(input));
});

test('an HTML page keeps its main code exactly as analyze built it', async () => {
  for (const page of ['<script>a = b</script><script>(c)</script>', '<script>a = b\n\n// <script>, line 1\n(c)</script>']) {
    const report = analyze(page);
    assert.equal(report.input.kind, 'html');
    const formatted = await formatReadable(report.deobfuscated, report.input.kind);
    assert.equal(formatted.code, report.deobfuscated.code, page);
  }
});

test("an HTML page's decoded layers are still formatted", async () => {
  const report = analyze(`<p>hi</p><script>eval(atob("${base64('function g(x){return x*2}')}"))</script>`);
  assert.equal(report.input.kind, 'html');
  assert.equal(report.deobfuscated.layers.length, 1);
  const formatted = await formatReadable(report.deobfuscated, report.input.kind);
  assert.equal(formatted.code, report.deobfuscated.code);
  assert.ok(formatted.layers[0].code.includes('function g(x) {\n  return x * 2;'));
});

test('a legacy <!-- comment is kept or formatted to the tree the analyzer read', async () => {
  const input = 'x = 1 <!-- eval(y)\nz()';
  const formatted = await formatReadable({ code: input, changed: false, layers: [{ depth: 1, via: 'eval', line: 1, code: input }] }, 'javascript');
  for (const code of [formatted.code, formatted.layers[0].code]) {
    assert.ok(code === input || tree(code) === tree(input), JSON.stringify(code));
  }
});

test('a layer that reads as JSX is kept unchanged', async () => {
  const layer = '<div onclick="x()">a  b</div>';
  const formatted = await formatReadable({ code: '', changed: true, layers: [{ depth: 1, via: 'eval', line: 1, code: layer }] }, 'javascript');
  assert.equal(formatted.layers[0].code, layer);
});

test("prettier's harmless rewrites still come back formatted", async () => {
  // Quotes dropped from keys, stray semicolons removed, number and bigint spellings normalized.
  const input = "var o={'a':1,'1':2};class K{'m'(){}};function f(){};;var n=0XFFn,r=/a/gi,d=1.50";
  const formatted = await formatReadable({ code: input, changed: false, layers: [] }, 'javascript');
  assert.ok(formatted.code.includes('var o = { a: 1, 1: 2 };'), formatted.code);
  assert.ok(formatted.code.includes('0xffn'), formatted.code);
});

test('formatReadable keeps CRLF in plain JavaScript', async () => {
  const input = 'let a=1;\r\nfunction h(){return a}\r\nfunction k(){return a}\r\n';
  const formatted = await formatReadable({ code: input, changed: false, layers: [] }, 'javascript');
  assert.ok(formatted.code.includes('function h() {'));
  assert.ok(formatted.code.includes('function k() {'));
  assert.ok(formatted.code.includes('\r\n'), JSON.stringify(formatted.code));
  assert.ok(!/[^\r]\n/.test(formatted.code), JSON.stringify(formatted.code));
});

test('formatting keeps string contents', async () => {
  const formatted = await formatReadable({ code: '', changed: true, layers: [{ depth: 1, via: 'eval', line: 1, code: "fetch('https://example.test/a?b=1')" }] }, 'javascript');
  assert.ok(formatted.layers[0].code.includes('"https://example.test/a?b=1"'));
});

test('empty code passes through', async () => {
  const formatted = await formatReadable({ code: '', changed: false, layers: [] }, 'javascript');
  assert.equal(formatted.code, '');
  assert.deepEqual(formatted.layers, []);
});

test('does not mutate its input', async () => {
  const input = { code: minified, changed: true, layers: [{ depth: 1, via: 'eval', line: 1, code: 'function g(x){return x*2}' }] };
  const before = structuredClone(input);
  const formatted = await formatReadable(input, 'javascript');
  assert.deepEqual(input, before);
  assert.notEqual(formatted, input);
  assert.notEqual(formatted.layers[0], input.layers[0]);
});

test('formatEach hands back the main code first, then each layer in order', async () => {
  const deobfuscated = { code: minified, changed: false, layers: ['function g(x){return x}', 'function h(y){return y}'].map((code) => ({ depth: 1, via: 'eval', line: 1, code })) };
  const pieces = [];
  const formatted = await formatEach(deobfuscated, 'javascript', (piece) => pieces.push(piece));
  assert.deepEqual(pieces.map((piece) => piece.index), [-1, 0, 1]);
  assert.equal(pieces[0].code, formatted.code);
  assert.equal(pieces[2].code, formatted.layers[1].code);
  assert.ok(pieces[1].code.includes('function g(x) {'));
  const html = [];
  await formatEach(deobfuscated, 'html', (piece) => html.push(piece.index));
  assert.deepEqual(html, [0, 1], 'an HTML page has no main piece to hand back');
});

test('analysis is unchanged by formatting', async () => {
  const report = analyze(`eval(atob("${base64('fetch("https://c.example.net/x")')}"));function f(a,b){return a}`);
  const pick = () => ({ findings: report.findings, indicators: report.indicators, verdict: report.verdict, changed: report.deobfuscated.changed });
  const before = structuredClone(pick());
  assert.ok(before.findings.length > 0);
  await formatReadable(report.deobfuscated, report.input.kind);
  assert.deepEqual(pick(), before);
});
