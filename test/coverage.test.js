import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSync as analyze, beautify, decodeStaticStrings, formatReadable } from '../src/index.js';
import { formatInWorker } from '../bin/format-host.js';

test('constant character and byte conversions recover the same layer', () => {
  for (const expr of [
    'String.fromCodePoint(97,40,41)',
    'String.fromCharCode.apply(null,[97,40,41])',
    'String.fromCharCode(97,...[40,41])',
    '[97,40,41].map(n=>String.fromCharCode(n)).join("")',
    'Buffer.from("612829","hex").toString("utf8")',
    'Buffer.from("YSgp","base64").toString()',
    'new TextDecoder().decode(new Uint8Array([97,40,41]))',
    '"a##".replace(/##/,"()")',
    '"#a#()".replace(/#/g,"")',
  ]) {
    const report = analyze(`eval(${expr})`);
    assert.deepEqual(report.deobfuscated.layers.map(l => l.code), ['a()'], expr);
    assert.equal(report.verdict.confidence, 'high', expr);
  }
  assert.match(analyze('const face=String.fromCodePoint(128512)').deobfuscated.code, /😀/);
  assert.match(analyze('const s=Buffer.from("efbbbf61","hex").toString()').deobfuscated.code, /\ufeffa/);
});

test('unsupported conversions, mutated arrays and local bindings stay unresolved', () => {
  for (const source of [
    'function f(Buffer){eval(Buffer.from("612829","hex").toString())}',
    'import TextDecoder from "custom"; eval(new TextDecoder().decode(new Uint8Array([97])))',
    'const a=[97]; a.push(98); eval(String.fromCodePoint(...a))',
    'eval(String.fromCodePoint(1114112))',
    'eval("a##".replace(/#+/,"()"))',
    'eval([97].map(x=>String.fromCharCode(x+1)).join(""))',
    'eval(Buffer.from("6","hex").toString())',
    'eval("a".repeat(2000).replace(/a/g, "a".repeat(2000)))',
  ]) {
    const report = analyze(source);
    assert.equal(report.deobfuscated.layers.length, 0, source);
    assert.equal(report.verdict.confidence, 'medium', source);
  }
});

test('unresolved code in a nested layer is reported once, known non-string eval is ignored', () => {
  const report = analyze('eval("eval(input);new Function(input)")');
  assert.equal(report.verdict.confidence, 'medium');
  assert.equal(report.metadata.diagnostics.filter(s => s.includes('resolved statically')).length, 1);
  assert.equal(analyze('eval(42);eval();setTimeout(()=>{},1)').verdict.confidence, 'high');
});

test('invalid layers lower confidence without marking the outer script malformed', () => {
  const report = analyze('eval("const x=;")');
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.metadata.diagnostics.join(), /layer could not be parsed/);
});

test('literal decoders preserve encoding and offsets and share output limits', () => {
  const source = '["48656c6c6f","%E2%82%AC","SGVsbG8","SGVsbG8_","YSgp"]';
  const { decodedStrings } = decodeStaticStrings(source);
  assert.deepEqual(decodedStrings.map(i => [i.encoding, i.decoded]), [
    ['hex', 'Hello'], ['percent', '€'], ['base64', 'Hello'], ['base64url', 'Hello?'], ['base64', 'a()'],
  ]);
  for (const { location, value } of decodedStrings) assert.equal(source.slice(location.start, location.end), value);
  assert.deepEqual(decodeStaticStrings('"fffe0102";"%00%01";"ordinarywords"').decodedStrings, []);
  assert.match(decodeStaticStrings('"' + '41'.repeat(262145) + '"').diagnostics.join(), /256 KiB/);
});

test('standalone formatting preserves classic scripts in the library and worker', async () => {
  for (const code of ['await(x);', 'window.await = eval; await(payload)', 'const x=;']) {
    assert.equal(await beautify(code), code);
    const result = await formatInWorker({ code, layers: [] }, 'source');
    assert.equal(result.stopped, false);
    assert.equal(result.deobfuscated.code, code);
  }
});

test('source formatting changes only complete inline JavaScript', async () => {
  const page = '<p> A   B </p><script type="application/json">{"x":1}</script><script>const x={a:1}</script><script>await(x);</script>';
  assert.equal(await beautify(page), page.replace('const x={a:1}', 'const x = { a: 1 };'));
  for (const source of ['<script>let a=1', '<textarea><script>x=1</script></textarea>', '<?php echo "a"; ?><script>x=1</script>']) {
    assert.equal(await beautify(source), source);
  }
});

test('worker returns updated ranges for scripts extracted from PHP', async () => {
  const { deobfuscated } = analyze('<?php echo "hi"; ?><script>const x={a:1}</script><script>const y={b:2}</script>');
  const result = await formatInWorker(deobfuscated, 'html');
  assert.equal(result.stopped, false);
  assert.deepEqual(result.deobfuscated, await formatReadable(deobfuscated, 'html'));
  const { code, scripts } = result.deobfuscated;
  assert.deepEqual(scripts.map(s => code.slice(s.start, s.end)), ['const x = { a: 1 };', 'const y = { b: 2 };']);
});

test('short literals do not consume the opening quote of the next candidate', () => {
  const source = '"a"; x="SGVsbG8="; y=""; z="48656c6c6f"';
  const { decodedStrings } = decodeStaticStrings(source);
  assert.deepEqual(decodedStrings.map(item => item.decoded), ['Hello', 'Hello']);
  for (const item of decodedStrings) assert.equal(source.slice(item.location.start, item.location.end), item.value);
});

test('hex and Base64 candidates share the aggregate byte budget', () => {
  const base64 = Buffer.alloc(256 * 1024, 65).toString('base64');
  const source = JSON.stringify([base64, base64, base64, '41414141', base64]);
  const result = decodeStaticStrings(source);
  assert.deepEqual(result.decodedStrings.map(item => item.encoding), ['base64', 'base64', 'base64', 'hex']);
  assert.match(result.diagnostics.join(), /aggregate decoded limit/);
});

test('a single numeric Array argument is a length, not character data', () => {
  for (const expr of ['String.fromCharCode(...Array(97))', 'String.fromCodePoint.apply(null,new Array(97))',
    'new TextDecoder().decode(new Uint8Array(Array(97)))']) {
    const report = analyze(`eval(${expr})`);
    assert.deepEqual(report.deobfuscated.layers, [], expr);
    assert.equal(report.verdict.confidence, 'medium');
  }
  assert.equal(analyze('eval(String.fromCodePoint.name)').deobfuscated.layers[0].code, 'fromCodePoint');
});

test('unresolved string concatenations in timers lower confidence, callbacks do not', () => {
  for (const text of ['setTimeout("show(" + value + ")", 0)', 'setInterval(value + "()", 1)']) {
    const report = analyze(text);
    assert.equal(report.verdict.confidence, 'medium');
    assert.match(report.metadata.diagnostics.join(), /resolved statically/);
  }
  assert.equal(analyze('setTimeout(callback, 0); setInterval(() => f("x"), 1)').verdict.confidence, 'high');
});
