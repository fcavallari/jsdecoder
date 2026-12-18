import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze } from '../src/index.js';

const table = `
function A(){var a=["3","1","2","getValue"];return(A=function(){return a})()}
function D(i){return i-=10,A()[i]}
(function(){for(var d=D,a=A();;)try{if(1===parseInt(d(10)))break;a.push(a.shift())}catch(e){a.push(a.shift())}})();
var result=D(13);
`;
test('resolves return-sequence accessors and zero-argument rotation loops', async () => {
  const report = await analyze(table);
  assert.match(report.deobfuscated.code, /result\s*=\s*["']3["']/);
});
test('does not guess an unsolved zero-argument rotation', async () => {
  const report = await analyze(table.replace('1===', '999==='));
  assert.doesNotMatch(report.deobfuscated.code, /result\s*=\s*["']3["']/);
});
const sample = `function submit() {
  (window.runner=client.use({num:321}))("send", {
    card_number: number.getValue(), card_expiry: expiry.getValue(), card_cvc: cvc.getValue()
  });
}`;
const ids = report => report.findings.map(f => f.id);
test('recognizes card data passed to a send wrapper', async () => {
  const report = await analyze(sample);
  assert.ok(ids(report).includes('card-data-to-wrapper'));
  assert.equal(report.risk, 'high');
});
test('does not report static data, a token, or unrelated methods as card capture', async () => {
  for (const code of [
    sample.replace('number.getValue()', '"4111111111111111"'),
    sample.replace('"send"', '"validate"'),
    sample.replace('card_cvc: cvc.getValue()', 'token: cvc.getValue()'),
    'const label = "card_number card_expiry card_cvc send getValue";',
  ]) assert.ok(!ids(await analyze(code)).includes('card-data-to-wrapper'));
});

test('resolves dependent tables after the first rotation', async () => {
  const code = table + `
function B(){var d=D, a=[d(10),d(11),d(12),d(13)];return(B=function(){return a})()}
function E(i){var a=B();return(E=function(i){return a[i-=20]})(i)}
(function(){for(var a=B();;)try{if(2===parseInt(E(20)))break;a.push(a.shift())}catch(e){a.push(a.shift())}})();
var next=E(23);
`;
  const report = await analyze(code);
  assert.match(report.deobfuscated.code, /next\s*=\s*["']1["']/);
});

test('does not assume a provider array remains unchanged when it escapes', async () => {
  const report = await analyze(table + '\nA().reverse();');
  assert.doesNotMatch(report.deobfuscated.code, /result\s*=\s*["']3["']/);
});


test('does not mistake logging or overridden payloads for sending captured data', async () => {
  for (const code of [
    sample.replace('(window.runner=client.use({num:321}))', 'console.log'),
    sample.replace('card_cvc: cvc.getValue()', 'card_cvc: cvc.getValue(), ...override'),
    sample.replace('card_cvc: cvc.getValue()', 'card_cvc: cvc.getValue(), [unknown]: token'),
  ]) assert.ok(!ids(await analyze(code)).includes('card-data-to-wrapper'));
});
test('a self-replacing function without a table is not a provider', async () => {
  const report = await analyze('function f(){return(f=function(){return 42})()}');
  assert.equal(report.metadata.parsed, true);
});

test('leaves tables unread when rotation is conditional or the array is mutated', async () => {
  const variations = [
    table.replace('(function(){for', 'if(false)(function(){for'),
    table.replace('a=A();;)', 'a=A(), x=a.reverse();;)'),
    table.replace('a=["3","1","2","getValue"];', 'a=["3","1","2","getValue"], x=a.reverse();'),
  ];
  for (const code of variations) {
    const report = await analyze(code);
    assert.doesNotMatch(report.deobfuscated.code, /result\s*=\s*["']3["']/);
  }
});

test('does not fold out of bounds or constant-index lookups', async () => {
  const report = await analyze(table + '\nvar outside=D(17);');
  assert.doesNotMatch(report.deobfuscated.code, /outside\s*=\s*["']/);
  const other = await analyze(table.replace('A()[i]', 'A()[0]'));
  assert.doesNotMatch(other.deobfuscated.code, /result\s*=\s*["']3["']/);
});


test('does not fold malformed accessors, unexecuted generators, or pre-rotation lookups', async () => {
  const variations = [
    table.replace('A()[i]', 'A()[i],"1"'),
    table.replace('return i-=10,A()[i]', 'var a=A();return i-=10,a[0]'),
    table.replace('(function(){for', '(function*(){for'),
    table.replace('(function(){for', '(function(x=A().reverse()){for'),
  ];
  for (const code of variations) assert.doesNotMatch((await analyze(code)).deobfuscated.code, /result\s*=\s*["']3["']/);
  const pre = await analyze(table.replace('(function(){for', 'var before=D(10);(function(){for'));
  assert.doesNotMatch(pre.deobfuscated.code, /before\s*=\s*["']1["']/);
});


test('does not simplify accessors with extra control flow, mutations or repeated offsets', async () => {
  const variants = [
    table.replace('return i-=10,A()[i]', 'if(i===13)return "other";return i-=10,A()[i]'),
    table.replace('return i-=10,A()[i]', 'var a=A();a[3]="other";return i-=10,a[i]'),
    table.replace('A()[i]', 'A()[i-=10]'),
    table.replace('function D(i)', 'async function D(i)'),
    table.replace('function A()', 'function* A()'),
  ];
  for (const code of variants) assert.doesNotMatch((await analyze(code)).deobfuscated.code, /result\s*=\s*["']3["']/);
});


test('rejects altered self replacement arguments and reads in an earlier IIFE', async () => {
  const pre = table.replace('(function(){for', 'var before=(function(){return D(10)})();(function(){for');
  assert.doesNotMatch((await analyze(pre)).deobfuscated.code, /before\s*=\s*["']1["']/);
  const dependent = table + `
function B(){var d=D, a=[d(10),d(11),d(12),d(13)];return(B=function(){return a})()}
function E(i){var a=B();return(E=function(i){return a[i-=20]})(21)}
(function(){for(var a=B();;)try{if(2===parseInt(E(20)))break;a.push(a.shift())}catch(e){a.push(a.shift())}})();
var next=E(23);`;
  assert.doesNotMatch((await analyze(dependent)).deobfuscated.code, /next\s*=\s*["']1["']/);
});
