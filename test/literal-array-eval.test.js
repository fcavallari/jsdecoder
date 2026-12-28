import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSync } from '../src/index.js';

const message = 'console.log("static example");';
const numbers = [...message].map(character => character.charCodeAt(0) + 100).join(',');
const code = `
  var values = [${numbers}];
  var output = "";
  var temporary = 0;
  for (i = 0; i < values.length; i++) {
    temporary = values[i] - 100;
    output = output + String.fromCharCode(temporary);
  }
  eval(output);
`;

test('recovers a bounded offset character loop as an eval layer', () => {
  const report = analyzeSync(code);
  const layer = report.deobfuscated.layers.find(layer => layer.via === 'eval');
  assert.equal(layer?.originalCode, message);
  assert.ok(!report.coverage.reasons.includes('unresolved_dynamic_code'));
});

test('recovers compound concatenation with a local loop index', () => {
  const variant = code
    .replace(numbers, numbers.split(',').map(number => JSON.stringify(number)).join(','))
    .replace('for (i =', 'for (let i =')
    .replace('output = output +', 'output +=');
  const report = analyzeSync(variant);
  assert.equal(report.deobfuscated.layers[0]?.originalCode, message);
});

test('leaves the sink unresolved when the counted loop has uncertain inputs or effects', () => {
  for (const source of [
    code.replace('i < values.length', 'i <= values.length'),
    code.replace('temporary = values[i] - 100;', 'temporary = values[i] - getOffset();'),
    code.replace('eval(output);', 'output = refresh(); eval(output);'),
    code.replace('var temporary = 0;', 'var String = 0;'),
    code.replace('eval(output);', 'function eval(value) {} eval(output);'),
    code.replace('String.fromCharCode', '(effect(), String.fromCharCode)'),
    code.replace(numbers, '1,' + numbers),
    code.replace(numbers, '200n,' + numbers),
    code.replace(numbers, ',' + numbers),
    code.replace(numbers, Array(16_385).fill(200).join(',')),
  ]) {
    assert.equal(analyzeSync(source).deobfuscated.layers.length, 0);
  }
});
