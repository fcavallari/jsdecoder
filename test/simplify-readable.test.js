import test from 'node:test';
import assert from 'node:assert/strict';
import { runInNewContext } from 'node:vm';
import { formatReadable } from '../src/index.js';
import { formatWorkerRequest } from '../src/source.js';
import { parseProgram } from '../src/parse.js';

const readable = async (code, options = {}) => formatReadable({code, changed: true, layers: []}, 'javascript', {simplify: true, ...options});
const result = (code) => JSON.stringify(runInNewContext(code, {}, {timeout: 1000}));

test('removes constant branches while preserving var hoisting and block scope', async () => {
  const code = `function run() {
    if (false) { var hoisted = discarded(); }
    let value = 2;
    if (true) { let value = 7; value++; } else { discarded(); }
    if (unknown) value++;
    return [hoisted === undefined, value];
  } var unknown = false; run();`;
  const output = await readable(code);
  assert.doesNotMatch(output.code, /discarded|if \((?:true|false)\)/);
  assert.match(output.code, /if \(unknown\)/);
  assert.equal(result(output.code), '[true,2]');
  assert.equal(result(output.code), result(code));
  assert.ok(output.readability.removedBranches >= 2);
});

test('simplifies constant conditionals and logical operands without losing side effects', async () => {
  const code = `var log = []; var x = true ? (log.push('kept'), 4) : discarded();
    false && discarded(); true || discarded();
    while (false) { discarded(); }
    if ((log.push('test'), false)) log.push('body');
    [x, log];`;
  const output = await readable(code);
  assert.doesNotMatch(output.code, /discarded/);
  assert.equal(result(output.code), '[4,["kept","test"]]');
});

test('renames lexical bindings independently and keeps shorthand keys and labels', async () => {
  const code = `var _0xaa = 3;
    function _0xbb(_0xaa) { return {_0xaa}; }
    _0xaa: for (let i = 0; i < 1; i++) { break _0xaa; }
    [_0xaa, _0xbb(7), '_0xaa'];`;
  const output = await readable(code);
  assert.equal(result(output.code), '[3,{"_0xaa":7},"_0xaa"]');
  assert.doesNotMatch(output.code, /var _0xaa|function _0xbb|return \{ _0xaa \}/);
  assert.equal(output.readability.renames.filter(entry => entry.original === '_0xaa').length, 2);
  assert.equal(new Set(output.readability.renames.map(entry => entry.name)).size, 3);
});

test('uses roles and explicit reading names without colliding with existing bindings', async () => {
  const code = `var elements = 1; var _0xaa = document.querySelectorAll('input');
    function _0xbb() { return _0xaa.length; } _0xbb();`;
  const output = await readable(code, {names: {_0xbb: 'countFields'}});
  assert.match(output.code, /function countFields\(/);
  assert.match(output.code, /elements2 = document.querySelectorAll/);
  assert.match(output.code, /return elements2.length/);
});

test('keeps names when eval, with, imports or exports make renaming ambiguous', async () => {
  for (const code of [
    `var _0xaa = 7; eval('_0xaa');`,
    `var _0xaa = 7; with (box) { consume(_0xaa); }`,
    `export const _0xaa = 7;`,
    `import {_0xaa} from 'module'; consume(_0xaa);`,
  ]) {
    const output = await readable(code);
    assert.match(output.code, /_0xaa/);
    assert.deepEqual(output.readability.renames, []);
    assert.ok(output.readability.notes.length);
  }
});

test('retains dead branch function declarations with potentially observable hoisting', async () => {
  const code = `if (false) { function hidden() {} } typeof hidden;`;
  const output = await readable(code);
  assert.match(output.code, /function hidden/);
  assert.equal(result(output.code), result(code));
});

test('removes redundant blocks left by branch pruning without exposing directives', async () => {
  const output = await readable(`function run(){if(true){return 7;}else dead();} run();`);
  assert.equal(parseProgram(output.code).body[0].body.body[0].type, 'ReturnStatement');
  assert.equal(result(output.code), '7');
  const strings = await readable(`if(true){'use strict';} loose = 1; loose;`);
  assert.equal(result(strings.code), '1');
});

test('simplification is opt-in and processes worker requests and layers without changing the input', async () => {
  const input = {code: 'if (false) dead();', changed: true, layers: [{code: 'if (true) kept(); else dead();', depth: 1}]};
  const before = structuredClone(input);
  assert.match((await formatReadable(input, 'javascript')).code, /dead/);
  const pieces = [];
  await formatWorkerRequest({deobfuscated: input, inputKind: 'javascript', options: {simplify: true}}, piece => pieces.push(piece));
  assert.equal(pieces.length, 2);
  assert.ok(pieces.every(piece => !piece.code.includes('dead')));
  assert.match(pieces[1].code, /kept/);
  assert.deepEqual(input, before);
});
