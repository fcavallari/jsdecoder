import test from 'node:test';
import assert from 'node:assert/strict';
import * as decoder from '../src/index.js';
import { formatWorkerRequest } from '../src/source.js';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const clean = source => {
  assert.equal(typeof decoder.cleanCopyEscapes, 'function');
  return decoder.cleanCopyEscapes(source);
};

test('syntax diagnostics identify the exact original character with a bounded code frame', () => {
  const source = 'const value = ;';
  const report = decoder.analyzeSync(source);
  const error = report.metadata.syntaxErrors?.[0];
  assert.ok(error);
  assert.equal(error.message, 'Unexpected token');
  assert.deepEqual(error.location, {line: 1, column: 14, start: 14, end: 15});
  assert.equal(error.frame.text, source);
  assert.equal(error.frame.caret, 14);
  assert.equal(report.risk, 'unknown');
});

test('HTML syntax diagnostics use absolute locations across script blocks', () => {
  const source = '<p>header</p>\n<script>\nconst a = ;\n</script>\n<script>const b = ;</script>';
  const report = decoder.analyzeSync(source);
  assert.equal(report.metadata.syntaxErrors?.length, 2);
  const [first, second] = report.metadata.syntaxErrors;
  assert.equal(first.location.start, source.indexOf(';'));
  assert.equal(first.location.line, 3);
  assert.equal(second.location.start, source.lastIndexOf(';'));
  assert.equal(second.location.line, 5);
});

test('copy escape hints point to the backslash without silently changing the source', () => {
  const source = String.raw`window\.value`;
  const report = decoder.analyzeSync(source);
  const error = report.metadata.syntaxErrors?.[0];
  assert.ok(error?.hint?.includes('copy'));
  assert.equal(error.location.start, source.indexOf('\\'));
  assert.equal(report.deobfuscated.code, source);
});

test('cleaner removes only copy escapes and reports remaining syntax errors without completing code', () => {
  const source = String.raw`window\.value; function onEvent(e){if(e){done()}},)`;
  const output = clean(source);
  assert.equal(output.code, 'window.value; function onEvent(e){if(e){done()}},)');
  assert.equal(output.changed, true);
  assert.equal(output.edits.length, 1);
  assert.equal(output.edits[0].start, 6);
  assert.equal(output.edits[0].before, '\\');
  assert.equal(output.syntaxErrors.length, 1);
  assert.equal(output.syntaxErrors[0].location.start, output.code.lastIndexOf(','));
  assert.equal(source[output.syntaxErrors[0].originalLocation.start], ',');
});

test('cleaner preserves strings, comments, regexes, template text and identifier escapes', () => {
  const source = "const t = `a\\.b`; " + String.raw`const s = 'a\.b'; const r = /a\(/; var \u0061 = 1; /* keep \. */` + '\n' + String.raw`window\.value`;
  const output = clean(source);
  assert.equal(output.code, source.replace(String.raw`window\.value`, 'window.value'));
  assert.equal(output.edits.length, 1);
  assert.equal(output.syntaxErrors.length, 0);
  assert.equal(output.parsed, true);
  assert.equal(clean(output.code).changed, false);
});

test('cleaner removes copied HTML wrapper and line markers and keeps the original offsets', () => {
  const source = '\\<script>\\\n' + String.raw`window\.requestIdleCallback\(run);` + '\\\n\\</script>\\\n';
  const output = clean(source);
  assert.equal(output.code, '<script>\nwindow.requestIdleCallback(run);\n</script>\n');
  assert.ok(output.edits.every(edit => source.slice(edit.start, edit.end) === edit.before));
  assert.equal(output.parsed, true);
  assert.equal(output.syntaxErrors.length, 0);
});

test('valid code and unrecognized malformed literals are left unchanged', () => {
  for (const source of [String.raw`const text='\\n'; const r=/\./;`, String.raw`const text='unterminated \.`, String.raw`var bad\uXYZ = 1;`]) {
    assert.equal(clean(source).code, source);
    assert.equal(clean(source).changed, false);
  }
});

test('HTML-like literal text remains protected when another part of the JavaScript is invalid', () => {
  const source = "const html = `<script>\\nwindow\\.inner\\(x);</script>`; " + String.raw`window\.outer;`;
  const output = clean(source);
  assert.equal(output.code, source.replace(String.raw`window\.outer`, 'window.outer'));
  assert.equal(output.edits.length, 1);
});

test('cleanup is bounded and reports partial work instead of claiming invalid code is repaired', () => {
  const output = clean(String.raw`window\.value;`.repeat(300));
  assert.equal(output.limited, true);
  assert.ok(output.edits.length > 0 && output.edits.length < 300);
  assert.equal(output.parsed, false);
  assert.ok(output.syntaxErrors[0].hint);
});

test('syntax errors in decoded layers are distinguished from exact original source positions', () => {
  const report = decoder.analyzeSync(`eval('const value = ;');`);
  const error = report.metadata.syntaxErrors?.[0];
  assert.ok(error?.layerId);
  assert.equal(error.approximate, true);
  assert.equal(error.site.column, 14);
  assert.match(error.frame.text, /const value = ;/);
});

test('the cleaning worker returns a preview and never executes input', async () => {
  const source = String.raw`globalThis.__cleanupExecuted = true; window\.value;`;
  const pieces = [];
  await formatWorkerRequest({deobfuscated: {code: source, layers: []}, inputKind: 'clean-source'}, piece => pieces.push(piece));
  assert.equal(pieces.length, 1);
  assert.match(pieces[0].code, /window\.value/);
  assert.equal(pieces[0].cleanup?.edits.length, 1);
  assert.equal(globalThis.__cleanupExecuted, undefined);
});

test('CLI cleanup emits the edited code and points to remaining syntax errors on stderr', () => {
  const cli = fileURLToPath(new URL('../bin/jsdecoder.js', import.meta.url));
  const source = String.raw`window\.value; const bad = ;`;
  const result = spawnSync(process.execPath, [cli, 'clean', '-'], {input: source, encoding: 'utf8', timeout: 10000});
  assert.equal(result.status, 1);
  assert.equal(result.stdout.trim(), 'window.value; const bad = ;');
  assert.match(result.stderr, /Unexpected token/);
  assert.match(result.stderr, /\^/);
  const json = spawnSync(process.execPath, [cli, 'clean', '-', '--json'], {input: source, encoding: 'utf8', timeout: 10000});
  assert.equal(JSON.parse(json.stdout).syntaxErrors.length, 1);
});

test('CLI analysis shows the actual syntax error and source frame, including copy-escape hints', () => {
  const cli = fileURLToPath(new URL('../bin/jsdecoder.js', import.meta.url));
  const result = spawnSync(process.execPath, [cli, 'analyze', '-'], {input: String.raw`window\.value`, encoding: 'utf8', timeout: 10000});
  assert.equal(result.status, 0);
  assert.match(result.stderr, /copy\/paste/);
  assert.match(result.stderr, /window\\.value/);
  assert.match(result.stderr, /\^/);
});
