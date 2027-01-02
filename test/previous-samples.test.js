import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyzeSync, cleanCopyEscapes } from '../src/index.js';

test('the pasted front_inc fixture maps its remaining structural error back to the original input', () => {
  const source = readFileSync(new URL('./browser/fixtures/front-inc-copy-escapes.txt', import.meta.url), 'utf8');
  const expected = readFileSync(new URL('./browser/fixtures/front-inc-cleaned.txt', import.meta.url), 'utf8');
  const cleaned = cleanCopyEscapes(source);
  assert.equal(cleaned.code, expected);
  assert.equal(cleaned.parsed, false);
  assert.equal(cleaned.edits.length, 11);
  assert.ok(cleaned.edits.every(edit => source.slice(edit.start, edit.end) === edit.before && edit.after === ''));
  assert.equal(cleaned.syntaxErrors.length, 1);
  const error = cleaned.syntaxErrors[0];
  assert.deepEqual(error.location, { line: 2, column: 1959, start: 1992, end: 1993 });
  assert.deepEqual(error.originalLocation, { line: 2, column: 1965, start: 2000, end: 2001 });
  assert.equal(source[error.originalLocation.start], ',');
  assert.equal(expected[error.location.start], ',');
  const again = cleanCopyEscapes(expected);
  assert.equal(again.changed, false);
  assert.equal(again.code, expected);
  assert.equal(again.syntaxErrors[0].message, 'Unexpected token');
});

test('raw CRLF API diagnostics preserve original UTF-16 offsets across multiple HTML scripts', () => {
  const source = '<p>😃 header</p>\r\n<script>\r\nconst a = ;\r\n</script>\r\n<script>const b = ;</script>';
  const report = analyzeSync(source);
  assert.equal(report.metadata.parsed, false);
  assert.equal(report.risk, 'unknown');
  assert.equal(report.metadata.sourceBytes, Buffer.byteLength(source));
  assert.deepEqual(report.metadata.syntaxErrors.map(error => error.location), [
    { line: 3, column: 10, start: source.indexOf(';'), end: source.indexOf(';') + 1 },
    { line: 5, column: 18, start: source.lastIndexOf(';'), end: source.lastIndexOf(';') + 1 },
  ]);
  for (const error of report.metadata.syntaxErrors) {
    assert.equal(error.message, 'Unexpected token');
    assert.equal(error.frame.text[error.frame.caret], ';');
  }
});
