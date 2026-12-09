import test from 'node:test';
import assert from 'node:assert/strict';
import { createReport, addFinding } from '../src/report.js';

test('creates a JSON-safe report with version and source byte metadata', () => {
  const report = createReport('const x = 1;');
  assert.equal(report.version, 1);
  assert.equal(report.metadata.sourceBytes, Buffer.byteLength('const x = 1;'));
  assert.deepEqual(report.findings, []);
  assert.deepEqual(report.metadata, { sourceBytes: 12, parsed: false, diagnostics: [] });
  assert.doesNotThrow(() => JSON.stringify(report));
});

test('adds findings deterministically in insertion order', () => {
  const report = createReport('');
  const first = { id: 'one', title: 'first' };
  const second = { id: 'two', title: 'second' };
  addFinding(report, first);
  addFinding(report, second);
  assert.deepEqual(report.findings, [first, second]);
});

test('keeps caller-provided metadata and findings JSON-serializable', () => {
  const report = createReport('x', { sourceName: 'sample.js' });
  addFinding(report, { id: 'sample', details: { line: 1 } });
  assert.deepEqual(JSON.parse(JSON.stringify(report)), {
    version: 1,
    metadata: { sourceName: 'sample.js', sourceBytes: 1, parsed: false, diagnostics: [] },
    findings: [{ id: 'sample', details: { line: 1 } }]
  });
});

test('rejects values that cannot be represented in a JSON report', () => {
  assert.throws(() => createReport('', { value: 1n }), TypeError);
  const report = createReport('');
  assert.throws(() => addFinding(report, () => {}), TypeError);
});
