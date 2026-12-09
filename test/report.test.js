import test from 'node:test';
import assert from 'node:assert/strict';
import { createReport, addFinding } from '../src/index.js';

test('creates a JSON-safe report with version and source byte metadata', () => {
  const report = createReport('const x = 1;');
  assert.equal(report.version, 1);
  assert.equal(report.sourceBytes, Buffer.byteLength('const x = 1;'));
  assert.deepEqual(report.findings, []);
  assert.deepEqual(report.metadata, {});
  assert.doesNotThrow(() => JSON.stringify(report));
});

test('adds findings deterministically in insertion order', () => {
  const report = createReport('');
  const first = { ruleId: 'one', message: 'first' };
  const second = { ruleId: 'two', message: 'second' };
  addFinding(report, first);
  addFinding(report, second);
  assert.deepEqual(report.findings, [first, second]);
});

test('keeps caller-provided metadata and findings JSON-serializable', () => {
  const report = createReport('x', { sourceName: 'sample.js' });
  addFinding(report, { ruleId: 'sample', details: { line: 1 } });
  assert.deepEqual(JSON.parse(JSON.stringify(report)), {
    version: 1,
    sourceBytes: 1,
    metadata: { sourceName: 'sample.js' },
    findings: [{ ruleId: 'sample', details: { line: 1 } }]
  });
});

test('rejects values that cannot be represented in a JSON report', () => {
  assert.throws(() => createReport('', { value: 1n }), TypeError);
  const report = createReport('');
  assert.throws(() => addFinding(report, () => {}), TypeError);
});
