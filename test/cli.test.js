import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../bin/jsdecoder.js', import.meta.url));

async function inTempDir(run) {
  const directory = await mkdtemp(join(tmpdir(), 'jsdecoder-cli-'));
  try {
    await run(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function invoke(args, input) {
  return spawnSync(process.execPath, [cli, ...args], {
    input,
    encoding: 'utf8',
    timeout: 10_000,
  });
}

test('analyzes a UTF-8 source file and renders the report', async () => {
  await inTempDir(async (directory) => {
    const sourcePath = join(directory, 'sample.js');
    await writeFile(sourcePath, "fetch('https://example.test/data');", 'utf8');
    const result = invoke(['analyze', sourcePath]);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /network-request/);
    assert.match(result.stderr, /invalid Base64/);
    assert.ok(!result.stdout.includes('invalid Base64'));
  });
});

test('reads source from stdin and emits parseable JSON with --json', () => {
  const result = invoke(['analyze', '-', '--json'], "fetch('https://example.test/data');");
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.sourceBytes, Buffer.byteLength("fetch('https://example.test/data');"));
  assert.ok(report.findings.some((finding) => finding.ruleId === 'network-request'));
});

test('writes analysis diagnostics to stderr while keeping JSON reports intact', () => {
  const source = 'const broken = ;';
  const human = invoke(['analyze', '-'], source);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /Risk:/);
  assert.ok(!human.stdout.includes('parse error'));
  assert.match(human.stderr, /parse error/);

  const json = invoke(['analyze', '-', '--json'], source);
  assert.equal(json.status, 0, json.stderr);
  assert.ok(JSON.parse(json.stdout).diagnostics.some((item) => item.includes('parse')));
  assert.equal(json.stderr, '');
});

test('rejects unknown command-line flags with usage on stderr', () => {
  const result = invoke(['analyze', '--mystery'], 'const x = 1;');
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /Usage: jsdecoder/);
  assert.ok(!result.stderr.includes('ENOENT'));
});

test('returns exit code 2 and a concise diagnostic when source exceeds the limit', async () => {
  await inTempDir(async (directory) => {
    const sourcePath = join(directory, 'large.js');
    await writeFile(sourcePath, Buffer.alloc(2 * 1024 * 1024 + 1, 0x61));
    const result = invoke(['analyze', sourcePath, '--json']);
    assert.equal(result.status, 2);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /2 MiB/);
    assert.ok(!result.stderr.includes(' at '));
  });
});

test('treats submitted JavaScript as data and never executes it', () => {
  const source = 'eval((process.stdout.write("JSDECODER_SOURCE_EXECUTED"), "1"));';
  const result = invoke(['analyze', '-', '--json'], source);
  assert.equal(result.status, 0, result.stderr);
  assert.ok(!result.stdout.includes('JSDECODER_SOURCE_EXECUTED'));
  assert.ok(!result.stderr.includes('JSDECODER_SOURCE_EXECUTED'));
  assert.ok(JSON.parse(result.stdout).findings.some((finding) => finding.ruleId === 'dynamic-execution'));
});

test('beautify and decode commands consume source and produce text output', async () => {
  const beautified = invoke(['beautify', '-'], 'const x={a:1};');
  assert.equal(beautified.status, 0, beautified.stderr);
  assert.match(beautified.stdout, /const x/);
  const decoded = invoke(['decode', '-'], "const payload = 'SGVsbG8gZnJvbSBzdGF0aWMgZGF0YQ==';");
  assert.equal(decoded.status, 0, decoded.stderr);
  assert.match(decoded.stdout, /Hello from static data/);
});
