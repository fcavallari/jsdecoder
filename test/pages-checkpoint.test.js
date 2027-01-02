import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { selectCheckpoint, verifyCheckpoint } from '../scripts/pages-checkpoint.mjs';

const repository = 'fcavallari/jsdecoder';
const sha = 'a'.repeat(40);
const run = (id, overrides = {}) => ({ id, head_sha: sha, head_branch: 'main', conclusion: 'success', status: 'completed', path: '.github/workflows/pages.yml', head_repository: { full_name: repository }, ...overrides });
const artifact = (id, name = 'stable-pages', overrides = {}) => ({ id, name, expired: false, ...overrides });
const verified = { name: 'Verify published decoder', conclusion: 'success' };

function api(runs, artifacts = {}, jobs = {}) {
  const calls = [];
  const get = async path => {
    calls.push(path);
    if (path.includes('/workflows/pages.yml/runs?')) return { workflow_runs: runs };
    const id = Number(path.match(/\/runs\/(\d+)\//)?.[1]);
    if (path.includes('/artifacts?')) return { artifacts: artifacts[id] ?? [] };
    if (path.includes('/jobs?')) return { jobs: jobs[id] ?? [verified] };
    throw new Error(`Unexpected API path: ${path}`);
  };
  return { get, calls };
}

test('checkpoint is the newest verified immutable artifact, not the current workflow', async () => {
  const { get } = api([run(30), run(20), run(10)], { 20: [artifact(200)], 10: [artifact(100)] });
  assert.deepEqual(await selectCheckpoint({ repository, currentRunId: 30, get }), { runId: 20, artifactId: 200, artifactName: 'stable-pages', sha });
});

test('bootstrap accepts a retained Pages archive only after published smoke tests passed', async () => {
  const { get } = api([run(20), run(10)], { 20: [artifact(200, 'github-pages')], 10: [artifact(100, 'github-pages')] }, { 20: [{ ...verified, conclusion: 'failure' }] });
  assert.equal((await selectCheckpoint({ repository, currentRunId: 30, get })).runId, 10);
});

test('a long-retained stable archive takes precedence over the short-lived Pages upload', async () => {
  const { get } = api([run(10)], { 10: [artifact(101, 'github-pages'), artifact(100)] });
  assert.equal((await selectCheckpoint({ repository, currentRunId: 30, get })).artifactId, 100);
});

test('expired archives and runs without a published verification are not stable checkpoints', async () => {
  const { get } = api([run(20), run(10)], { 20: [artifact(200, 'stable-pages', { expired: true })], 10: [artifact(100)] }, { 10: [] });
  await assert.rejects(selectCheckpoint({ repository, currentRunId: 30, get }), /No verified.*checkpoint/i);
});

test('failed, in-progress, foreign-repository and non-main runs cannot supply a checkpoint', async () => {
  const rejected = [run(50, { conclusion: 'failure' }), run(40, { status: 'in_progress' }), run(30, { head_repository: { full_name: 'other/repo' } }), run(20, { head_branch: 'feature' })];
  const { get, calls } = api([...rejected, run(10)], { 10: [artifact(100)] });
  assert.equal((await selectCheckpoint({ repository, currentRunId: 60, get })).runId, 10);
  assert.equal(calls.some(path => /\/runs\/(?:40|30|20)\//.test(path)), false);
});

test('a failed candidate can retain a verified backup of the earlier stable revision', async () => {
  const backup = `github-pages-rollback-${sha}`;
  const { get } = api([run(20, { conclusion: 'failure', head_sha: 'b'.repeat(40) }), run(10)], { 20: [artifact(200, backup)], 10: [artifact(100, 'github-pages', { expired: true })] }, { 20: [{ name: 'Prepare verified rollback checkpoint', conclusion: 'success' }] });
  assert.deepEqual(await selectCheckpoint({ repository, currentRunId: 30, get }), { runId: 20, artifactId: 200, artifactName: backup, sha });
});

test('a backup from an unsuccessful checkpoint preparation cannot be selected', async () => {
  const { get } = api([run(20, { conclusion: 'failure' })], { 20: [artifact(200, `github-pages-rollback-${sha}`)] }, { 20: [{ name: 'Prepare verified rollback checkpoint', conclusion: 'failure' }] });
  await assert.rejects(selectCheckpoint({ repository, currentRunId: 30, get }), /No verified.*checkpoint/i);
});

test('checkpoint discovery paginates rather than guessing an unverified fallback', async () => {
  let pages = 0;
  const get = async path => {
    if (path.includes('/workflows/')) {
      pages++;
      return { workflow_runs: path.includes('page=2') ? [run(10)] : Array.from({ length: 100 }, (_, i) => run(200 + i, { conclusion: 'failure' })) };
    }
    if (path.includes('/artifacts?')) return { artifacts: [artifact(100)] };
    return { jobs: [verified] };
  };
  assert.equal((await selectCheckpoint({ repository, currentRunId: 400, get })).artifactId, 100);
  assert.equal(pages, 2);
});

test('ambiguous artifacts and invalid revision metadata fail closed', async () => {
  const duplicates = api([run(10)], { 10: [artifact(100), artifact(101)] });
  await assert.rejects(selectCheckpoint({ repository, currentRunId: 30, get: duplicates.get }), /Ambiguous/);
  const invalid = api([run(10, { head_sha: 'invalid' })], { 10: [artifact(100)] });
  await assert.rejects(selectCheckpoint({ repository, currentRunId: 30, get: invalid.get }), /No verified.*checkpoint/i);
});

test('API errors stop checkpoint preparation instead of publishing without a rollback target', async () => {
  await assert.rejects(selectCheckpoint({ repository, currentRunId: 30, get: async () => { throw new Error('HTTP 403'); } }), /HTTP 403/);
});

async function withArchive(html, fn) {
  const directory = await mkdtemp(join(tmpdir(), 'pages-checkpoint-'));
  try {
    await writeFile(join(directory, 'index.html'), html);
    const archive = join(directory, 'artifact.tar');
    execFileSync('tar', ['-cf', archive, '-C', directory, './index.html']);
    await fn(archive);
  } finally { await rm(directory, { recursive: true, force: true }); }
}

test('archive verification checks the deployed revision and preserves the exact tar digest', async () => {
  await withArchive(`<meta name="jsdecoder-revision" content="${sha}">`, async archive => {
    const checkpoint = await verifyCheckpoint(archive, sha);
    assert.match(checkpoint.tarSha256, /^[a-f0-9]{64}$/);
    assert.equal(checkpoint.sha, sha);
    assert.deepEqual(await verifyCheckpoint(archive, sha, checkpoint.tarSha256), checkpoint);
    await assert.rejects(verifyCheckpoint(archive, 'b'.repeat(40)), /revision/i);
    await assert.rejects(verifyCheckpoint(archive, sha, '0'.repeat(64)), /digest/i);
  });
});

test('missing or duplicate revision markers cannot become a rollback archive', async () => {
  for (const html of ['<h1>old site</h1>', `<meta name="jsdecoder-revision" content="${sha}"><meta name="jsdecoder-revision" content="${sha}">`]) {
    await withArchive(html, archive => assert.rejects(verifyCheckpoint(archive, sha), /revision/i));
  }
});
