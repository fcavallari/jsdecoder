import { appendFile, readFile, stat } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SHA = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const BACKUP = /^github-pages-rollback-([a-f0-9]{40})$/;

async function* items(get, path, key) {
  for (let page = 1; page <= 10; page++) {
    const data = await get(`${path}&per_page=100&page=${page}`);
    if (!Array.isArray(data[key])) throw new Error(`Invalid GitHub response: ${key}`);
    yield* data[key];
    if (data[key].length < 100) return;
  }
  throw new Error('Checkpoint discovery reached its pagination limit');
}

/** Stable content comes from passed live tests, or a verified copy of that content in a later run. */
export async function selectCheckpoint({ repository, currentRunId, get }) {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repository) || !/^\d+$/.test(String(currentRunId))) throw new Error('Invalid checkpoint context');
  const root = `/repos/${repository}/actions`;
  for await (const run of items(get, `${root}/workflows/pages.yml/runs?branch=main&status=completed&exclude_pull_requests=true`, 'workflow_runs')) {
    if (String(run.id) === String(currentRunId) || run.status !== 'completed' ||
        run.head_branch !== 'main' || run.path !== '.github/workflows/pages.yml' || !SHA.test(run.head_sha) ||
        run.head_repository?.full_name?.toLowerCase() !== repository.toLowerCase() || !Number.isSafeInteger(run.id)) continue;
    const artifacts = [];
    for await (const artifact of items(get, `${root}/runs/${run.id}/artifacts?`, 'artifacts')) {
      if (artifact.expired === false && Number.isSafeInteger(artifact.id) &&
          (['stable-pages', 'github-pages'].includes(artifact.name) || BACKUP.test(artifact.name))) artifacts.push(artifact);
    }
    const name = artifacts.some(artifact => artifact.name === 'stable-pages') ? 'stable-pages' : 'github-pages';
    const candidates = run.conclusion === 'success' ? artifacts.filter(artifact => artifact.name === name) : [];
    const backups = artifacts.filter(artifact => BACKUP.test(artifact.name));
    if (!candidates.length && !backups.length) continue;
    if (candidates.length > 1 || backups.length > 1) throw new Error(`Ambiguous checkpoint artifacts in run ${run.id}`);
    let verified = false, prepared = false;
    for await (const job of items(get, `${root}/runs/${run.id}/jobs?filter=latest`, 'jobs')) {
      if (job.name === 'Verify published decoder' && job.conclusion === 'success') verified = true;
      if (job.name === 'Prepare verified rollback checkpoint' && job.conclusion === 'success') prepared = true;
    }
    if (verified && candidates.length) return { runId: run.id, artifactId: candidates[0].id, artifactName: name, sha: run.head_sha };
    if (prepared && backups.length) return { runId: run.id, artifactId: backups[0].id, artifactName: backups[0].name, sha: backups[0].name.match(BACKUP)[1] };
  }
  throw new Error('No verified, retained Pages checkpoint is available; deployment must stop');
}

/** Read only index.html from the tar: never extract or execute a checkpoint's files. */
export async function verifyCheckpoint(archive, sha, expectedDigest) {
  if (!SHA.test(sha) || (expectedDigest !== undefined && !DIGEST.test(expectedDigest))) throw new Error('Invalid checkpoint revision or digest');
  const size = (await stat(archive)).size;
  if (size === 0 || size > 128 * 1024 * 1024) throw new Error('Invalid checkpoint archive size');
  const options = { encoding: 'utf8', maxBuffer: 2 * 1024 * 1024, timeout: 30_000 };
  const paths = execFileSync('tar', ['-tf', archive], options).trim().split('\n');
  if (paths.some(path => path.startsWith('/') || path.split('/').includes('..'))) throw new Error('Invalid checkpoint archive paths');
  const index = paths.filter(path => path === './index.html' || path === 'index.html');
  if (index.length !== 1) throw new Error('Checkpoint must contain one index.html revision marker');
  const html = execFileSync('tar', ['-xOf', archive, index[0]], options);
  const markers = (html.match(/<meta\b[^>]*>/gi) ?? []).filter(tag => /\bname\s*=\s*["']jsdecoder-revision["']/i.test(tag));
  if (markers.length !== 1 || markers[0].match(/\bcontent\s*=\s*["']([^"']*)["']/i)?.[1] !== sha) throw new Error('Checkpoint revision does not match its verified workflow');
  const tarSha256 = createHash('sha256').update(await readFile(archive)).digest('hex');
  if (expectedDigest && tarSha256 !== expectedDigest) throw new Error('Checkpoint tar digest mismatch');
  return { sha, tarSha256 };
}

async function output(values) {
  if (!process.env.GITHUB_OUTPUT) throw new Error('GITHUB_OUTPUT is required');
  await appendFile(process.env.GITHUB_OUTPUT, Object.entries(values).map(([key, value]) => `${key}=${value}\n`).join(''));
}

async function main() {
  if (process.argv[2] === 'select') {
    if (!process.env.GITHUB_TOKEN) throw new Error('GITHUB_TOKEN is required');
    const get = async path => {
      const response = await fetch(`https://api.github.com${path}`, {
        headers: { Authorization: `Bearer ${process.env.GITHUB_TOKEN}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
        signal: AbortSignal.timeout(30_000),
      });
      if (!response.ok) throw new Error(`Checkpoint API request failed: HTTP ${response.status}`);
      return response.json();
    };
    const checkpoint = await selectCheckpoint({ repository: process.env.GITHUB_REPOSITORY, currentRunId: process.env.GITHUB_RUN_ID, get });
    await output({ run_id: checkpoint.runId, artifact_id: checkpoint.artifactId, artifact_name: checkpoint.artifactName, sha: checkpoint.sha });
    console.log(`Checkpoint: run ${checkpoint.runId}, artifact ${checkpoint.artifactId}, revision ${checkpoint.sha}`);
  } else if (process.argv[2] === 'verify') {
    const checkpoint = await verifyCheckpoint(process.argv[3], process.env.CHECKPOINT_SHA, process.env.CHECKPOINT_DIGEST || undefined);
    await output({ tar_sha256: checkpoint.tarSha256 });
    console.log(`Verified checkpoint ${checkpoint.sha}; tar SHA-256 ${checkpoint.tarSha256}`);
  } else throw new Error('Usage: pages-checkpoint.mjs select | verify <artifact.tar>');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
