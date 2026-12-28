import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { defangedReport, defangScriptSpecifier, originLabel, reportIndicatorGroups } from '../src/report-view.js';

const cli = fileURLToPath(new URL('../bin/jsdecoder.js', import.meta.url));

test('report display includes relative-only dependencies and formats nested layer origins', () => {
  const origin = { via: 'import()', parentLayer: 2, approximate: true, site: { start: 4 } };
  const report = {
    input: { externalScripts: ['./local.js'], externalScriptReferences: [{ specifier: './local.js', origins: [origin] }] },
    indicators: {},
  };
  const groups = reportIndicatorGroups(report, true);
  assert.equal(groups.reduce((total, { items }) => total + items.length, 0), 1);
  assert.deepEqual(groups.at(-1).items, [{ value: './local.js', origins: [origin] }]);
  assert.equal(originLabel(origin), 'import() · decoded layer 2, near offset 4');
  assert.equal(originLabel({ ...origin, site: { ...origin.site, pass: 1 } }), 'import() · decoded layer 2, rewrite 1, near offset 4');
});

test('defanged report exports keep destination fields in sync and preserve the original report', () => {
  const specifiers = ['https://example.test/main.js', '//cdn.example.test/module.js', './local.js', '/scripts/file.js', 'pkg.js'];
  const expected = ['hxxps://example[.]test/main.js', '//cdn[.]example[.]test/module.js', './local.js', '/scripts/file.js', 'pkg.js'];
  const report = {
    input: { externalScripts: specifiers, externalScriptReferences: specifiers.map((specifier) => ({ specifier, origins: [{ via: 'import', line: 1 }] })) },
    coverage: { state: 'partial', reasons: ['external_scripts_not_analyzed'] },
    indicators: { urls: [specifiers[0]] },
    deobfuscated: { code: `import '${specifiers[0]}';`, layers: [{ code: `import '${specifiers[1]}';` }] },
  };
  const display = reportIndicatorGroups(report, true);
  const exported = JSON.parse(JSON.stringify(defangedReport(report)));
  assert.deepEqual(display.at(-1).items.map(({ value }) => value), expected);
  assert.deepEqual(exported.input.externalScripts, expected);
  assert.deepEqual(exported.input.externalScriptReferences.map(({ specifier }) => specifier), expected);
  assert.deepEqual(exported.input.externalScriptReferences.map(({ origins }) => origins), report.input.externalScriptReferences.map(({ origins }) => origins));
  assert.deepEqual(exported.coverage, report.coverage);
  assert.deepEqual(exported.deobfuscated, report.deobfuscated);
  assert.equal(report.input.externalScripts[0], 'https://example.test/main.js');
  assert.equal(report.input.externalScriptReferences[0].specifier, 'https://example.test/main.js');
});

test('defang neutralizes explicit network schemes without authority slashes', () => {
  assert.equal(defangScriptSpecifier('https:example.test/script.js'), 'hxxps:example[.]test/script.js');
  assert.equal(defangScriptSpecifier('\u0000\tWS:example.test/socket'), '\u0000\twx:example[.]test/socket');
  assert.equal(defangScriptSpecifier('ht\ttps://example.test/mod\rule.js'), 'hxxps://example[.]test/module.js');
  assert.equal(defangScriptSpecifier('\t./relative.js'), '\t./relative.js');
  assert.equal(defangScriptSpecifier('./re\tlative.js'), './re\tlative.js');
});

test('CLI lists relative-only dependencies and defangs absolute script references in JSON', () => {
  const human = spawnSync(process.execPath, [cli, 'analyze', '-', '--defang'], {
    input: "import './local.js';", encoding: 'utf8',
  });
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /Scripts outside the analysis: 1\n {2}\.\/local\.js/);
  const json = spawnSync(process.execPath, [cli, 'analyze', '-', '--json', '--defang'], {
    input: "import 'https://example.test/main.js'; import './local.js';", encoding: 'utf8',
  });
  assert.equal(json.status, 0, json.stderr);
  const report = JSON.parse(json.stdout);
  assert.deepEqual(report.input.externalScripts, ['hxxps://example[.]test/main.js', './local.js']);
  assert.deepEqual(report.input.externalScriptReferences.map(({ specifier }) => specifier), report.input.externalScripts);
  assert.match(report.deobfuscated.code, /https:\/\/example\.test\/main\.js/);
});

test('CLI text retains distinct origins when two destinations defang to the same text', () => {
  const result = spawnSync(process.execPath, [cli, 'analyze', '-', '--defang'], {
    input: "import 'https://example.test/module.js';\nnew Worker('HTTPS://example.test/module.js');", encoding: 'utf8',
  });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Scripts outside the analysis: 2\n {2}hxxps:\/\/example\[\.\]test\/module\.js\n {4}import · line 1, column \d+\n {2}hxxps:\/\/example\[\.\]test\/module\.js\n {4}Worker · line 2/);
});
