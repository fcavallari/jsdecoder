import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyze, analyzeSync } from '../src/index.js';

const cli = fileURLToPath(new URL('../bin/jsdecoder.js', import.meta.url));

test('API and CLI share coverage reasons for the same valid UTF-8 input', async () => {
  for (const [source, reason] of [
    ['document.body.innerHTML = runtimeMarkup;', 'incomplete_generated_html'],
    [`<?php echo '<script>const flag = true;</script>'; ?>`, 'php_not_analyzed'],
    [`eval("const = ;");`, 'invalid_decoded_layer'],
  ]) {
    const expected = analyzeSync(source).coverage;
    assert.deepEqual(expected, { state: 'partial', reasons: [reason, 'limited_confidence'], observedBytes: Buffer.byteLength(source) });
    assert.deepEqual((await analyze(source)).coverage, expected);
    const result = spawnSync(process.execPath, [cli, 'analyze', '-', '--json'], { input: source, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout).coverage, expected);
  }
});

test('async analysis exposes its own limits in structured coverage', async () => {
  const source = '<script>0</script>'.repeat(513);
  assert.equal(analyzeSync(source).coverage.state, 'parsed');
  const report = await analyze(source);
  assert.equal(report.verdict.confidence, 'medium');
  assert.deepEqual(report.coverage, {
    state: 'partial', reasons: ['encrypted_string_script_limit', 'limited_confidence'], observedBytes: Buffer.byteLength(source),
  });
});

test('one external destination retains distinct loader, generated markup, and layer origins', () => {
  const source = `import './shared.js';
export * from './shared.js';
new Worker('./shared.js');
import('./shared.js');
document.write('<script src="./shared.js"></script><script src="./shared.js"></script>');
document.writeln('<script type="module">import "./shared.js";</script>');`;
  const report = analyzeSync(source);
  assert.deepEqual(report.input.externalScripts, ['./shared.js']);
  const [{ specifier, origins }] = report.input.externalScriptReferences;
  assert.equal(specifier, './shared.js');
  assert.deepEqual(origins.map(({ via }) => via), ['import', 'reexport', 'Worker', 'import()', 'document.write', 'document.write', 'import']);
  assert.deepEqual(origins.slice(0, 4).map(({ start, end }) => source.slice(start, end)), [
    "'./shared.js'", "'./shared.js'", "new Worker('./shared.js')", "import('./shared.js')",
  ]);
  assert.deepEqual(origins.slice(4, 6).map(({ line, approximate, markupSite }) => [line, approximate, markupSite.start]), [
    [5, true, 13], [5, true, 48],
  ]);
  const layerOrigin = origins.at(-1);
  const layer = report.deobfuscated.layers.find(({ id }) => id === layerOrigin.parentLayer);
  assert.equal(layer.originalCode.slice(layerOrigin.start, layerOrigin.end), '"./shared.js"');
});

test('HTML uses original attribute locations and anchors nested srcdoc origins conservatively', () => {
  const source = [
    '<script src="./a&amp;b.js"></script>',
    '<iframe srcdoc="&lt;script src=&quot;./a&amp;amp;b.js&quot;&gt;&lt;/script&gt;"></iframe>',
  ].join('\n');
  const report = analyzeSync(source);
  const [{ specifier, origins }] = report.input.externalScriptReferences;
  assert.equal(specifier, './a&b.js');
  assert.equal(origins.length, 2);
  assert.equal(source.slice(origins[0].start, origins[0].end), './a&amp;b.js');
  assert.equal(origins[0].line, 1);
  assert.equal(origins[1].approximate, true);
  assert.match(source.slice(origins[1].start, origins[1].end), /^&lt;script src=/);
  assert.deepEqual(origins[1].markupSite.path, [13, 25]);
});

test('alternative HTML readings keep distinct destinations at the same approximate site', () => {
  const markup = '<iframe srcdoc="&lt;script src=&quot;./a&nbsp;b.js&quot;&gt;&lt;/script&gt;"></iframe><svg><title><!--</title></svg>';
  const report = analyzeSync(`document.write(${JSON.stringify(markup)});`);
  assert.deepEqual(report.input.externalScripts, ['./a\u00a0b.js', './a b.js']);
  assert.ok(report.input.externalScriptReferences.every(({ origins }) =>
    origins.length === 1 && origins[0].via === 'document.write' && origins[0].approximate));
});

test('PHP output keeps provenance without presenting generated offsets as source lines', () => {
  const source = `<?php echo '<script src="./printed.js"></script>'; ?>
<script src="./provided.js"></script>`;
  const report = analyzeSync(source);
  const reference = report.input.externalScriptReferences.find(({ specifier }) => specifier === './printed.js');
  const printed = reference.origins.find(({ via }) => via === 'PHP output, script src');
  assert.equal(printed.approximate, true);
  assert.equal(printed.line, undefined);
  assert.deepEqual(printed.markupSite, { start: 13, end: 25 });
  const provided = report.input.externalScriptReferences.find(({ specifier }) => specifier === './provided.js');
  assert.equal(provided.origins[0].line, 2);
  assert.equal(source.slice(provided.origins[0].start, provided.origins[0].end), './provided.js');
});

test('a dependency rediscovered during rewriting keeps its original layer origin', () => {
  const layer = "const tbl = { abcde: (a,b) => a+b }; import('./keep.js'); import(tbl.abcde('./','calc.js'))";
  const report = analyzeSync(`eval(${JSON.stringify(layer)});`);
  const [keep, calc] = report.input.externalScriptReferences;
  assert.deepEqual(report.input.externalScripts, ['./keep.js', './calc.js']);
  assert.equal(keep.origins.length, 1);
  assert.equal(keep.origins[0].parentLayer, report.deobfuscated.layers[0].id);
  assert.equal(keep.origins[0].approximate, undefined);
  assert.equal(calc.origins[0].approximate, true);
  assert.equal(calc.origins[0].site.pass, 1);
});

test('input HTML, static imports, and rule targets consume one report-wide specifier budget', () => {
  const html = `./${'a'.repeat(400000)}.js`;
  const imported = `./${'b'.repeat(400000)}.js`;
  const source = `<script src="${html}"></script><script type="module">
    import ${JSON.stringify(imported)};
    import(${JSON.stringify(imported)});
    new Worker('./' + 'c'.repeat(400000) + '.js');
    import('./tail.js');
  </script>`;
  const report = analyzeSync(source);
  assert.deepEqual(report.input.externalScripts, [html, imported, './tail.js']);
  assert.equal(report.input.externalScriptReferences[1].origins.length, 2);
  assert.equal(report.input.externalScriptsTruncated, true);
  assert.ok(report.coverage.reasons.includes('external_script_limit'));
});

test('the external origin cap preserves destinations and reports that locations are missing', () => {
  const source = "import('./many.js');\n".repeat(1002) + "import('./last.js');";
  const report = analyzeSync(source);
  assert.deepEqual(report.input.externalScripts, ['./many.js', './last.js']);
  assert.equal(report.input.externalScriptsTruncated, undefined);
  assert.equal(report.input.externalScriptOriginsTruncated, true);
  assert.equal(report.input.externalScriptReferences[0].origins.length, 1000);
  assert.deepEqual(report.input.externalScriptReferences[1].origins, []);
  assert.deepEqual(report.coverage.reasons, ['external_scripts_not_analyzed', 'external_script_origin_limit', 'limited_confidence']);
});
