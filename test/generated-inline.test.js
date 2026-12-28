import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeSync as analyze } from '../src/index.js';

const cli = fileURLToPath(new URL('../bin/jsdecoder.js', import.meta.url));
const inline = (code, attributes = '') => `<script${attributes ? ` ${attributes}` : ''}>${code}</script>`;
const frame = (html, attributes = '') => {
  const srcdoc = html.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  return `<iframe ${attributes ? `${attributes} ` : ''}srcdoc="${srcdoc}"></iframe>`;
};
const moduleScript = (file) => inline(`import './${file}.js';`, 'type="module"');

test('document writes analyze complete classic and module script bodies with call origins', () => {
  const shared = "import('./shared.js');";
  const report = analyze(`
document.write(${JSON.stringify(inline(shared) + inline(shared, 'type="module"'))});
document.writeln(...[${JSON.stringify(moduleScript('written'))}]);
  `);
  assert.deepEqual(report.input.externalScripts, ['./shared.js', './written.js']);
  assert.deepEqual(report.deobfuscated.layers.map(({ via, line, originalCode }) => [via, line, originalCode]), [
    ['document.write', 2, shared],
    ['document.write', 2, shared],
    ['document.writeln', 3, "import './written.js';"],
  ]);
  assert.equal(report.input.incompleteGeneratedHTML, undefined);
});

test('connected iframe srcdoc analyzes the effective inline body, including recognized nested frames', () => {
  const report = analyze(`
    const iframe = document.createElement('iframe');
    iframe.srcdoc = ${JSON.stringify(moduleScript('stale'))};
    iframe.setAttribute('srcdoc', ${JSON.stringify(frame(moduleScript('current'), 'sandbox="allow-scripts"'))});
    document.body.append(iframe);
    const detached = document.createElement('iframe');
    detached.srcdoc = ${JSON.stringify(moduleScript('detached'))};
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js']);
  assert.equal(report.deobfuscated.layers.length, 1);
  assert.equal(report.deobfuscated.layers[0].via, 'iframe.srcdoc');
});

test('generated iframe srcdoc preserves nonbreaking spaces decoded into inline JavaScript', () => {
  const markup = '<iframe srcdoc="&lt;script type=&quot;module&quot;&gt;import &quot;./a&nbsp;b.js&quot;;&lt;/script&gt;"></iframe>';
  const report = analyze(`document.write(${JSON.stringify(markup)});`);
  assert.deepEqual(report.input.externalScripts, ['./a\u00a0b.js']);
  assert.equal(report.deobfuscated.layers[0].originalCode, 'import "./a\u00a0b.js";');
});

test('connected iframe srcdoc honors the effective sandbox attribute for inline analysis', () => {
  const report = analyze(`
    const blocked = document.createElement('iframe');
    blocked.setAttribute('sandbox', '');
    blocked.srcdoc = ${JSON.stringify(moduleScript('blocked'))};
    document.body.append(blocked);

    const tokenList = document.createElement('iframe');
    tokenList.sandbox.value = '';
    tokenList.srcdoc = ${JSON.stringify(moduleScript('blocked-by-token-list'))};
    document.body.append(tokenList);

    const allowed = document.createElement('iframe');
    allowed.setAttribute('sandbox', '');
    allowed.srcdoc = ${JSON.stringify(moduleScript('allowed'))};
    allowed.removeAttribute('sandbox');
    document.body.append(allowed);

    const uncertain = document.createElement('iframe');
    uncertain.setAttribute('sandbox', runtimeTokens);
    uncertain.srcdoc = ${JSON.stringify(moduleScript('unproven'))};
    document.body.append(uncertain);

    const unknownAttribute = document.createElement('iframe');
    unknownAttribute.setAttribute(runtimeKey, '');
    unknownAttribute.srcdoc = ${JSON.stringify(moduleScript('unknown-attribute'))};
    document.body.append(unknownAttribute);
  `);
  assert.deepEqual(report.input.externalScripts, ['./allowed.js']);
  assert.equal(report.deobfuscated.layers.length, 1);
  assert.equal(report.input.incompleteGeneratedHTML, true);
});

test('unresolved markup at recognized fragment insertion reports partial coverage', () => {
  for (const source of [
    'document.body.innerHTML = runtimeMarkup;',
    'document.body.insertAdjacentHTML("beforeend", runtimeMarkup);',
  ]) {
    const report = analyze(source);
    assert.equal(report.input.incompleteGeneratedHTML, true, source);
    assert.equal(report.verdict.confidence, 'medium', source);
  }
  assert.equal(analyze('someObject.innerHTML = runtimeMarkup;').input.incompleteGeneratedHTML, undefined);
  assert.equal(analyze('document.body.innerHTML = null;').input.incompleteGeneratedHTML, undefined);
  assert.equal(analyze('document.body.insertAdjacentHTML("beforeend");').input.incompleteGeneratedHTML, undefined);
});

test('CLI JSON distinguishes unresolved inline Text from incomplete generated HTML', () => {
  const run = spawnSync(process.execPath, [cli, 'analyze', '-', '--json'], {
    input: `const script = document.createElement('script');
      script.appendChild(document.createTextNode(runtimeText));
      document.body.append(script);
      document.body.innerHTML = runtimeMarkup;`,
    encoding: 'utf8',
  });
  assert.equal(run.status, 0, run.stderr);
  const report = JSON.parse(run.stdout);
  assert.equal(report.verdict.confidence, 'medium');
  assert.equal(report.input.unresolvedDOMInlineScripts, true);
  assert.equal(report.input.incompleteGeneratedHTML, true);
  assert.deepEqual(report.coverage.reasons, ['unresolved_dom_inline_script', 'incomplete_generated_html', 'limited_confidence']);
});

test('generated fragments analyze active iframe srcdoc and skip direct fragment scripts', () => {
  const report = analyze(`
    document.body.innerHTML = ${JSON.stringify(moduleScript('inert') + frame(moduleScript('inner')))};
    document.querySelector('#outer').outerHTML = ${JSON.stringify(frame(moduleScript('outer')))};
    document.querySelector('#adjacent').insertAdjacentHTML('beforeend', ${JSON.stringify(frame(moduleScript('adjacent')))});
  `);
  assert.deepEqual(report.input.externalScripts, ['./inner.js', './outer.js', './adjacent.js']);
  assert.deepEqual(report.deobfuscated.layers.map(({ via }) => via), ['innerHTML', 'outerHTML', 'insertAdjacentHTML']);
  assert.equal(report.input.incompleteGeneratedHTML, undefined);
});

test('generated markup excludes inert inline bodies and gives present src precedence', () => {
  const html = [
    `<template>${moduleScript('templated')}${frame(moduleScript('templated-frame'))}</template>`,
    `<textarea>${moduleScript('textarea')}</textarea>`,
    `<noscript>${moduleScript('noscript')}</noscript>`,
    frame(moduleScript('sandboxed'), 'sandbox="allow-forms"'),
    frame(moduleScript('sandboxed-nbsp'), 'sandbox="allow-scripts&nbsp;allow-forms"'),
    inline("import('./padded-module.js');", 'type=" module "'),
    inline("import('./inert-type.js');", 'type="application/json"'),
    inline("import('./external-body.js');", 'type="module" src="./external.js"'),
    inline("import('./empty-src.js');", 'type="module" src=""'),
    moduleScript('active'),
  ].join('');
  const report = analyze(`document.write(${JSON.stringify(html)});`);
  assert.deepEqual(report.input.externalScripts, ['./external.js', './active.js']);
  assert.equal(report.deobfuscated.layers.length, 1);
  assert.match(report.deobfuscated.layers[0].originalCode, /active\.js/);
});

test('document writes recover scripts inside select elements', () => {
  const markup = `<select><option>Item</option>${moduleScript('inside-select')}</select>`;
  const report = analyze(`document.write(${JSON.stringify(markup)});`);
  assert.deepEqual(report.input.externalScripts, ['./inside-select.js']);
  assert.equal(report.deobfuscated.layers.length, 1);
});

test('unfinished and unsupported generated scripts report partial coverage in the verdict and CLI JSON', () => {
  for (const markup of ["<script type=module>import './unclosed.js';", '<script>const cutOff = 1;</script', `<svg>${inline('const svg = 1;')}</svg>`]) {
    const source = `document.write(${JSON.stringify(markup)});`;
    const report = analyze(source);
    assert.deepEqual(report.input.externalScripts, [], markup);
    assert.deepEqual(report.deobfuscated.layers, [], markup);
    assert.equal(report.verdict.confidence, 'medium', markup);
    assert.equal(report.input.incompleteGeneratedHTML, true, markup);
    assert.match(report.verdict.reasons.join(), /generated HTML/);
  }
  let markup = moduleScript('deep');
  for (let depth = 0; depth < 5; depth++) markup = frame(markup);
  const run = spawnSync(process.execPath, [cli, 'analyze', '-', '--json'], {
    input: `document.write(${JSON.stringify(markup)});`,
    encoding: 'utf8',
  });
  assert.equal(run.status, 0, run.stderr);
  const report = JSON.parse(run.stdout);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.incompleteGeneratedHTML, true);
  assert.equal(report.coverage.state, 'partial');
  assert.ok(report.coverage.reasons.includes('incomplete_generated_html'));
});

test('generated inline scripts share the markup scan limit', () => {
  const report = analyze(`
    const padding = ' '.repeat(400000);
    document.write(padding, ${JSON.stringify(moduleScript('first'))});
    document.write(padding, ${JSON.stringify(moduleScript('second'))});
    document.write(padding, ${JSON.stringify(moduleScript('past-budget'))});
  `);
  assert.deepEqual(report.input.externalScripts, ['./first.js', './second.js']);
  assert.equal(report.input.incompleteGeneratedHTML, true);
  assert.match(report.verdict.reasons.join(), /analysis budget ran out/i);
});
