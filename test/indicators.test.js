import test from 'node:test';
import assert from 'node:assert/strict';
import { extractIndicators, defang } from '../src/indicators.js';

test('property chains in code are not reported as domains', () => {
  const source = "channel.addEventListener('message', (event) => { use(event.data); });\n" +
    'fetch(beacon, { body: document.cookie }); loader.src = x + Date.now(); document.head.appendChild(loader); window.top.location;';
  assert.deepEqual(extractIndicators(source).domains, []);
});

test('domains named in strings are reported even without a scheme', () => {
  const source = "var host = 'cdn.evil-example.com'; var other = \"stats.example.ru\"; connect(`pool.example.xyz`);";
  assert.deepEqual(extractIndicators(source).domains, ['cdn.evil-example.com', 'stats.example.ru', 'pool.example.xyz']);
});

test('file names and member chains inside strings are not domains', () => {
  const source = "load('jquery.min.js'); load('style.css'); const s = 'window.top'; const f = 'readme.md'; const z = 'backup.zip';";
  assert.deepEqual(extractIndicators(source).domains, []);
});

test('hosts of URLs are always reported, whatever their TLD', () => {
  const report = extractIndicators("fetch('https://c2.internal.corp/x'); new WebSocket('wss://relay.example.zzz:8443/s');");
  assert.deepEqual(report.domains, ['c2.internal.corp', 'relay.example.zzz']);
  assert.deepEqual(report.websocketUrls, ['wss://relay.example.zzz:8443/s']);
});

test('protocol-relative URLs are reported', () => {
  const report = extractIndicators('document.write("<script src=//evil.example/x.js></script>");');
  assert.deepEqual(report.domains, ['evil.example']);
});

test('defang makes indicators safe to paste', () => {
  assert.equal(defang('https://evil.example.com/a?b=1'), 'hxxps://evil[.]example[.]com/a?b=1');
  assert.equal(defang('wss://c2.example.net:8443'), 'wxx://c2[.]example[.]net:8443');
  assert.equal(defang('192.0.2.4'), '192[.]0[.]2[.]4');
  assert.equal(defang('evil.example.com'), 'evil[.]example[.]com');
});
