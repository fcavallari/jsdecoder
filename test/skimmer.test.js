import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze } from '../src/index.js';

const skimmer = `(function () {
  function target() { return document.querySelector("#wc-stripe-upe-element"); }
  function hide() { target().style.display = "none"; }
  function fields(label) { return document.createElement("input"); }
  function install() {
    hide();
    fields("Card number"); fields("Expiry date"); fields("Security code");
    target().parentNode.insertBefore(form, target());
  }
  function capture() {
    var n = number.value.replace(/ /g, ""), e = expiry.value.trim(), c = cvc.value.trim();
    deliver({ cards: [{ number: n, exp: e, cvv: c }] });
  }
  document.addEventListener("submit", function(event) { event.preventDefault(); capture(); }, true);
  install();
})();`;
const hit = async (s) => (await analyze(s)).findings.find(f => f.id === 'hosted-payment-form-replacement');

test('detects hosted payment form replacement and card capture', async () => {
  const report = await analyze(skimmer);
  assert.equal(report.risk, 'critical');
  assert.ok(await hit(skimmer));
  const html = '<html><script>' + skimmer + '</script></html>';
  const finding = await hit(html);
  assert.ok(finding);
  assert.equal(html.slice(finding.evidence.occurrences[0].start, finding.evidence.occurrences[0].end).startsWith('deliver('), true);
});

test('does not infer card theft from disconnected or benign signals', async () => {
  for (const source of [
    skimmer.replace('target().style.display = "none"', 'target().style.display = "block"'),
    skimmer.replace('event.preventDefault();', ''),
    skimmer.replace('number: n, exp: e, cvv: c', 'number: "4111111111111111", exp: "12/30", cvv: "123"'),
    skimmer.replace('deliver({ cards: [{ number: n, exp: e, cvv: c }] });', 'deliver({token: token.id});'),
    skimmer.replace('\"submit\"', '\"keydown\"'),
    skimmer.replace('number.value.replace(/ /g, \"\")', '() => number.value'),
    '/* ' + skimmer + ' */',
    '<script>' + skimmer.replace('deliver({ cards: [{ number: n, exp: e, cvv: c }] });', '') + '</script><script>deliver({cards:[{number: n, exp: e, cvv: c}]});</script>'
  ]) assert.equal(await hit(source), undefined);
});
