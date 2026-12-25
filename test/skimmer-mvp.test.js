import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze } from '../src/index.js';

const decoder = `function dec(e,t="#"){const o=e.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-e.length%4)%4),a=Uint8Array.from(atob(o),e=>e.charCodeAt(0)),i=new TextEncoder().encode(t),n=a.map((e,t)=>e^i[t%i.length]);return new TextDecoder().decode(n)}`;
test('folds bounded Base64URL XOR calls only for the recognized decoder', async () => {
  const report = await analyze(decoder + ';var result=dec("V1ZRTRlXUU0N");');
  assert.match(report.deobfuscated.code, /result\s*=\s*["']turn:trn\.["']/);
  for (const code of [
    decoder.replace('e^i[t%i.length]', 'e^i[0]'),
    decoder.replace('e^i[t%i.length]', 'e+i[t%i.length]'),
    decoder + ';dec("W1pZ", dynamicKey)',
  ]) {
    const result = await analyze(code);
    assert.doesNotMatch(result.deobfuscated.code, /["']xyz["']/);
  }
});

const checkout = `function run() {
  const selectors={iframe:'iframe[src*="https://js.stripe.com/v3/elements-inner"]'};
  const cards={iNumber:'#number',iExpiry:'#expiry',iCvc:'#cvc'};
  page.waitElements(selectors).then(({result:{iframe}})=>{
    const replacement=iframe.replaceBy(), doc=new PageDoc(replacement.document());
    doc.writeHTML(html).then(e=>e.waitElements(cards)).then(({result:{iNumber:n,iExpiry:e,iCvc:c}})=>{
      function collect(){ send("send",{card_number:n.getValue(),card_expiry:e.getValue(),card_cvc:c.getValue()}); }
      collect();
    });
  });
}`;
const found = (report,id) => report.findings.some(item => item.id === id);
test('correlates a Stripe iframe replacement with fields passed to a wrapper', async () => {
  const result = await analyze(checkout);
  assert.ok(found(result, 'stripe-checkout-replacement'));
  assert.equal(result.risk, 'critical');
  for (const code of [
    checkout.replace('iframe.replaceBy()', 'other.replaceBy()'),
    checkout.replace('replacement.document()', 'other.document()'),
    checkout.replace('doc.writeHTML', 'other.writeHTML'),
    checkout.replace('card_cvc:c.getValue()', 'card_cvc:other.getValue()'),
    checkout.replace('js.stripe.com', 'example.test'),
  ]) assert.equal(found(await analyze(code), 'stripe-checkout-replacement'), false);
});
test('detects browser dimension comparisons without flagging ordinary layout', async () => {
  assert.ok(found(await analyze('if(window.outerWidth-window.innerWidth>160) act()'), 'anti-debugging'));
  for (const code of [
    'let width=window.outerWidth-window.innerWidth;',
    'if(foo.outerWidth-bar.innerWidth>160) act();',
    'function f(window){if(window.outerWidth-window.innerWidth>160)act()}',
  ]) assert.equal(found(await analyze(code), 'anti-debugging'), false);
});

test('does not model the XOR decoder when browser primitives are shadowed or changed', async () => {
  const value = ';var result=dec("W1pZ");';
  for (const prefix of ['function atob(s){return s}', 'const TextDecoder=Other;', 'Uint8Array.from=other;', 'window.atob=other;']) {
    const result = await analyze(prefix + decoder + value);
    assert.doesNotMatch(result.deobfuscated.code, /result\s*=\s*["']xyz["']/);
  }
});

test('rejects decoders with changed XOR indexing, BigInt or parameter overwrite', async () => {
  for (const body of [
    decoder.replace('i[t%i.length]', 'i[0]'),
    decoder.replace('i[t%i.length]', 'i[evil()]'),
    decoder.replace('charCodeAt(0)', 'charCodeAt(0n)'),
    decoder.replace('{const o=', '{var e=t;const o='),
  ]) {
    const result = await analyze(body + ';var result=dec("W1pZ","ab");');
    assert.doesNotMatch(result.deobfuscated.code, /result\s*=\s*["']:88["']/);
  }
});

test('rejects disconnected or overwritten checkout relationships', async () => {
  for (const code of [
    checkout.replace('e.waitElements(cards)', 'unrelated.waitElements(cards)'),
    checkout.replace('replacement=iframe.replaceBy()', 'replacement=false?iframe.replaceBy():unrelated'),
    checkout.replace("iframe:'iframe[src*=" , "iframe:'div',iframe:'iframe[src*="),
    checkout.replace('card_number:n.getValue()', 'card_number:n.getValue(),card_number:other.getValue()'),
  ]) assert.equal(found(await analyze(code), 'stripe-checkout-replacement'), false);
});
test('does not flag shadowed window or impossible inverse dimension comparisons', async () => {
  for (const code of ['const window={outerWidth:2,innerWidth:1};if(window.outerWidth-window.innerWidth>160)foo()', 'if(window.innerWidth-window.outerWidth>160)foo()'])
    assert.equal(found(await analyze(code), 'anti-debugging'), false);
});

test('rejects extra aliases that may throw and destructured assignments to browser primitives', async () => {
  const value = ';var result=dec("W1pZ","ab");';
  for (const code of [
    '[atob]=[s=>"abcd"];' + decoder + value,
    '(function atob(){' + decoder + value + '})()',
    decoder.replace('{const o=', '{var r=missing;const o=') + value,
  ]) assert.doesNotMatch((await analyze(code)).deobfuscated.code, /result\s*=\s*["']:88["']/);
});
test('rejects reassigned checkout bindings and computed card overwrites', async () => {
  for (const code of [
    checkout.replace('page.waitElements(selectors)', "selectors.iframe='div';page.waitElements(selectors)"),
    checkout.replace('doc.writeHTML(html)', 'doc=other;doc.writeHTML(html)'),
    checkout.replace('send("send",{', 'n=other;send("send",{'),
    checkout.replace('card_number:n.getValue()', 'card_number:n.getValue(),["card_number"]:other.getValue()'),
  ]) assert.equal(found(await analyze(code), 'stripe-checkout-replacement'), false);
});
test('does not mistake destructured window parameters for the browser global', async () => {
  assert.equal(found(await analyze('function f({window}){if(window.outerWidth-window.innerWidth>160)foo()}'), 'anti-debugging'), false);
});
