// Recover a bounded set of embedded PBKDF2/AES-GCM strings without executing submitted code.
import { parse } from 'acorn';
import { ancestor, full } from 'acorn-walk';
import { createEvaluator } from './fold.js';
import { bindingKeys } from './scope.js';
import { validateSource } from './validate.js';
import { decodeBase64 } from './bytes.js';

export async function decryptEmbeddedStrings(source, options = {}, budget = { remaining: 16 }, context = undefined) {
  validateSource(source, options);
  let ast;
  const parseOptions = { ecmaVersion: 'latest', allowReturnOutsideFunction: Boolean(options.allowReturnOutsideFunction) };
  try { ast = parse(source, { ...parseOptions, sourceType: 'module' }); }
  catch { ast = parse(source, { ...parseOptions, sourceType: 'script' }); }
  const evaluator = createEvaluator(ast, source);
  const binding = bindingKeys(ast);
  const prop = (node) => node?.type !== 'MemberExpression' ? undefined :
    node.computed ? evaluator.string(node.property) : node.property.name;
  const objects = new Map(), properties = [], imports = [], names = new Set(), writes = new Set();
  let iterations = false;
  full(ast, (node) => {
    if (node.type === 'Literal' && typeof node.value === 'string') names.add(node.value);
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init?.type === 'ObjectExpression') objects.set(binding(node.id), node.init);
    if (node.type === 'Property') {
      const key = node.computed ? evaluator.string(node.key) : node.key.name ?? node.key.value;
      const value = evaluator.string(node.value);
      if (value !== undefined && value.length < 32) names.add(value);
      if (key === 'iterations' && evaluator.value(node.value) === 100000) iterations = true;
      properties.push({ node, key });
    }
    if (node.type === 'CallExpression' && prop(node.callee) === 'importKey') imports.push(node);
    if (node.type === 'AssignmentExpression' || node.type === 'UpdateExpression') {
      const target = node.type === 'AssignmentExpression' ? node.left : node.argument;
      if (target?.type === 'Identifier') writes.add(binding(target));
      if (target?.type === 'MemberExpression' && target.object.type === 'Identifier') writes.add(`${binding(target.object)}.${prop(target) ?? '*'}`);
    }
  });
  // Do not guess parameters: this recognises the PBKDF2-SHA256 / AES-256-GCM format only.
  if (!iterations || !names.has('PBKDF2') || !names.has('SHA-256') || !names.has('AES-GCM')) return [];
  const keys = new Set();
  for (const call of imports) {
    const encoded = call.arguments[1];
    const member = encoded?.type === 'CallExpression' && prop(encoded.callee) === 'encode' ? encoded.arguments[0] : undefined;
    if (member?.type !== 'MemberExpression' || member.object.type !== 'Identifier') continue;
    const object = objects.get(binding(member.object)), key = prop(member);
    const entry = object?.properties.find((item) => item.type === 'Property' && (item.computed ? evaluator.string(item.key) : item.key.name ?? item.key.value) === key);
    const secret = entry && evaluator.string(entry.value);
    if (secret && secret.length <= 128) keys.add(secret);
  }
  if (keys.size !== 1) return [];
  const secret = [...keys][0], subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('Web Crypto is required to decrypt embedded strings');
  const material = await subtle.importKey('raw', new TextEncoder().encode(secret), 'PBKDF2', false, ['deriveKey']);
  const results = [], seen = new Set(), plaintext = new WeakMap();
  for (const { node, key } of properties) {
    const value = evaluator.string(node.value);
    if (typeof value !== 'string' || value.length < 60 || value.length > 262144 || value.length % 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value) || seen.has(value)) continue;
    seen.add(value);
    if (budget.remaining <= 0) { budget.exhausted = true; break; }
    budget.remaining--;
    try {
      const bytes = decodeBase64(value);
      if (bytes.length < 44) continue;
      const derived = await subtle.deriveKey({ name: 'PBKDF2', salt: bytes.slice(0, 16), iterations: 100000, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const plain = await subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(16, 28), tagLength: 128 }, derived, bytes.slice(28));
      const text = new TextDecoder('utf-8', { fatal: true }).decode(plain);
      plaintext.set(node, text);
      results.push({ property: String(key ?? ''), text, start: node.value.start, end: node.value.end });
    } catch { /* Invalid candidates and failed authentication are not decoded. */ }
  }
  if (context && results.length) {
    const memberKey = (node) => node?.type === 'MemberExpression' && node.object.type === 'Identifier'
      ? `${binding(node.object)}.${prop(node) ?? '*'}` : undefined;
    const unchanged = (node) => node?.type === 'MemberExpression' && node.object.type === 'Identifier' &&
      !writes.has(binding(node.object)) && !writes.has(memberKey(node)) && !writes.has(`${binding(node.object)}.*`);
    const ownEntry = (node) => {
      if (!unchanged(node)) return undefined;
      const object = objects.get(binding(node.object));
      if (!object || object.properties.some((item) => item.type !== 'Property')) return undefined;
      const entries = object.properties.filter((item) =>
        (item.computed ? evaluator.string(item.key) : item.key.name ?? item.key.value) === prop(node));
      return entries.length === 1 && entries[0].kind === 'init' ? entries[0] : undefined;
    };
    const valueOfMember = (node) => {
      const entry = ownEntry(node);
      return entry && plaintext.get(entry);
    };
    const isDecryptor = (callee) => {
      const entry = ownEntry(callee);
      const fn = entry?.value;
      if (!['FunctionExpression', 'ArrowFunctionExpression'].includes(fn?.type) || fn.params[0]?.type !== 'Identifier') return false;
      const parameter = binding(fn.params[0]);
      let decrypt = false, importKey = false, readsArgument = false, returnedDecrypt = false;
      const outputs = new Set(), returns = [];
      const subtleCall = (node, method) => node?.type === 'CallExpression' && prop(node.callee) === method &&
        prop(node.callee.object) === 'subtle' && node.callee.object.object?.type === 'Identifier' && node.callee.object.object.name === 'crypto';
      ancestor(fn.body, {
        ReturnStatement(node) { if (node.argument) returns.push(node.argument); },
        CallExpression(node, _state, parents) {
          if (subtleCall(node, 'decrypt')) {
            decrypt = true;
            const outer = parents.at(-2)?.type === 'AwaitExpression' ? parents.at(-3) : parents.at(-2);
            if (outer?.type === 'VariableDeclarator' && outer.id.type === 'Identifier') outputs.add(binding(outer.id));
            if (outer?.type === 'ReturnStatement') returnedDecrypt = true;
          }
          if (subtleCall(node, 'importKey')) importKey = true;
          if (node.callee.type === 'Identifier' && node.callee.name === 'atob' && node.arguments[0]?.type === 'Identifier' && binding(node.arguments[0]) === parameter) readsArgument = true;
        },
      });
      for (const expression of returns) full(expression, (node) => {
        if (node.type === 'Identifier' && outputs.has(binding(node))) returnedDecrypt = true;
        if (subtleCall(node, 'decrypt')) returnedDecrypt = true;
      });
      return decrypt && importKey && readsArgument && returnedDecrypt;
    };
    const resolve = (node, depth = 0) => {
      if (!node || depth > 30) return undefined;
      if (node.type === 'BinaryExpression' && node.operator === '+') {
        const left = resolve(node.left, depth + 1), right = resolve(node.right, depth + 1);
        return left === undefined || right === undefined ? undefined : left + right;
      }
      if (node.type === 'AwaitExpression' && node.argument.type === 'CallExpression' && isDecryptor(node.argument.callee)) return valueOfMember(node.argument.arguments[0]);
      return evaluator.string(node);
    };
    context.websocketUrls = [];
    full(ast, (node) => {
      if (node.type !== 'NewExpression' || !(node.callee.type === 'Identifier' && node.callee.name === 'WebSocket') || !node.arguments.length) return;
      const url = resolve(node.arguments[0]);
      if (url && /^wss?:\/\/[^\s/]+(?:[/?#][^\s]*)?$/i.test(url)) context.websocketUrls.push(url);
    });
  }
  return results;
}
