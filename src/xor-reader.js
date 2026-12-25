import { parse } from 'acorn';
import { full } from 'acorn-walk';
import { bindingKeys } from './scope.js';
import { decodeBase64 } from './bytes.js';

const TEMPLATE = `function decode(e,t="#"){const o=e.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-e.length%4)%4),a=Uint8Array.from(atob(o),e=>e.charCodeAt(0)),i=new TextEncoder().encode(t),n=a.map((e,t)=>e^i[t%i.length]);return new TextDecoder().decode(n)}`;
const templateAst = parse(TEMPLATE, { ecmaVersion: 'latest' });
const globals = new Set(['Uint8Array', 'atob', 'TextEncoder', 'TextDecoder']);
const skip = new Set(['start', 'end', 'loc', 'raw', 'range']);

function signature(fn, binding, string, definition) {
  if (fn.async || fn.generator || fn.params.length !== 2 || fn.body.type !== 'BlockStatement') return;
  let body = fn.body.body;
  if (body.length === 3 && body[0].type === 'VariableDeclaration' &&
      body[0].declarations.every(d => d.id.type === 'Identifier' && d.init?.type === 'Identifier' && definition?.(d.init) && !fn.params.some(p => (p.type === 'AssignmentPattern' ? p.left : p).name === d.id.name))) body = body.slice(1);
  if (body.length !== 2 || body[0].type !== 'VariableDeclaration' || body[0].declarations.length !== 4 || body[1].type !== 'ReturnStatement') return;
  const ids = new Map();
  function transform(node) {
    if (Array.isArray(node)) return node.map(transform);
    if (!node || typeof node !== 'object') return node;
    if (node.type === 'Identifier') {
      let global = globals.has(node.name) ? node.name : undefined;
      const def = !global && definition?.(node);
      if (def?.type === 'Identifier' && def.name === 'TextEncoder' && !definition(def)) global = 'TextEncoder';
      if (global) return { type: 'global', name: global };
      const name = binding(node);
      if (!ids.has(name)) ids.set(name, ids.size);
      return { type: 'id', index: ids.get(name) };
    }
    if (node.type === 'Literal') return node.bigint !== undefined ? { type: 'bigint', value: node.bigint } : node.regex ? { type: 'regex', ...node.regex } : { type: 'literal', value: node.value };
    if (node.type === 'MemberExpression') {
      const property = !node.computed ? node.property.name : string(node.property);
      if (typeof property !== 'string') return { type: 'computed-member', object: transform(node.object), property: transform(node.property), optional: node.optional };
      return { type: 'member', object: transform(node.object), property, optional: node.optional };
    }
    const result = {};
    for (const [key, value] of Object.entries(node)) {
      if (!skip.has(key)) result[key] = transform(value);
    }
    return result;
  }
  return JSON.stringify({ params: transform(fn.params), body: transform(body) });
}
const templateKey = bindingKeys(templateAst);
const templateSignature = signature(templateAst.body[0], templateKey, node => typeof node?.value === 'string' ? node.value : undefined);

export function findXorDecoders(ast, evaluator, binding) {
  const decoders = new Set();
  const declarations = new Set();
  const collectPattern = node => {
    if (!node) return;
    if (node.type === 'Identifier') declarations.add(node.name);
    else if (node.type === 'AssignmentPattern') collectPattern(node.left);
    else if (node.type === 'RestElement') collectPattern(node.argument);
    else if (node.type === 'ArrayPattern') node.elements.forEach(collectPattern);
    else if (node.type === 'ObjectPattern') node.properties.forEach(p => collectPattern(p.type === 'RestElement' ? p.argument : p.value));
  };
  let mutated = false;
  full(ast, node => {
    if (node.type === 'VariableDeclarator') collectPattern(node.id);
    if (['FunctionDeclaration', 'FunctionExpression', 'ClassDeclaration', 'ClassExpression'].includes(node.type)) collectPattern(node.id);
    if (/Function/.test(node.type)) for (const p of node.params ?? []) collectPattern(p);
    if (node.type === 'CatchClause') collectPattern(node.param);
    if (node.type === 'ImportDeclaration') for (const specifier of node.specifiers) collectPattern(specifier.local);
    if (node.type === 'AssignmentExpression' || node.type === 'UpdateExpression') {
      if (node.type === 'AssignmentExpression' && ['ArrayPattern', 'ObjectPattern'].includes(node.left.type)) collectPattern(node.left);
      let target = node.left ?? node.argument;
      while (target?.type === 'MemberExpression') {
        if (target.object?.type === 'Identifier' && ['window', 'globalThis', 'self'].includes(target.object.name)) {
          const name = target.computed ? evaluator.string(target.property) : target.property.name;
          if (globals.has(name) || name === undefined) mutated = true;
        }
        target = target.object;
      }
      if (target?.type === 'Identifier' && globals.has(target.name)) mutated = true;
    }
  });
  if (mutated || [...globals].some(name => declarations.has(name))) return decoders;
  full(ast, node => {
    if (node.type !== 'FunctionDeclaration') return;
    const value = signature(node, binding, n => evaluator.string(n), n => evaluator.definitionOf(n));
    if (value === templateSignature) decoders.add(node);
  });
  return decoders;
}

export function decodeXorBase64url(value, key = '#') {
  if (typeof value !== 'string' || typeof key !== 'string' || !key || value.length > 262144 ||
      !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) return;
  const bytes = decodeBase64(value.replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(value.length / 4) * 4, '='));
  const keyBytes = new TextEncoder().encode(key);
  if (!keyBytes.length) return;
  for (let i = 0; i < bytes.length; i++) bytes[i] ^= keyBytes[i % keyBytes.length];
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return; }
}
