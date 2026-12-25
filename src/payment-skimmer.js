import { ancestor } from 'acorn-walk';

function visitExpression(node, visit) {
  if (!node || typeof node.type !== 'string' || /^(?:FunctionExpression|ArrowFunctionExpression|FunctionDeclaration)$/.test(node.type)) return;
  visit(node);
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc') continue;
    if (Array.isArray(value)) for (const child of value) visitExpression(child, visit);
    else if (value && typeof value === 'object') visitExpression(value, visit);
  }
}

// Correlate signs inside one immediately invoked wrapper (or the top-level script), not across scripts.
export function hostedPaymentReplacement(ast, evaluator, property) {
  const groups = new Map();
  const scopes = new WeakMap();
  const checkoutEvents = new WeakSet();
  const isIife = (node) => node?.type === 'CallExpression' &&
    ['FunctionExpression', 'ArrowFunctionExpression'].includes(node.callee.type);
  ancestor(ast, {
    CallExpression(node, _state, parents) { record(node, parents); },
    AssignmentExpression(node, _state, parents) { record(node, parents); },
    VariableDeclarator(node, _state, parents) { record(node, parents); },
  });
  function record(node, parents) {
    const group = [...parents].reverse().find(isIife) ?? ast;
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push(node);
    if (parents.some(parent => parent.type === 'CallExpression' && property(parent.callee) === 'addEventListener' &&
        ['submit', 'click'].includes(evaluator.string(parent.arguments[0])) &&
        parent.arguments[1] && parents.includes(parent.arguments[1]))) checkoutEvents.add(node);
    scopes.set(node, [...parents].reverse().find(n => /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n.type)) ?? ast);
  }

  for (const nodes of groups.values()) {
    let selector = false, hidden = false, input = false, inserted = false, blocked = false;
    const calls = [];
    const reads = new Map();
    // Link card payload variables to value reads in the same function, avoiding literal test data.
    for (const node of nodes) {
      if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init) {
        let valueRead = false;
        visitExpression(node.init, child => { if (child.type === 'MemberExpression' && property(child) === 'value') valueRead = true; });
        if (valueRead) {
          const scope = scopes.get(node);
          if (!reads.has(scope)) reads.set(scope, new Set());
          reads.get(scope).add(node.id.name);
        }
      }
      if (node.type === 'AssignmentExpression' && property(node.left) === 'display' &&
          property(node.left.object) === 'style' && evaluator.string(node.right) === 'none') hidden = true;
      if (node.type !== 'CallExpression') continue;
      const method = property(node.callee);
      const arg = evaluator.string(node.arguments[0]);
      if (['querySelector', 'querySelectorAll', 'getElementById'].includes(method) &&
          typeof arg === 'string' && /(?:stripe.*(?:element|payment)|(?:element|payment).*stripe)/i.test(arg)) selector = true;
      if (method === 'createElement' && arg === 'input') input = true;
      if (['insertBefore', 'appendChild', 'append', 'insertAdjacentElement'].includes(method)) inserted = true;
      if (method === 'preventDefault' && checkoutEvents.has(node)) blocked = true;
      calls.push(node);
    }
    if (!(selector && hidden && input && inserted && blocked)) continue;
    for (const call of calls) {
      let match = false;
      for (const arg of call.arguments) visitExpression(arg, node => {
        if (node.type !== 'ObjectExpression') return;
        const fields = new Map(node.properties.filter(p => p.type === 'Property').map(p => [
          p.computed ? evaluator.string(p.key) : (p.key.name ?? p.key.value), p.value
        ]));
        const number = fields.get('number'), expiry = fields.get('exp') ?? fields.get('expiry'),
          cvv = fields.get('cvv') ?? fields.get('cvc');
        if ([number, expiry, cvv].every(v => v?.type === 'Identifier' && reads.get(scopes.get(call))?.has(v.name))) match = true;
      });
      if (match) return call;
    }
  }
}
