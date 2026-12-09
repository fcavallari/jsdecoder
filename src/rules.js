import { ancestor } from 'acorn-walk';

// Stable finding IDs: dynamic-execution, websocket-endpoint, network-request,
// sensitive-browser-data, script-injection, blob-code, obfuscation, and
// remote-code-execution-chain. The last requires a sink lexically in the
// callback of a WebSocket message listener; it does not follow aliases.
const name = (node) => node?.type === 'Identifier' ? node.name : undefined;
const property = (node) => node?.type === 'MemberExpression'
  ? (node.computed ? node.property?.value : name(node.property)) : undefined;
const isCall = (node, target) => node?.type === 'CallExpression' && name(node.callee) === target;
const isNew = (node, target) => node?.type === 'NewExpression' && name(node.callee) === target;
const literal = (node, value) => node?.type === 'Literal' && node.value === value;

function dynamicSink(node) {
  if (isCall(node, 'eval') || isCall(node, 'Function') || isNew(node, 'Function')) return true;
  if (!isCall(node, 'setTimeout') && !isCall(node, 'setInterval')) return false;
  const code = node.arguments[0];
  return (code?.type === 'Literal' && typeof code.value === 'string') || code?.type === 'TemplateLiteral';
}

function directSink(callback) {
  if (!callback || !['FunctionExpression', 'ArrowFunctionExpression'].includes(callback.type)) return false;
  let found = false;
  const visit = (node) => {
    if (!node || found) return;
    if (node !== callback && ['FunctionExpression', 'ArrowFunctionExpression', 'FunctionDeclaration'].includes(node.type)) return;
    if (dynamicSink(node)) found = true;
    for (const [key, value] of Object.entries(node)) {
      if (key === 'loc' || key === 'range' || key === 'start' || key === 'end') continue;
      if (Array.isArray(value)) value.forEach((child) => child?.type && visit(child));
      else if (value?.type) visit(value);
    }
  };
  visit(callback.body);
  return found;
}

export function collectFindings(ast) {
  const found = new Map();
  const bindings = new WeakMap();
  const assignments = [];
  const firstReassignment = new WeakMap();
  const add = (ruleId, message, node) => {
    if (!found.has(ruleId)) found.set(ruleId, { ruleId, message, location: { line: node.loc.start.line, column: node.loc.start.column } });
  };
  const isScope = (node) => ['Program', 'BlockStatement', 'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node.type);
  const isExecutionScope = (node) => ['Program', 'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node.type);
  const bind = (scope, identifier, value) => {
    if (!name(identifier)) return;
    if (!bindings.has(scope)) bindings.set(scope, new Map());
    bindings.get(scope).set(identifier.name, { value, start: identifier.start });
  };
  const scopeOf = (ancestors, blockScoped) => [...ancestors].reverse().find((node) =>
    blockScoped ? isScope(node) : isExecutionScope(node));
  const resolveBinding = (identifier, ancestors) => {
    for (const scope of [...ancestors].reverse().filter(isScope)) {
      const values = bindings.get(scope);
      if (values?.has(identifier)) return { scope, binding: values.get(identifier) };
    }
  };
  const websocketReceiver = (node, ancestors) => {
    if (isNew(node, 'WebSocket')) return true;
    const identifier = name(node);
    if (!identifier) return false;
    const resolved = resolveBinding(identifier, ancestors);
    if (!resolved?.binding.value) return false;
    const changesByExecutionScope = firstReassignment.get(resolved.scope)?.get(identifier);
    return !ancestors.filter(isExecutionScope).some((scope) =>
      (changesByExecutionScope?.get(scope) ?? Infinity) < node.start);
  };

  ancestor(ast, {
    VariableDeclarator(node, _state, ancestors) {
      const declaration = ancestors.at(-2);
      bind(scopeOf(ancestors.slice(0, -2), declaration.kind !== 'var'), node.id, isNew(node.init, 'WebSocket'));
    },
    AssignmentExpression(node, _state, ancestors) {
      if (!name(node.left)) return;
      assignments.push({ identifier: node.left.name, start: node.start, ancestors: ancestors.slice(0, -1) });
    },
    FunctionDeclaration(node) { for (const param of node.params) bind(node, param, false); },
    FunctionExpression(node) { for (const param of node.params) bind(node, param, false); },
    ArrowFunctionExpression(node) { for (const param of node.params) bind(node, param, false); },
  });

  for (const assignment of assignments) {
    const resolved = resolveBinding(assignment.identifier, assignment.ancestors);
    if (!resolved || assignment.start <= resolved.binding.start) continue;
    if (!firstReassignment.has(resolved.scope)) firstReassignment.set(resolved.scope, new Map());
    const byName = firstReassignment.get(resolved.scope);
    if (!byName.has(assignment.identifier)) byName.set(assignment.identifier, new Map());
    const byExecutionScope = byName.get(assignment.identifier);
    const executionScope = scopeOf(assignment.ancestors, false);
    byExecutionScope.set(executionScope, Math.min(byExecutionScope.get(executionScope) ?? Infinity, assignment.start));
  }

  ancestor(ast, {
    NewExpression(node) {
      if (isNew(node, 'WebSocket')) add('websocket-endpoint', 'WebSocket connection created', node);
      if (isNew(node, 'XMLHttpRequest')) add('network-request', 'Network request API used', node);
      if (isNew(node, 'Function')) add('dynamic-execution', 'Dynamic JavaScript execution', node);
      if (isNew(node, 'Blob')) add('blob-code', 'Blob content constructed for possible code loading', node);
    },
    CallExpression(node, _state, ancestors) {
      if (dynamicSink(node)) add('dynamic-execution', 'Dynamic JavaScript execution', node);
      if (isCall(node, 'fetch') || ['sendBeacon', 'open', 'send'].includes(property(node.callee))) {
        add('network-request', 'Network request API used', node);
      }
      if (isCall(node, 'atob') || isCall(node, 'unescape') || isCall(node, 'decodeURIComponent')) {
        add('obfuscation', 'Encoded or escaped text decoded at runtime', node);
      }
      if (property(node.callee) === 'createElement' && literal(node.arguments[0], 'script')) {
        add('script-injection', 'Script element created dynamically', node);
      }
      if (property(node.callee) === 'createObjectURL') add('blob-code', 'Object URL created from browser content', node);
      if (property(node.callee) === 'addEventListener' && literal(node.arguments[0], 'message') &&
          websocketReceiver(node.callee.object, ancestors) && directSink(node.arguments[1])) {
        add('remote-code-execution-chain', 'WebSocket message callback directly executes JavaScript', node);
      }
    },
    MemberExpression(node) {
      if ((name(node.object) === 'document' && property(node) === 'cookie') ||
          ['localStorage', 'sessionStorage', 'indexedDB'].includes(name(node.object)) ||
          ['localStorage', 'sessionStorage', 'indexedDB'].includes(property(node))) {
        add('sensitive-browser-data', 'Sensitive browser data accessed', node);
      }
    },
    AssignmentExpression(node, _state, ancestors) {
      if (property(node.left) === 'onmessage' && websocketReceiver(node.left.object, ancestors) && directSink(node.right)) {
        add('remote-code-execution-chain', 'WebSocket message callback directly executes JavaScript', node);
      }
      if (property(node.left) === 'src' && node.left.object?.type === 'Identifier') {
        add('script-injection', 'Element source assigned dynamically', node);
      }
    },
  });
  return [...found.values()].sort((a, b) => a.location.line - b.location.line || a.location.column - b.location.column);
}
