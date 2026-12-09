import { ancestor } from 'acorn-walk';

// The critical chain requires a sink lexically in the
// callback of a WebSocket message listener; it does not follow aliases.
const name = (node) => node?.type === 'Identifier' ? node.name : undefined;
const property = (node) => node?.type === 'MemberExpression'
  ? (node.computed ? node.property?.value : name(node.property)) : undefined;
const isCall = (node, target) => node?.type === 'CallExpression' && name(node.callee) === target;
const isNew = (node, target) => node?.type === 'NewExpression' && name(node.callee) === target;
const literal = (node, value) => node?.type === 'Literal' && node.value === value;
const globalObject = (node) => ['window', 'globalThis'].includes(name(node));
const browserObject = (node, target) => name(node) === target ||
  (property(node) === target && globalObject(node.object));
const documentObject = (node) => browserObject(node, 'document');
const scriptCreation = (node) => node?.type === 'CallExpression' &&
  property(node.callee) === 'createElement' && documentObject(node.callee.object) && literal(node.arguments[0], 'script');
const DETAILS = {
  'dynamic-code-execution': ['high', 'Dynamic code execution', 'Review code passed to a JavaScript execution sink.'],
  websocket: ['medium', 'WebSocket connection', 'Review the WebSocket endpoint and incoming messages.'],
  'network-request': ['medium', 'Network request', 'Review network destinations and transmitted data.'],
  'sensitive-browser-data': ['medium', 'Browser data access', 'Review access to cookies or browser storage.'],
  'script-injection': ['high', 'Dynamic script source', 'Review the source assigned to a script element.'],
  obfuscation: ['low', 'Obfuscated content', 'Review encoded or reconstructed strings.'],
  'remote-code-execution-chain': ['critical', 'Remote code execution chain', 'A WebSocket message callback directly invokes a code execution sink.'],
};
const entropy = (value) => {
  const counts = new Map();
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1);
  return [...counts.values()].reduce((sum, count) => {
    const probability = count / value.length;
    return sum - probability * Math.log2(probability);
  }, 0);
};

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
  const add = (id, node) => {
    if (!found.has(id)) {
      const [severity, title, description] = DETAILS[id];
      found.set(id, { id, severity, title, description, location: { line: node.loc.start.line, column: node.loc.start.column } });
    }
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
    return !!resolved.binding.value.websocket && !ancestors.filter(isExecutionScope).some((scope) =>
      (changesByExecutionScope?.get(scope) ?? Infinity) < node.start);
  };
  const scriptReceiver = (node, ancestors) => {
    if (scriptCreation(node)) return true;
    const identifier = name(node);
    if (!identifier) return false;
    const resolved = resolveBinding(identifier, ancestors);
    if (!resolved?.binding.value?.script) return false;
    const changes = firstReassignment.get(resolved.scope)?.get(identifier);
    return !ancestors.filter(isExecutionScope).some((scope) =>
      (changes?.get(scope) ?? Infinity) < node.start);
  };

  ancestor(ast, {
    VariableDeclarator(node, _state, ancestors) {
      const declaration = ancestors.at(-2);
      bind(scopeOf(ancestors.slice(0, -2), declaration.kind !== 'var'), node.id,
        { websocket: isNew(node.init, 'WebSocket'), script: scriptCreation(node.init) });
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
      if (isNew(node, 'WebSocket')) add('websocket', node);
      if (isNew(node, 'XMLHttpRequest')) add('network-request', node);
      if (isNew(node, 'Function')) add('dynamic-code-execution', node);
    },
    CallExpression(node, _state, ancestors) {
      if (dynamicSink(node)) add('dynamic-code-execution', node);
      if (isCall(node, 'fetch') ||
          (property(node.callee) === 'fetch' && globalObject(node.callee.object)) ||
          (property(node.callee) === 'sendBeacon' && browserObject(node.callee.object, 'navigator'))) {
        add('network-request', node);
      }
      if (isCall(node, 'atob') || (property(node.callee) === 'fromCharCode' && browserObject(node.callee.object, 'String') &&
          node.arguments.length >= 3 && node.arguments.every((arg) => arg.type === 'Literal' && Number.isInteger(arg.value)))) {
        add('obfuscation', node);
      }
      if (property(node.callee) === 'addEventListener' && literal(node.arguments[0], 'message') &&
          websocketReceiver(node.callee.object, ancestors) && directSink(node.arguments[1])) {
        add('remote-code-execution-chain', node);
      }
    },
    MemberExpression(node) {
      if ((documentObject(node.object) && property(node) === 'cookie') ||
          ['localStorage', 'sessionStorage'].some((target) =>
            browserObject(node, target) || browserObject(node.object, target))) {
        add('sensitive-browser-data', node);
      }
    },
    Literal(node) {
      if (typeof node.value !== 'string') return;
      const escapes = node.raw.match(/\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})/g) ?? [];
      if (escapes.length >= 4 && escapes.join('').length / node.raw.length >= 0.5) add('obfuscation', node);
      const value = node.value;
      if (value.length >= 40 && /^[A-Za-z0-9+/]+={0,2}$/.test(value) &&
          /[A-Z]/.test(value) && /[a-z]/.test(value) && /[0-9+/]/.test(value) &&
          entropy(value.replace(/=+$/, '')) >= 4.2) add('obfuscation', node);
    },
    AssignmentExpression(node, _state, ancestors) {
      if (property(node.left) === 'onmessage' && websocketReceiver(node.left.object, ancestors) && directSink(node.right)) {
        add('remote-code-execution-chain', node);
      }
      if (property(node.left) === 'src' && scriptReceiver(node.left.object, ancestors) &&
          node.right.type !== 'Literal') {
        add('script-injection', node);
      }
    },
  });
  return [...found.values()].sort((a, b) => a.location.line - b.location.line || a.location.column - b.location.column);
}
