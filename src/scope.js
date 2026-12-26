// Which declaration each identifier refers to.
//
// Minifiers and obfuscators reuse short names in every function, so `E` in one function is not `E` in
// the next. This resolves each identifier to its binding and gives that binding a key: its bare name
// when nothing else in the script shares it, or when it is declared at the top level; otherwise the
// name and the position it was declared at, `E@123`. A name that is never declared (a global) keeps
// its bare name. Only the tree is read; nothing is run.

const SKIP_KEYS = new Set(['type', 'start', 'end', 'loc', 'range']);

export function patternIdentifiers(pattern, out = []) {
  if (!pattern) return out;
  switch (pattern.type) {
    case 'Identifier': out.push(pattern); break;
    case 'ObjectPattern': for (const property of pattern.properties) patternIdentifiers(property.type === 'RestElement' ? property.argument : property.value, out); break;
    case 'ArrayPattern': for (const element of pattern.elements) patternIdentifiers(element, out); break;
    case 'RestElement': patternIdentifiers(pattern.argument, out); break;
    case 'AssignmentPattern': patternIdentifiers(pattern.left, out); break;
    default: break;
  }
  return out;
}

/** Returns key(identifier) for binding identity and key.isBound(identifier) for local declarations. */
export function bindingKeys(ast) {
  const scope = (parent, isFunction, strict = parent?.strict) => ({ parent, isFunction, strict, names: new Map() });
  const hasUseStrict = (body) => {
    for (const statement of body) {
      if (statement.directive === 'use strict') return true;
      if (statement.directive === undefined) return false;
    }
    return false;
  };
  // Plain JavaScript is parsed module-first even when meant to run as a classic script.
  const program = scope(null, true, hasUseStrict(ast.body) || ast.body.some((node) =>
    node.type === 'ImportDeclaration' || node.type.startsWith('Export')));
  const bindings = [];
  const occurrences = []; // [identifier, scope it is read or declared in]
  const functionBodies = new WeakSet();

  const functionScope = (from) => { while (!from.isFunction) from = from.parent; return from; };
  const declare = (target, identifier) => {
    if (target.names.has(identifier.name)) return;
    const binding = { name: identifier.name, scope: target, start: identifier.start };
    target.names.set(identifier.name, binding);
    bindings.push(binding);
  };
  const declarePattern = (target, pattern) => { for (const identifier of patternIdentifiers(pattern)) declare(target, identifier); };

  // An explicit stack instead of recursion: obfuscated code nests deeper than the call stack allows.
  const stack = [[ast, program]];
  const push = (node, within) => { if (node && typeof node.type === 'string') stack.push([node, within]); };
  const pushAll = (nodes, within) => { for (const node of nodes) push(node, within); };
  const children = (node, within) => {
    for (const [key, child] of Object.entries(node)) {
      if (SKIP_KEYS.has(key)) continue;
      if (Array.isArray(child)) pushAll(child, within); else push(child, within);
    }
  };
  const enterFunction = (node, outer) => {
    const block = node.body.type === 'BlockStatement';
    const strict = outer.strict || (block && hasUseStrict(node.body.body));
    const inner = scope(outer, true, strict);
    for (const param of node.params) declarePattern(inner, param);
    pushAll(node.params, inner);
    if (block) functionBodies.add(node.body);
    // A parameter initializer can see the outer scope, but cannot see declarations in the body.
    const body = node.params.some((param) => param.type !== 'Identifier') ? scope(inner, true) : inner;
    // A body var that redeclares a parameter starts with that parameter's value.
    if (body !== inner) body.names = new Map(inner.names);
    push(node.body, body);
  };

  while (stack.length) {
    const [node, current] = stack.pop();
    switch (node.type) {
      case 'Identifier':
        occurrences.push([node, current]);
        break;
      case 'VariableDeclaration': {
        const target = node.kind === 'var' ? functionScope(current) : current;
        for (const declarator of node.declarations) { declarePattern(target, declarator.id); push(declarator.id, current); push(declarator.init, current); }
        break;
      }
      case 'FunctionDeclaration':
        // In a sloppy script a function declared in a block is also assigned to the enclosing function's variable,
        // so it is read as that one variable: two blocks that each declare it make it not a constant.
        if (node.id) {
          const target = current.strict || node.async || node.generator ? current : functionScope(current);
          declare(target, node.id);
          push(node.id, current);
        }
        enterFunction(node, current);
        break;
      case 'FunctionExpression': {
        let outer = current;
        if (node.id) { outer = scope(current, false); declare(outer, node.id); push(node.id, outer); }
        enterFunction(node, outer);
        break;
      }
      case 'ArrowFunctionExpression':
        enterFunction(node, current);
        break;
      case 'ClassDeclaration': {
        if (node.id) { declare(current, node.id); push(node.id, current); }
        const inner = scope(current, false, true);
        push(node.superClass, inner);
        push(node.body, inner);
        break;
      }
      case 'ClassExpression': {
        const inner = scope(current, false, true);
        if (node.id) { declare(inner, node.id); push(node.id, inner); }
        push(node.superClass, inner);
        push(node.body, inner);
        break;
      }
      case 'BlockStatement':
        pushAll(node.body, functionBodies.has(node) ? current : scope(current, false));
        break;
      case 'StaticBlock':
        pushAll(node.body, scope(current, true));
        break;
      case 'ForStatement':
      case 'ForInStatement':
      case 'ForOfStatement':
        children(node, scope(current, false));
        break;
      case 'SwitchStatement':
        push(node.discriminant, current);
        pushAll(node.cases, scope(current, false));
        break;
      case 'CatchClause': {
        const inner = scope(current, false);
        if (node.param) { declarePattern(inner, node.param); push(node.param, inner); }
        push(node.body, inner);
        break;
      }
      case 'MemberExpression':
        push(node.object, current);
        if (node.computed) push(node.property, current);
        break;
      case 'Property':
      case 'MethodDefinition':
      case 'PropertyDefinition':
        // A name used as a key is not a reference; a shorthand { a } reads `a` through its value.
        if (node.computed) push(node.key, current);
        push(node.value, current);
        break;
      case 'LabeledStatement':
        push(node.body, current);
        break;
      case 'BreakStatement':
      case 'ContinueStatement':
      case 'MetaProperty':
        break;
      case 'ImportDeclaration':
        for (const specifier of node.specifiers) { declare(program, specifier.local); push(specifier.local, program); }
        break;
      case 'ExportNamedDeclaration':
        push(node.declaration, current);
        if (!node.source) for (const specifier of node.specifiers) push(specifier.local, current);
        break;
      case 'ExportAllDeclaration':
        break;
      default:
        children(node, current);
        break;
    }
  }

  const resolved = new Map(); // identifier -> binding, or null for a global
  const unboundNames = new Set();
  for (const [identifier, within] of occurrences) {
    let binding = null;
    for (let at = within; at && !binding; at = at.parent) binding = at.names.get(identifier.name) ?? null;
    resolved.set(identifier, binding);
    if (!binding) unboundNames.add(identifier.name);
  }
  const counts = new Map();
  for (const binding of bindings) counts.set(binding.name, (counts.get(binding.name) ?? 0) + 1);
  for (const binding of bindings) {
    const shared = (counts.get(binding.name) ?? 0) > 1 || unboundNames.has(binding.name);
    binding.key = binding.scope === program || !shared ? binding.name : `${binding.name}@${binding.start}`;
  }
  const key = (identifier) => resolved.get(identifier)?.key ?? identifier.name;
  key.isBound = (identifier) => Boolean(resolved.get(identifier));
  return key;
}
