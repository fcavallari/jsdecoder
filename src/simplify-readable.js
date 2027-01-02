// A reading view, not replacement executable source: inferred names change .name and .toString().
// The analyzer and its evidence continue to use the unsimplified source. Nothing here executes input.
import { parseProgram } from './parse.js';
import { bindingKeys, patternIdentifiers } from './scope.js';

const SKIP = new Set(['type', 'start', 'end', 'loc', 'range']);
const OBFUSCATED = /^_0x[\da-f]+$/i;
const FUNCTION = /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/;
const MAX_PASSES = 16;
const UNKNOWN = Symbol('unknown');

function* nodes(root) {
  const pending = [[root, null, null]];
  while (pending.length) {
    const [node, parent, key] = pending.pop();
    if (!node || typeof node.type !== 'string') continue;
    yield {node, parent, key};
    const children = [];
    for (const [field, child] of Object.entries(node)) {
      if (SKIP.has(field)) continue;
      if (Array.isArray(child)) {
        for (const item of child) if (item?.type) children.push([item, node, field]);
      } else if (child && typeof child.type === 'string') children.push([child, node, field]);
    }
    children.sort((a, b) => b[0].start - a[0].start);
    pending.push(...children);
  }
}

function constant(node, depth = 0) {
  if (!node || depth > 16) return UNKNOWN;
  if (node.type === 'Literal' && !node.regex && !node.bigint) return node.value;
  if (node.type === 'UnaryExpression' && ['!', '+', '-', 'void'].includes(node.operator)) {
    const value = constant(node.argument, depth + 1);
    if (value === UNKNOWN) return UNKNOWN;
    if (node.operator === '!') return !value;
    if (node.operator === '+') return +value;
    if (node.operator === '-') return -value;
    return undefined;
  }
  return UNKNOWN;
}

function splice(code, edits) {
  edits.sort((a, b) => a.start - b.start || b.end - a.end);
  const pieces = [];
  let cursor = 0;
  for (const edit of edits) {
    if (edit.start < cursor) continue;
    pieces.push(code.slice(cursor, edit.start), edit.text);
    cursor = edit.end;
  }
  pieces.push(code.slice(cursor));
  return pieces.join('');
}

// A discarded var initializer never ran, but its binding may still be read outside the branch.
// A block function in a sloppy script has Annex B hoisting rules; keep that branch conservatively.
function hoistedVars(discarded, bindings, references) {
  if (!discarded) return [];
  const variables = new Map();
  const pending = [discarded];
  while (pending.length) {
    const node = pending.pop();
    if (node.type === 'FunctionDeclaration') return null;
    if (FUNCTION.test(node.type) || /^Class/.test(node.type)) continue;
    if (node.type === 'VariableDeclaration' && node.kind === 'var') {
      for (const decl of node.declarations) for (const id of patternIdentifiers(decl.id)) variables.set(bindings(id), id.name);
    }
    for (const [key, child] of Object.entries(node)) {
      if (SKIP.has(key)) continue;
      if (Array.isArray(child)) {
        for (const item of child) if (item?.type) pending.push(item);
      } else if (child?.type) pending.push(child);
    }
  }
  return [...variables].filter(([key]) => references.get(key)?.some(node => node.start < discarded.start || node.end > discarded.end)).map(([, name]) => name);
}

function prune(code, layer) {
  let removedBranches = 0;
  for (let pass = 0; pass < MAX_PASSES; pass++) {
    const ast = parseProgram(code, layer);
    const bindings = bindingKeys(ast);
    const references = new Map();
    const all = [...nodes(ast)];
    for (const {node} of all) if (node.type === 'Identifier' && bindings.isBound(node)) {
      const key = bindings(node);
      if (!references.has(key)) references.set(key, []);
      references.get(key).push(node);
    }
    const edits = [];
    let until = -1;
    // Traverse outer nodes first; edits within a selected branch are handled on the next bounded pass.
    for (const {node, parent} of all) {
      if (node.start < until) continue;
      let text;
      if (node.type === 'IfStatement' || node.type === 'WhileStatement') {
        const test = constant(node.test);
        if (test === UNKNOWN || (node.type === 'WhileStatement' && test)) continue;
        const selected = node.type === 'IfStatement' ? (test ? node.consequent : node.alternate) : null;
        const discarded = node.type === 'IfStatement' ? (test ? node.alternate : node.consequent) : node.body;
        const vars = hoistedVars(discarded, bindings, references);
        if (!vars) continue;
        // Keep an explicit block, preserving lexical scope, dangling elses and directive boundaries.
        text = selected?.type === 'BlockStatement' && !vars.length ? code.slice(selected.start, selected.end)
          : `{${vars.length ? `var ${vars.join(', ')};` : ''}${selected ? code.slice(selected.start, selected.end) : ''}}`;
      } else if (node.type === 'ConditionalExpression') {
        const test = constant(node.test);
        if (test === UNKNOWN) continue;
        const selected = test ? node.consequent : node.alternate;
        text = `(${code.slice(selected.start, selected.end)})`;
      } else if (node.type === 'LogicalExpression') {
        const left = constant(node.left);
        if (left === UNKNOWN) continue;
        const keepLeft = node.operator === '??' ? left !== null && left !== undefined
          : node.operator === '||' ? Boolean(left) : !left;
        const selected = keepLeft ? node.left : node.right;
        text = `(${code.slice(selected.start, selected.end)})`;
      } else if (node.type === 'BlockStatement' && ['Program', 'BlockStatement', 'SwitchCase'].includes(parent?.type) &&
          !node.body.some(statement => statement.type === 'ClassDeclaration' || statement.type === 'FunctionDeclaration' ||
            (statement.type === 'VariableDeclaration' && statement.kind !== 'var'))) {
        // Keep lexical declarations in their own block. A separator prevents newly exposed directives.
        text = `;${code.slice(node.start + 1, node.end - 1)}`;
      }
      if (text === undefined) continue;
      edits.push({start: node.start, end: node.end, text, branch: node.type !== 'BlockStatement'});
      until = node.end;
    }
    if (!edits.length) break;
    code = splice(code, edits);
    removedBranches += edits.filter(edit => edit.branch).length;
  }
  return {code, removedBranches};
}

const memberKey = node => node?.type === 'MemberExpression'
  ? node.computed ? node.property.value : node.property.name : undefined;

function functionRole(fn) {
  const all = [...nodes(fn)].map(({node}) => node);
  const calls = new Set(all.filter(node => node.type === 'CallExpression').map(node => memberKey(node.callee) ?? node.callee.name));
  if (calls.has('btoa')) return 'encodePayload';
  if (all.some(node => node.type === 'NewExpression' && node.callee.name === 'Image')) return 'sendNextPayload';
  if (calls.has('querySelectorAll')) return 'collectFormValues';
  if (calls.has('closest') && calls.has('test')) return 'matchesButton';
  if (calls.has('push') && calls.has('stringify')) return 'queueFormValues';
  return 'fn';
}

function valueRole(init) {
  if (!init) return 'value';
  if (FUNCTION.test(init.type)) return functionRole(init);
  if (init.type === 'ArrayExpression') return init.elements.length && init.elements.every(node => typeof node?.value === 'string') ? 'strings' : 'items';
  if (init.type === 'ObjectExpression') return 'values';
  if (init.type === 'NewExpression' && init.callee.name === 'Image') return 'image';
  if (init.type === 'MemberExpression') return memberKey(init) === 'target' ? 'target' : memberKey(init) === 'console' ? 'consoleObject' : 'item';
  if (init.type === 'CallExpression') {
    const key = memberKey(init.callee);
    if (key === 'querySelectorAll') return 'elements';
    if (key === 'querySelector') return 'element';
    if (key === 'stringify') return 'serializedData';
    if (key === 'now') return 'timestamp';
    if (key === 'shift') return 'nextItem';
    if (key === 'bind') return 'boundFunction';
    if (FUNCTION.test(init.callee.type)) return 'runOnce';
  }
  if (init.type === 'Literal') {
    if (typeof init.value === 'boolean') return 'flag';
    if (typeof init.value === 'string') return 'text';
    if (typeof init.value === 'number') return 'count';
  }
  return 'value';
}

function rename(code, layer, names) {
  const ast = parseProgram(code, layer);
  const all = [...nodes(ast)];
  if (all.some(({node}) => node.type === 'WithStatement' || /^(?:Import|Export)/.test(node.type) ||
      (node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.callee.name === 'eval'))) {
    return {code, renames: [], notes: ['Renaming skipped because eval, with, imports or exports may depend on existing names.']};
  }
  const bindings = bindingKeys(ast);
  const used = new Set(all.filter(({node}) => node.type === 'Identifier').map(({node}) => node.name));
  const roles = new Map();
  const setRole = (id, role) => { if (id?.type === 'Identifier' && bindings.isBound(id) && !roles.has(bindings(id))) roles.set(bindings(id), role); };
  for (const {node, parent} of all) {
    if (node.type === 'VariableDeclarator') setRole(node.id, valueRole(node.init));
    if (FUNCTION.test(node.type)) {
      setRole(node.id, functionRole(node));
      for (const [index, param] of node.params.entries()) for (const id of patternIdentifiers(param)) {
        const event = parent?.type === 'CallExpression' && memberKey(parent.callee) === 'addEventListener';
        setRole(id, event && index === 0 ? 'event' : index === 0 ? 'argument' : `argument${index + 1}`);
      }
    }
    if (node.type === 'ForStatement' && node.init?.type === 'VariableDeclaration') {
      for (const decl of node.init.declarations) setRole(decl.id, 'index');
    }
    if (node.type === 'CatchClause') setRole(node.param, 'error');
  }
  const renames = new Map();
  for (const {node} of all) {
    if (node.type !== 'Identifier' || !OBFUSCATED.test(node.name) || !bindings.isBound(node)) continue;
    const binding = bindings(node);
    if (renames.has(binding)) continue;
    let base = names?.[binding] ?? roles.get(binding) ?? 'value';
    // Explicit labels must themselves be identifiers; reserve collisions with locals and globals.
    try {
      if (!/^[A-Za-z_$][\w$]*$/.test(base)) throw new SyntaxError();
      parseProgram(`let ${base};`, false);
    } catch { base = roles.get(binding) ?? 'value'; }
    let name = base;
    let suffix = 1;
    while (used.has(name)) name = `${base}${++suffix}`;
    used.add(name);
    renames.set(binding, {binding, original: node.name, name});
  }
  const shorthand = new Set();
  for (const {node} of all) if (node.type === 'Property' && node.shorthand) {
    const value = node.value.type === 'AssignmentPattern' ? node.value.left : node.value;
    if (value.type === 'Identifier') shorthand.add(value);
  }
  const edits = [];
  for (const {node} of all) {
    if (node.type !== 'Identifier' || !bindings.isBound(node)) continue;
    const entry = renames.get(bindings(node));
    if (!entry) continue;
    edits.push({start: node.start, end: node.end, text: shorthand.has(node) ? `${node.name}: ${entry.name}` : entry.name});
  }
  return {code: splice(code, edits), renames: [...renames.values()], notes: renames.size
    ? ['Names are inferred for reading. Function names, source reflection and generated code may behave differently.'] : []};
}

export function simplifyForReading(source, {layer = false, names} = {}) {
  try {
    const pruned = prune(source, layer);
    const renamed = rename(pruned.code, layer, names);
    parseProgram(renamed.code, layer);
    return {code: renamed.code, readability: {removedBranches: pruned.removedBranches, renames: renamed.renames, notes: renamed.notes}};
  } catch {
    return {code: source, readability: {removedBranches: 0, renames: [], notes: ['This piece could not be simplified; its source was kept.']}};
  }
}
