// Undoes obfuscator.io's control-flow flattening in source text. Two things are put back:
//
//   var t = { abcde: function (a, b) { return a(b); }, fghij: "POST" };   t.abcde(fetch, url)  ->  fetch(url)
//   var o = "2|0|1".split("|"), i = 0; while (true) { switch (o[i++]) { case "0": ...; continue; } break; }
//                                                                          -> the cases, in the order named
//
// Nothing is run. A table is only read when the code cannot have changed it: it is declared once, every
// use of its name is a plain read of one of its keys, and nothing in its scope can reach it by other
// means. A loop is only straightened when it has exactly the shape above. Everything else is left as it is.

import { directiveBoundary } from './parse.js';

const SKIP = new Set(['type', 'start', 'end', 'loc', 'range']);
const KEY = /^[A-Za-z]{5}$/;
const WORD = /^[\w$]$/;
const MAX_TABLE = 5000;
const FUNCTIONS = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);
const LOOPS = new Set(['WhileStatement', 'DoWhileStatement', 'ForStatement', 'ForInStatement', 'ForOfStatement']);
const LISTS = new Set(['Program', 'BlockStatement', 'StaticBlock']);
// Statements that end themselves: no semicolon is needed between one of these and the next statement.
const SELF_ENDING = new Set(['BlockStatement', 'IfStatement', 'ForStatement', 'ForInStatement', 'ForOfStatement', 'WhileStatement',
  'TryStatement', 'SwitchStatement', 'FunctionDeclaration', 'ClassDeclaration', 'LabeledStatement', 'EmptyStatement']);
// Expressions that can stand as the callee of a call, or beside an operator, without parentheses.
const ATOMS = new Set(['Identifier', 'Literal', 'MemberExpression', 'CallExpression', 'ThisExpression', 'ArrayExpression', 'TemplateLiteral']);
// Places where an operator expression can be written as it is.
const OPEN_SLOTS = new Set(['ExpressionStatement:expression', 'VariableDeclarator:init', 'AssignmentExpression:right', 'ReturnStatement:argument',
  'ThrowStatement:argument', 'CallExpression:arguments', 'NewExpression:arguments', 'Property:value', 'ArrayExpression:elements',
  'IfStatement:test', 'WhileStatement:test', 'DoWhileStatement:test', 'ForStatement:test', 'SwitchStatement:discriminant',
  'SwitchCase:test', 'TemplateLiteral:expressions', 'MemberExpression:property']);

// t[(tick(), "abcde")]: the key is the last expression; the ones before it are written out ahead of the read.
const keyNode = (node) => (node.property.type === 'SequenceExpression' ? node.property.expressions.at(-1) : node.property);
const leading = (node) => (node.computed && node.property.type === 'SequenceExpression' ? node.property.expressions.slice(0, -1) : []);
const staticKey = (node) => (!node.computed && node.property.type === 'Identifier' ? node.property.name
  : node.computed && keyNode(node).type === 'Literal' && typeof keyNode(node).value === 'string' ? keyNode(node).value : undefined);
const propertyKey = (property) => (property.computed ? undefined : property.key.type === 'Identifier' ? property.key.name
  : typeof property.key.value === 'string' ? property.key.value : undefined);

/**
 * What a helper function hands back, when it only passes its arguments on: a(b, c), a + b, a === b.
 * Every parameter is used once and in order, so writing the arguments in their place changes nothing.
 */
function forwarder(fn) {
  if (!fn || (fn.type !== 'FunctionExpression' && fn.type !== 'ArrowFunctionExpression') || fn.async || fn.generator) return undefined;
  if (!fn.params.every((param) => param.type === 'Identifier')) return undefined;
  const params = fn.params.map((param) => param.name);
  if (new Set(params).size !== params.length || params.includes('arguments')) return undefined;
  // The return may follow function declarations: the obfuscator leaves its lookup wrappers there. They
  // cannot stand for a parameter, and the returned expression names nothing but parameters.
  const statements = fn.body.type === 'BlockStatement' ? fn.body.body.filter((statement) => statement.type !== 'EmptyStatement') : [];
  const last = statements[statements.length - 1];
  const body = fn.body.type !== 'BlockStatement' ? fn.body
    : last?.type === 'ReturnStatement' && statements.slice(0, -1).every((statement) => statement.type === 'FunctionDeclaration' && !params.includes(statement.id.name)) ? last.argument : undefined;
  if (!body) return undefined;
  let next = 0;
  const inOrder = (node, depth) => {
    if (depth > 16) return false;
    if (node.type === 'Identifier') return node.name === params[next] && Boolean(++next);
    if (node.type === 'CallExpression') {
      return !node.optional && node.callee.type === 'Identifier' && inOrder(node.callee, depth + 1) &&
        node.arguments.every((argument) => argument.type !== 'SpreadElement' && inOrder(argument, depth + 1));
    }
    if (node.type === 'BinaryExpression' || node.type === 'LogicalExpression') {
      return node.left.type !== 'PrivateIdentifier' && inOrder(node.left, depth + 1) && inOrder(node.right, depth + 1);
    }
    return false;
  };
  return inOrder(body, 0) && next === params.length ? { params, body } : undefined;
}

/** The entries of an object literal that looks like a flattening table, or undefined. */
function tableEntries(object) {
  if (object.properties.length === 0 || object.properties.length > MAX_TABLE) return undefined;
  const entries = new Map();
  let readable = 0;
  for (const property of object.properties) {
    if (property.type !== 'Property' || property.kind !== 'init' || property.method || property.shorthand) return undefined;
    const key = propertyKey(property);
    if (key === undefined || !KEY.test(key) || entries.has(key)) return undefined;
    const forward = forwarder(property.value);
    if (forward) entries.set(key, { forward });
    else if (property.value.type === 'Literal' && typeof property.value.value === 'string') entries.set(key, { text: property.value.value });
    else { entries.set(key, {}); continue; }
    readable++;
  }
  return readable ? entries : undefined;
}

/**
 * Rewrites the source with its flattening undone, as far as that can be done safely.
 * Returns the new code and how many places changed; the code is the source itself when nothing did.
 */
export function unflatten(ast, source) {
  try {
    return rewriteFlattened(ast, source);
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    return { code: source, changes: 0 };
  }
}

function rewriteFlattened(ast, source) {
  const parents = new Map(); // node -> [parent, key]
  const named = new Map(); // name -> every identifier node spelled that way
  const previous = new Map(); // expression statement -> the statement before it in its list
  const boundaries = new Map();
  const candidates = [];
  const loopNodes = [];
  const barriers = []; // direct eval and with: code inside their function can reach any local by name
  const spelled = new Set(); // names that also occur as a property name or a short string

  const walk = (node, parent, key) => {
    parents.set(node, [parent, key]);
    const boundary = directiveBoundary(node, source);
    if (boundary) boundaries.set(boundary.statement, boundary.separator);
    if (node.type === 'Identifier') {
      let list = named.get(node.name);
      if (!list) named.set(node.name, list = []);
      list.push(node);
      if ((parent.type === 'MemberExpression' && key === 'property' && !parent.computed) || (parent.type === 'Property' && key === 'key' && !parent.computed)) spelled.add(node.name);
      return;
    }
    if (node.type === 'Literal') { if (typeof node.value === 'string' && node.value.length < 64) spelled.add(node.value); return; }
    if (node.type === 'WhileStatement' || node.type === 'ForStatement') loopNodes.push(node);
    if (node.type === 'WithStatement' || (node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.callee.name === 'eval')) barriers.push(node);
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init?.type === 'ObjectExpression') {
      const entries = tableEntries(node.init);
      if (entries) candidates.push({ declarator: node, entries });
    }
    for (const childKey in node) {
      if (SKIP.has(childKey)) continue;
      const child = node[childKey];
      if (Array.isArray(child)) {
        let before;
        for (const item of child) {
          if (!item || typeof item.type !== 'string') continue;
          if (before && item.type === 'ExpressionStatement') previous.set(item, before);
          before = item;
          walk(item, node, childKey);
        }
      } else if (child && typeof child.type === 'string') walk(child, node, childKey);
    }
  };
  walk(ast, null, null);
  const parentOf = (node) => parents.get(node)[0];
  const functionOf = (node) => { let at = parentOf(node); while (at && !FUNCTIONS.has(at.type) && at.type !== 'Program') at = parentOf(at); return at; };
  // Lists are searched by position, so that many small functions reusing one name stay cheap to read.
  const firstAt = (list, start) => {
    let low = 0;
    let high = list.length;
    while (low < high) { const middle = (low + high) >> 1; if (list[middle].start < start) low = middle + 1; else high = middle; }
    return low;
  };
  const sorted = new Set();
  // Calls `each` for every identifier of that name inside `outer`, in order, until it returns false: a
  // caller that has seen enough stops, so many declarations sharing one name and one scope stay cheap.
  const namedIn = (name, outer, each) => {
    const list = named.get(name);
    if (!sorted.has(name)) { list.sort((a, b) => a.start - b.start); sorted.add(name); }
    for (let index = firstAt(list, outer.start); index < list.length && list[index].start < outer.end; index++) if (each(list[index]) === false) return;
  };
  barriers.sort((a, b) => a.start - b.start);
  const reachable = (scope) => { const barrier = barriers[firstAt(barriers, scope.start)]; return Boolean(barrier) && barrier.start < scope.end; };
  // A name that is only a label or a fixed property name is not a use of the variable.
  const isReference = (id) => {
    const [parent, key] = parents.get(id);
    if ((parent.type === 'MemberExpression' || parent.type === 'Property' || parent.type === 'MethodDefinition' || parent.type === 'PropertyDefinition') &&
        (key === 'property' || key === 'key') && !parent.computed && !parent.shorthand) return false;
    return !(key === 'label' && (parent.type === 'LabeledStatement' || parent.type === 'BreakStatement' || parent.type === 'ContinueStatement'));
  };

  // --- tables ---------------------------------------------------------------------------------
  const uses = new Map(); // member expression -> the table entry it reads
  const calls = new Map(); // call expression -> the forwarding entry it calls
  const dropped = new Set(); // declarators of tables with no use left

  for (const { declarator, entries } of candidates) {
    const declaration = parentOf(declarator);
    const list = parentOf(declaration);
    const scope = declaration.kind === 'var' ? functionOf(declarator) : list;
    if (!scope) continue;
    const name = declarator.id.name;
    // A global can also be reached as window.name, which a search for the name alone would not see.
    if (scope.type === 'Program' && declaration.kind === 'var' && spelled.has(name)) continue;
    if (reachable(scope)) continue;
    // An object of plain texts is only taken for a table inside a function. At the top of a script it
    // is as likely a settings object, which another script on the page may read or change.
    if (scope.type === 'Program' && ![...entries.values()].some((entry) => entry.forward)) continue;
    const reads = [];
    let constant = true;
    namedIn(name, scope, (id) => {
      if (id === declarator.id || !isReference(id)) return true;
      const [member, key] = parents.get(id);
      const [holder, slot] = member ? parents.get(member) : [];
      // Anything but a plain read of one key means the table may be changed, copied or shadowed.
      const read = member.type === 'MemberExpression' && key === 'object' && !member.optional && staticKey(member) !== undefined &&
        !(holder.type === 'AssignmentExpression' && slot === 'left') && holder.type !== 'UpdateExpression' &&
        !(holder.type === 'UnaryExpression' && holder.operator === 'delete') &&
        !((holder.type === 'ForInStatement' || holder.type === 'ForOfStatement') && slot === 'left') &&
        !/Pattern$|^RestElement$/.test(holder.type) && !(holder.type === 'Property' && parentOf(holder).type === 'ObjectPattern');
      if (!read) { constant = false; return false; }
      reads.push(member);
      return true;
    });
    // A local table nothing reads is dead and goes; a global one nothing reads here may be read elsewhere.
    if (!constant || (!reads.length && scope.type === 'Program')) continue;
    let left = 0;
    for (const member of reads) {
      const entry = entries.get(staticKey(member));
      const [holder, slot] = parents.get(member);
      if (entry?.text !== undefined) uses.set(member, entry);
      else if (entry?.forward && holder.type === 'CallExpression' && slot === 'callee' && !holder.optional &&
          holder.arguments.length === entry.forward.params.length && holder.arguments.every((argument) => argument.type !== 'SpreadElement')) calls.set(holder, entry.forward);
      else left++;
    }
    // With every use written out the table itself is noise. It stays where taking it out is not a plain cut.
    if (left === 0 && (LISTS.has(list.type) || list.type === 'SwitchCase')) dropped.add(declarator);
  }

  // --- dispatch loops -------------------------------------------------------------------------
  const textOfOrder = (node) => (node.type === 'Literal' && typeof node.value === 'string' ? node.value
    : uses.has(node) && !leading(node).length ? uses.get(node).text : undefined);
  // The cases of `var order = "1|0".split("|"), i = 0; while (true) { switch (order[i++]) { ... } break; }`,
  // in run order, with the two declarators that only serve the loop. The declarations may stand apart
  // from the loop, with the encoder's function declarations between them.
  const dispatched = (loop) => {
    const endless = loop.type === 'ForStatement' ? !loop.init && !loop.test && !loop.update
      : loop.type === 'WhileStatement' && ((loop.test.type === 'Literal' && loop.test.value === true) || source.slice(loop.test.start, loop.test.end).replace(/\s/g, '') === '!![]');
    if (!endless || loop.body.type !== 'BlockStatement' || loop.body.body.length !== 2) return undefined;
    const [choice, exit] = loop.body.body;
    if (choice.type !== 'SwitchStatement' || exit.type !== 'BreakStatement' || exit.label) return undefined;
    const pick = choice.discriminant;
    if (pick.type !== 'MemberExpression' || !pick.computed || pick.object.type !== 'Identifier' ||
        pick.property.type !== 'UpdateExpression' || pick.property.prefix || pick.property.operator !== '++' ||
        pick.property.argument.type !== 'Identifier') return undefined;
    const list = parentOf(loop);
    if (!LISTS.has(list.type) && list.type !== 'SwitchCase') return undefined;
    // Each name is declared once, earlier in the same list, and used by the loop and nothing else, so it can go with it.
    const fn = functionOf(loop);
    const declared = (use) => {
      const references = [];
      namedIn(use.name, fn, (other) => { if (isReference(other)) references.push(other); return references.length < 3; });
      const id = references.length === 2 ? references.find((reference) => reference !== use) : undefined;
      const [declarator, key] = id ? parents.get(id) : [];
      if (declarator?.type !== 'VariableDeclarator' || key !== 'id') return undefined;
      const declaration = parentOf(declarator);
      return parentOf(declaration) === list && declaration.end <= loop.start ? declarator : undefined;
    };
    const order = declared(pick.object);
    const index = declared(pick.property.argument);
    if (!order || !index || index.init?.type !== 'Literal' || index.init.value !== 0) return undefined;
    const split = order.init;
    if (split?.type !== 'CallExpression' || split.callee.type !== 'MemberExpression' || leading(split.callee).length || staticKey(split.callee) !== 'split' ||
        split.arguments.length !== 1 || split.arguments[0].type !== 'Literal' || split.arguments[0].value !== '|') return undefined;
    const sequence = textOfOrder(split.callee.object);
    if (sequence === undefined) return undefined;
    const cases = new Map();
    for (const item of choice.cases) {
      if (item.test?.type !== 'Literal' || typeof item.test.value !== 'string' || cases.has(item.test.value)) return undefined;
      cases.set(item.test.value, item.consequent);
    }
    const labels = sequence.split('|');
    if (labels.length !== cases.size || new Set(labels).size !== labels.length || !labels.every((label) => cases.has(label))) return undefined;
    const statements = [];
    for (const [position, label] of labels.entries()) {
      const body = cases.get(label);
      const last = body[body.length - 1];
      const leaves = last?.type === 'ReturnStatement' || last?.type === 'ThrowStatement';
      if (!last || (last.type === 'ContinueStatement' ? last.label : !leaves) || (leaves && position !== labels.length - 1)) return undefined;
      const kept = leaves ? body : body.slice(0, -1);
      if (!kept.every((statement) => movable(statement))) return undefined;
      statements.push(...kept);
    }
    return { statements, declarators: [order, index] };
  };
  // A case can be moved out of its loop when nothing in it jumps to that loop and it declares nothing block-scoped.
  const movable = (statement) => {
    if (statement.type === 'ClassDeclaration' || statement.type === 'FunctionDeclaration' || (statement.type === 'VariableDeclaration' && statement.kind !== 'var')) return false;
    const free = (node, inLoop, inSwitch, labels) => {
      if (FUNCTIONS.has(node.type)) return true;
      if (node.type === 'ContinueStatement') return node.label ? labels.includes(node.label.name) : inLoop;
      if (node.type === 'BreakStatement') return node.label ? labels.includes(node.label.name) : inLoop || inSwitch;
      if (node.type === 'LabeledStatement') return free(node.body, inLoop, inSwitch, [...labels, node.label.name]);
      const loop = inLoop || LOOPS.has(node.type);
      const choice = inSwitch || node.type === 'SwitchStatement';
      for (const childKey in node) {
        if (SKIP.has(childKey)) continue;
        const child = node[childKey];
        if (Array.isArray(child)) { for (const item of child) if (item && typeof item.type === 'string' && !free(item, loop, choice, labels)) return false; }
        else if (child && typeof child.type === 'string' && !free(child, loop, choice, labels)) return false;
      }
      return true;
    };
    return free(statement, false, false, []);
  };

  const straightened = new Map(); // dispatch loop -> its statements in run order
  for (const loop of loopNodes) {
    const found = dispatched(loop);
    if (!found) continue;
    straightened.set(loop, found.statements);
    for (const declarator of found.declarators) dropped.add(declarator);
  }

  // --- writing --------------------------------------------------------------------------------
  let changes = 0;
  /** Whether a node, once rewritten, can stand beside an operator or be called without parentheses. */
  const atomic = (node) => {
    const forward = calls.get(node);
    if (!forward) return ATOMS.has(node.type);
    if (leading(node.callee).length) return true; // written in parentheses
    if (forward.body.type === 'CallExpression') return true;
    return forward.body.type === 'Identifier' && atomic(node.arguments[0]);
  };
  const wrapped = (node) => (atomic(node) ? write(node) : `(${write(node)})`);
  const inline = (call) => {
    const forward = calls.get(call);
    const given = new Map(forward.params.map((param, index) => [param, call.arguments[index]]));
    const build = (node, nested) => {
      if (node.type === 'Identifier') return wrapped(given.get(node.name));
      if (node.type === 'CallExpression') {
        const target = given.get(node.callee.name);
        // A method taken off its object and called through the helper runs without that object as this.
        const callee = target.type === 'Identifier' ? write(target) : target.type === 'MemberExpression' ? `(0, ${write(target)})` : `(${write(target)})`;
        return `${callee}(${node.arguments.map((argument) => {
          if (argument.type !== 'Identifier') return build(argument, false);
          const value = given.get(argument.name);
          return value.type === 'SequenceExpression' ? `(${write(value)})` : write(value);
        }).join(', ')})`;
      }
      const text = `${build(node.left, true)} ${node.operator} ${build(node.right, true)}`;
      return nested ? `(${text})` : text;
    };
    return build(forward.body, false);
  };
  /** The replacement for a node that is itself a table read or a helper call, or undefined. */
  const replaced = (node) => {
    const entry = uses.get(node);
    const text = calls.has(node) ? inline(node) : entry ? JSON.stringify(entry.text) : undefined;
    const first = text === undefined ? [] : leading(calls.has(node) ? node.callee : node);
    return first.length ? `(${[...first.map((node) => write(node)), text].join(', ')})` : text;
  };
  // Text that starts with ( would be read as a call of the line before, where that one has no semicolon.
  const needsSemicolon = (node) => {
    let at = node;
    while (at && at.start === node.start && at.type !== 'ExpressionStatement') at = parentOf(at);
    const before = at?.start === node.start ? previous.get(at) : undefined;
    return Boolean(before) && source.charAt(before.end - 1) !== ';';
  };
  const edit = (node, edits) => {
    const text = replaced(node);
    if (text !== undefined) {
      const [parent, key] = parents.get(node);
      const open = uses.has(node) || atomic(node) || OPEN_SLOTS.has(`${parent.type}:${key}`);
      const mayBecomeDirective = boundaries.has(parent) && /^["']/.test(text);
      const shown = open && !mayBecomeDirective ? text : `(${text})`;
      edits.push({ start: node.start, end: node.end, text: shown.startsWith('(') && needsSemicolon(node) ? `;${shown}` : shown });
      changes++;
      return;
    }
    if (node.type === 'VariableDeclaration' && node.declarations.some((declarator) => dropped.has(declarator))) {
      const kept = node.declarations.filter((declarator) => !dropped.has(declarator));
      changes++;
      if (!kept.length) {
        edits.push({ start: node.start, end: node.end, text: boundaries.get(node) ?? '' });
        return;
      }
      const last = node.declarations[node.declarations.length - 1];
      edits.push({ start: node.start, end: node.end, text: source.slice(node.start, node.declarations[0].start) + kept.map((declarator) => write(declarator)).join(',') + source.slice(last.end, node.end) });
      return;
    }
    const statements = straightened.get(node);
    if (statements) {
      const text = statements.map((statement) => { const line = write(statement); return SELF_ENDING.has(statement.type) || /;\s*$/.test(line) ? line : `${line};`; }).join('\n');
      edits.push({ start: node.start, end: node.end, text });
      changes++;
      return;
    }
    for (const childKey in node) {
      if (SKIP.has(childKey)) continue;
      const child = node[childKey];
      if (Array.isArray(child)) { for (const item of child) if (item && typeof item.type === 'string') edit(item, edits); }
      else if (child && typeof child.type === 'string') edit(child, edits);
    }
  };
  /** The text of a node with everything inside it rewritten. */
  function write(node, replacements) {
    const own = replaced(node);
    if (own !== undefined) { changes++; return own; }
    const edits = [];
    edit(node, edits);
    if (!edits.length) return source.slice(node.start, node.end);
    edits.sort((a, b) => a.start - b.start);
    // Pieces are joined once: reading the end of a string that is being appended to flattens it each time.
    const pieces = [];
    let last = '';
    let length = node.start;
    const put = (text) => {
      if (!text) return;
      pieces.push(text);
      length += text.length;
      last = text.charAt(text.length - 1);
    };
    let cursor = node.start;
    for (const item of edits) {
      put(source.slice(cursor, item.start));
      const start = length;
      // A replacement must not run into a word beside it: `return` and `fetch(x)` are not `returnfetch(x)`.
      if (WORD.test(last) && WORD.test(item.text.charAt(0))) put(' ');
      put(item.text);
      if (WORD.test(item.text.charAt(item.text.length - 1)) && WORD.test(source.charAt(item.end))) put(' ');
      replacements?.push({ start, end: length, sourceStart: item.start, sourceEnd: item.end });
      cursor = item.end;
    }
    put(source.slice(cursor, node.end));
    return pieces.join('');
  }

  if (!uses.size && !calls.size && !dropped.size) return { code: source, changes: 0 };
  const replacements = [];
  const code = source.slice(0, ast.start) + write(ast, replacements) + source.slice(ast.end);
  return changes ? { code, changes, replacements } : { code: source, changes: 0 };
}
