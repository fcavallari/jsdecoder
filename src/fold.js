// Static evaluation of constant expressions.
//
// Nothing from the analysed source is ever executed. Values are modelled: a string from the source is a
// JS string here, but an array is { t: 'array' }, a built-in is { t: 'native', name } and so on. Property
// names that come from the source are only ever looked up in the allowlists in this file, never on a real
// host object, so `x.constructor.constructor` yields a marker for Function and not Function itself.
import { full, ancestor } from 'acorn-walk';
import { parse } from 'acorn';
import { decodeBase64, decodeHex } from './bytes.js';
import { bindingKeys } from './scope.js';
import { createOrder } from './order.js';
import { findXorDecoders, decodeXorBase64url } from './xor-reader.js';

export const UNKNOWN = Symbol('unknown');

const MAX_STEPS = 400_000; // on top of one step for each node of the script
const MAX_DEPTH = 600;
const MAX_STRING = 512 * 1024;
const MAX_ARRAY = 50_000;

const GLOBAL_OBJECTS = new Set(['window', 'globalThis', 'self', 'top', 'parent', 'frames']);
const GLOBAL_NATIVES = new Set([
  'eval', 'Function', 'setTimeout', 'setInterval', 'String', 'Number', 'Boolean', 'Array', 'Object', 'RegExp', 'Date',
  'atob', 'btoa', 'escape', 'unescape', 'decodeURIComponent', 'decodeURI', 'encodeURIComponent', 'encodeURI',
  'parseInt', 'parseFloat', 'isNaN', 'fetch', 'XMLHttpRequest', 'WebSocket', 'Worker', 'Image',
]);
const STRING_METHODS = new Set([
  'charAt', 'charCodeAt', 'codePointAt', 'at', 'concat', 'slice', 'substring', 'substr', 'split', 'toLowerCase', 'toUpperCase',
  'trim', 'indexOf', 'lastIndexOf', 'includes', 'startsWith', 'endsWith', 'repeat', 'padStart', 'padEnd',
  'replace', 'replaceAll', 'toString', 'valueOf', 'italics', 'bold', 'big', 'small', 'strike', 'sub', 'sup',
  'fixed', 'blink', 'fontcolor', 'fontsize', 'anchor', 'link',
]);
const ARRAY_METHODS = new Set([
  'at', 'concat', 'entries', 'every', 'fill', 'filter', 'find', 'findIndex', 'flat', 'flatMap', 'forEach',
  'includes', 'indexOf', 'join', 'keys', 'lastIndexOf', 'map', 'pop', 'push', 'reduce', 'reverse', 'shift',
  'slice', 'some', 'sort', 'splice', 'unshift', 'values', 'toString',
]);
const NUMBER_METHODS = new Set(['toString', 'toFixed', 'valueOf']);
const MUTATORS = new Set(['push', 'pop', 'shift', 'unshift', 'splice', 'reverse', 'sort', 'fill', 'copyWithin']);
const MAX_BYTES = 32 * 1024 * 1024; // text and array slots the evaluator may produce in one script
const MAX_ROTATION_TRIES = 20_000;
const PRODUCERS = new Set(['CallExpression', 'NewExpression', 'BinaryExpression', 'TemplateLiteral', 'ArrayExpression']);
const OBFUSCATOR_ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';
// Releases of the encoder before 2020 used the ordinary alphabet, in an atob of their own.
const STANDARD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';

const isObject = (value) => value !== null && typeof value === 'object';
export const isPrimitive = (value) => value !== UNKNOWN && !isObject(value);
const validCodePoint = (n) => Number.isInteger(n) && n >= 0 && n <= 0x10ffff;
const characterFunction = (fn) => fn?.t === 'native' && (fn.name === 'String.fromCharCode' || fn.name === 'String.fromCodePoint');
const native = (name) => ({ t: 'native', name });
const array = (items) => ({ t: 'array', items });
const cap = (text) => (typeof text === 'string' && text.length > MAX_STRING ? UNKNOWN : text);

/** The items of nested arrays, `depth` levels down; null when unknown, undefined when there are too many. */
function flatten(items, depth, out = []) {
  for (const item of items) {
    // flat() drops the holes of [,1] but keeps a written undefined, and the model has one value for both.
    if (item === undefined) return null;
    if (depth >= 1 && isObject(item) && item.t === 'array') {
      const inner = flatten(item.items, depth - 1, out);
      if (!inner) return inner;
    } else if (out.push(item) > MAX_ARRAY) return undefined;
  }
  return out;
}

function toStr(value) {
  if (value === UNKNOWN) return UNKNOWN;
  if (!isObject(value)) return String(value);
  switch (value.t) {
    case 'array': {
      const parts = [];
      for (const item of value.items) {
        if (item === undefined || item === null) { parts.push(''); continue; }
        const part = toStr(item);
        if (part === UNKNOWN) return UNKNOWN;
        parts.push(part);
      }
      return cap(parts.join(','));
    }
    case 'native': return `function ${value.name.split('.').pop()}() { [native code] }`;
    case 'method': return `function ${value.name}() { [native code] }`;
    case 'code': return value.code === UNKNOWN ? UNKNOWN : `function anonymous(\n) {\n${value.code}\n}`;
    case 'global': return '[object Window]';
    case 'opaque': return value.str;
    default: return UNKNOWN;
  }
}

function toNum(value) {
  if (value === UNKNOWN) return UNKNOWN;
  if (isObject(value)) {
    const text = toStr(value);
    return text === UNKNOWN ? UNKNOWN : Number(text);
  }
  return Number(value);
}

const truthy = (value) => (value === UNKNOWN ? UNKNOWN : isObject(value) ? true : Boolean(value));

function latin1FromBase64(text) {
  const clean = text.replace(/[\t\n\f\r ]/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) return UNKNOWN;
  const bytes = decodeBase64(clean.padEnd(Math.ceil(clean.length / 4) * 4, '='));
  let out = '';
  for (const byte of bytes) out += String.fromCharCode(byte);
  return out;
}

// obfuscator.io stores its strings in Base64, UTF-8 inside: with a lowercase-first alphabet today, and
// with the ordinary one in its older releases.
function obfuscatorBase64(text, alphabet = OBFUSCATOR_ALPHABET) {
  let bits = 0;
  let count = 0;
  const bytes = [];
  for (const char of text) {
    const index = alphabet.indexOf(char);
    if (index < 0 || index === 64) continue;
    bits = count % 4 ? bits * 64 + index : index;
    if (count++ % 4) bytes.push(0xff & (bits >> ((-2 * count) & 6)));
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bytes));
  } catch {
    return UNKNOWN;
  }
}

function rc4(text, key) {
  if (!key) return UNKNOWN;
  const state = Array.from({ length: 256 }, (_, index) => index);
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + state[i] + key.charCodeAt(i % key.length)) % 256;
    [state[i], state[j]] = [state[j], state[i]];
  }
  let i = 0;
  j = 0;
  let out = '';
  for (let index = 0; index < text.length; index++) {
    i = (i + 1) % 256;
    j = (j + state[i]) % 256;
    [state[i], state[j]] = [state[j], state[i]];
    out += String.fromCharCode(text.charCodeAt(index) ^ state[(state[i] + state[j]) % 256]);
  }
  return out;
}

// The name as written. Inside the evaluator names are read through `name`, which tells apart
// variables that are spelled the same in different functions.
const bare = (node) => (node?.type === 'Identifier' ? node.name : undefined);
const isFunction = (node) => ['FunctionExpression', 'ArrowFunctionExpression', 'FunctionDeclaration'].includes(node?.type);
// A number written as a literal or as arithmetic on literals: the encoder can spell 0xa2 as
// -0x3*0x2ca+0xe9f+-0x59f. Nothing but numbers and + - * / % is read, so this cannot recurse into code.
const numeric = (node, depth = 0) => {
  if (!node || depth > 40) return undefined;
  if (node.type === 'Literal') return typeof node.value === 'number' ? node.value : undefined;
  if (node.type === 'UnaryExpression' && (node.operator === '-' || node.operator === '+')) {
    const value = numeric(node.argument, depth + 1);
    return value === undefined ? undefined : node.operator === '-' ? -value : value;
  }
  if (node.type !== 'BinaryExpression') return undefined;
  const left = numeric(node.left, depth + 1);
  const right = numeric(node.right, depth + 1);
  if (left === undefined || right === undefined) return undefined;
  switch (node.operator) {
    case '+': return left + right;
    case '-': return left - right;
    case '*': return left * right;
    case '/': return left / right;
    case '%': return left % right;
    default: return undefined;
  }
};

function patternNames(pattern, out, name) {
  if (!pattern) return;
  switch (pattern.type) {
    case 'Identifier': out.push(name(pattern)); break;
    case 'ObjectPattern': for (const property of pattern.properties) patternNames(property.value ?? property.argument, out, name); break;
    case 'ArrayPattern': for (const element of pattern.elements) patternNames(element, out, name); break;
    case 'RestElement': patternNames(pattern.argument, out, name); break;
    case 'AssignmentPattern': patternNames(pattern.left, out, name); break;
    default: break;
  }
}

// Dean Edwards' packer: eval(function(p,a,c,k,e,d){...}('payload', radix, count, 'w|o|r|d|s'.split('|'), 0, {}))
function packerArguments(node) {
  if (node.type !== 'CallExpression' || node.callee.type !== 'FunctionExpression') return undefined;
  const params = node.callee.params.map(bare).join(',');
  if (!/^p,a,c,k,e,[dr]$/.test(params)) return undefined;
  const [payload, radix, count, words] = node.arguments;
  if (typeof payload?.value !== 'string' || typeof radix?.value !== 'number' || typeof count?.value !== 'number') return undefined;
  return { payload: payload.value, radix: radix.value, count: count.value, words };
}

function unpack(payload, radix, count, words) {
  if (!Number.isInteger(radix) || radix < 2 || radix > 62 || count > MAX_ARRAY) return UNKNOWN;
  const encode = (value) => (value < radix ? '' : encode(Math.floor(value / radix))) +
    ((value %= radix) > 35 ? String.fromCharCode(value + 29) : value.toString(36));
  const table = new Map();
  for (let index = 0; index < count; index++) table.set(encode(index), words[index] || encode(index));
  return cap(payload.replace(/\b\w+\b/g, (word) => (table.has(word) ? table.get(word) : word)));
}

/** `runsAgain`: the code is not a script of its own, but text such as a handler that may run many times. */
export function createEvaluator(ast, source, { runsAgain = false } = {}) {
  // Every table below is keyed by binding, not by spelling: `E` in one function is not `E` in another.
  const bindingOf = bindingKeys(ast);
  const name = (node) => (node?.type === 'Identifier' ? bindingOf(node) : undefined);
  // Results are remembered, so reading each node once is linear in the size of the script. Only work
  // beyond that is limited: otherwise filler could use up the budget before the code that matters.
  let maxSteps = MAX_STEPS;
  let steps = 0;
  let searching = false; // while the rotation of a string array is being tried out
  let bytes = 0;
  const definitions = new Map(); // binding -> value nodes, instability, and total definition count
  const destructuredAliases = new Map(); // binding -> property and its declaration, for browser loader recognition
  const functions = new Map(); // name -> function node
  const stringArrays = new Map(); // array function or variable name -> { items, rotation, node }
  const accessors = new Map(); // function node -> { array, offset, encoding }
  const plumbing = []; // statements that only exist to hide strings
  const memo = new Map();
  const conversionInputs = new WeakMap(); // modeled conversions whose wrapper reads are part of the model
  const active = new Set();
  const stats = { accessorCalls: 0, unresolvedAccessorCalls: 0, unreadArrays: 0, exhausted: false, plumbingKept: false };

  const define = (id, node) => {
    destructuredAliases.delete(id);
    if (!definitions.has(id)) definitions.set(id, { nodes: [], unstable: false, count: 0 });
    const entry = definitions.get(id);
    entry.count++;
    if (node) entry.nodes.push(node); else entry.unstable = true;
  };
  const unstable = (pattern) => { const names = []; patternNames(pattern, names, name); for (const id of names) define(id, null); };
  const defineDestructuring = (declaration) => {
    for (const property of declaration.id.properties) {
      const target = property.value ?? property.argument;
      const id = name(property.value);
      const singleDefinition = id !== undefined && !definitions.has(id);
      // Keep these bindings unknown to constant folding.
      unstable(target);
      if (singleDefinition) destructuredAliases.set(id, { property, declaration });
    }
  };

  // A name stops being a constant once the script changes what it holds without assigning to it: a write
  // through a member (a[0] = x, window.a = x), an in-place array method, or handing the array to a
  // function called on the spot, which is how string arrays are rotated.
  const impure = new Set(); // names whose array may have been changed in place
  const computedCalls = new Map(); // receiver names -> calls whose method is hidden behind an expression
  const reassigned = new Set(); // names given a new value through window.name = x
  const handedOver = new Set(); // names passed to an immediately-called function
  const computedGlobalWrites = []; // window[expr] = x: the name is known only once expr is folded
  const rootName = (node) => { while (node?.type === 'MemberExpression') node = node.object; return name(node); };
  const staticKey = (node) => (!node.computed ? node.property.name : typeof node.property.value === 'string' ? node.property.value : undefined);
  const memberWrite = (target) => {
    if (target?.type !== 'MemberExpression') return;
    const root = rootName(target);
    if (root) impure.add(root);
    if (target.object.type === 'Identifier' && GLOBAL_OBJECTS.has(name(target.object))) {
      const key = staticKey(target);
      if (key !== undefined) reassigned.add(key); else computedGlobalWrites.push(target.property);
    }
  };

  full(ast, (node) => {
    maxSteps++;
    switch (node.type) {
      case 'CallExpression':
        if (node.callee.type === 'MemberExpression' && MUTATORS.has(staticKey(node.callee))) { const root = rootName(node.callee); if (root) impure.add(root); }
        if (node.callee.type === 'MemberExpression' && node.callee.computed && staticKey(node.callee) === undefined) {
          const root = rootName(node.callee);
          if (root) {
            if (!computedCalls.has(root)) computedCalls.set(root, []);
            computedCalls.get(root).push(node.callee.property);
          }
        }
        // An array handed to any function may be changed by it.
        for (const argument of node.arguments) if (argument.type === 'Identifier') handedOver.add(name(argument));
        break;
      case 'NewExpression':
        for (const argument of node.arguments) if (argument.type === 'Identifier') handedOver.add(name(argument));
        break;
      case 'ReturnStatement':
        if (node.argument?.type === 'Identifier') handedOver.add(name(node.argument));
        break;
      case 'ArrayExpression':
        for (const element of node.elements) if (element?.type === 'Identifier') handedOver.add(name(element));
        break;
      case 'Property':
        if (node.value.type === 'Identifier') handedOver.add(name(node.value));
        break;
      case 'VariableDeclarator':
        // A second name for the same array: a change made through either shows through both.
        if (node.init?.type === 'Identifier') handedOver.add(name(node.init));
        if (node.id.type === 'Identifier') { if (node.init) define(name(node.id), node.init); else define(name(node.id), undefined); }
        else if (node.init && node.id.type === 'ObjectPattern') defineDestructuring(node);
        else unstable(node.id);
        break;
      case 'FunctionDeclaration':
        if (node.id) { define(name(node.id), node); functions.set(name(node.id), node); }
        node.params.forEach(unstable);
        break;
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        node.params.forEach(unstable);
        break;
      case 'AssignmentExpression':
        if (node.left.type === 'Identifier') { if (node.operator === '=') define(name(node.left), node.right); else define(name(node.left), null); }
        else if (node.left.type !== 'MemberExpression') unstable(node.left);
        else memberWrite(node.left);
        if (node.right.type === 'Identifier') handedOver.add(name(node.right));
        break;
      case 'UpdateExpression':
        if (node.argument.type === 'Identifier') define(name(node.argument), null);
        else memberWrite(node.argument);
        break;
      case 'UnaryExpression':
        if (node.operator === 'delete') memberWrite(node.argument);
        break;
      case 'AssignmentPattern':
        if (node.right.type === 'Identifier') handedOver.add(name(node.right));
        break;
      case 'ImportDeclaration':
        for (const specifier of node.specifiers) unstable(specifier.local);
        break;
      case 'CatchClause': unstable(node.param); break;
      case 'ClassDeclaration': if (node.id) define(name(node.id), null); break;
      case 'ForInStatement':
      case 'ForOfStatement':
        if (node.left.type !== 'VariableDeclaration') unstable(node.left);
        else for (const declarator of node.left.declarations) unstable(declarator.id);
        break;
      default: break;
    }
  });
  // `var x;` contributes an undefined entry; a single later assignment still makes x constant.
  for (const entry of definitions.values()) entry.nodes = entry.nodes.filter(Boolean);

  // --- obfuscator.io string arrays -------------------------------------------------------------
  const literalStrings = (node) => (node?.type === 'ArrayExpression' && node.elements.length > 0 &&
    node.elements.every((element) => element?.type === 'Literal' && typeof element.value === 'string')
    ? node.elements.map((element) => element.value) : undefined);

  for (const [id, fn] of functions) {
    // function A(){ var a=[...]; A=function(){return a}; return A(); }
    const body = fn.body.body;
    const returned = body.at(-1)?.type === 'ReturnStatement' ? body.at(-1).argument : undefined;
    const replacement = returned?.type === 'CallExpression' && returned.arguments.length === 0 ? returned.callee : undefined;
    const declarations = body.slice(0, -1).flatMap(statement => statement.type === 'VariableDeclaration' ? statement.declarations : []);
    const array = declarations.find(decl => decl.init?.type === 'ArrayExpression');
    const replacementReturn = replacement?.right?.body?.body;
    const compact = !fn.async && !fn.generator && Boolean(array && name(array.id)) && declarations.at(-1) === array &&
      declarations.slice(0, -1).every(decl => decl.id.type === 'Identifier' && decl.init?.type === 'Identifier') &&
      body.slice(0, -1).every(statement => statement.type === 'VariableDeclaration') &&
      replacement?.type === 'AssignmentExpression' && replacement.operator === '=' && name(replacement.left) === id &&
      replacement.right.type === 'FunctionExpression' && !replacement.right.async && !replacement.right.generator && replacementReturn?.length === 1 &&
      replacementReturn[0].type === 'ReturnStatement' && name(replacementReturn[0].argument) === name(array?.id);
    const oldItems = body.length === 3 && body[0].type === 'VariableDeclaration' ? literalStrings(body[0].declarations[0]?.init) : undefined;
    const replaced = body[1]?.type === 'ExpressionStatement' ? body[1].expression : undefined;
    const oldShape = replaced?.type === 'AssignmentExpression' && name(replaced.left) === id && replaced.right.type === 'FunctionExpression';
    if (compact && array.init.elements.every(Boolean)) {
      const items = literalStrings(array.init);
      stringArrays.set(id, { items, elements: array.init.elements, rotation: 0, node: fn, call: true, unsolved: true, keep: true });
    } else if (oldItems && oldShape && body[2].type === 'ReturnStatement') stringArrays.set(id, { items: oldItems, rotation: 0, node: fn, call: true });
  }
  for (const [id, entry] of definitions) {
    if (entry.unstable || entry.nodes.length !== 1) continue;
    const items = literalStrings(entry.nodes[0]);
    if (items && items.length >= 3) stringArrays.set(id, { items, rotation: 0, node: null, call: false, literal: entry.nodes[0] });
  }

  // Reads the index offset and the array out of the first statements of an accessor body. `held` maps a
  // local variable to the array it was given, so a body that only indexes that variable still counts.
  const scanAccessorBody = (fn, held) => {
    const param = name(fn.params[0]);
    let offset;
    let arrayName;
    for (const statement of fn.body.body.slice(0, 4)) {
      const root = statement.type === 'ReturnStatement' ? statement.argument : statement.type === 'ExpressionStatement' ? statement.expression : undefined;
      const expressions = root?.type === 'SequenceExpression' ? root.expressions : [root];
      for (const expression of expressions) {
      if (expression?.type === 'AssignmentExpression' && name(expression.left) === param && expression.operator === '-=') offset = numeric(expression.right);
      if (expression?.type === 'MemberExpression' && expression.computed) {
        const object = expression.object;
        const callee = object.type === 'CallExpression' && !object.arguments.length ? name(object.callee) : undefined;
        const validIndex = name(expression.property) === param ||
          (expression.property.type === 'AssignmentExpression' && expression.property.operator === '-=' && name(expression.property.left) === param);
        if (validIndex && callee && stringArrays.get(callee)?.call) arrayName = callee;
        if (validIndex && held.has(name(object))) arrayName = held.get(name(object));
        if (expression.property.type === 'AssignmentExpression' && expression.property.operator === '-=' && name(expression.property.left) === param) offset = numeric(expression.property.right);
      }
      if (expression?.type === 'AssignmentExpression' && name(expression.left) === param &&
          expression.right.type === 'BinaryExpression' && name(expression.right.left) === param) {
        const amount = numeric(expression.right.right);
        if (amount !== undefined) offset = expression.right.operator === '-' ? amount : expression.right.operator === '+' ? -amount : undefined;
      }
      }
      if (statement.type === 'VariableDeclaration') {
        for (const declarator of statement.declarations) {
          const init = declarator.init;
          const callee = init?.type === 'CallExpression' ? name(init.callee) : undefined;
          if (callee && stringArrays.get(callee)?.call) { arrayName = callee; if (name(declarator.id)) held.set(name(declarator.id), callee); }
          if (init?.type === 'MemberExpression' && stringArrays.has(name(init.object)) && !stringArrays.get(name(init.object)).call) arrayName = name(init.object);
          if (init?.type === 'MemberExpression' && held.has(name(init.object))) arrayName = held.get(name(init.object));
        }
      }
    }
    return { offset, arrayName };
  };
  // function A(a,b){ var arr=ARR(); return A=function(i,k){ i=i-N; return arr[i]; }, A(a,b); }
  // The accessor replaces itself on its first call; the offset lives in the replacement.
  const selfReplacement = (fn) => {
    const own = name(fn.id);
    if (!own) return undefined;
    for (const statement of fn.body.body.slice(0, 4)) {
      let expression = statement.type === 'ReturnStatement' ? statement.argument : statement.type === 'ExpressionStatement' ? statement.expression : undefined;
      if (expression?.type === 'SequenceExpression') expression = expression.expressions[0];
      if (expression?.type === 'CallExpression') expression = expression.callee;
      if (expression?.type === 'AssignmentExpression' && expression.operator === '=' && name(expression.left) === own &&
          expression.right.type === 'FunctionExpression' && expression.right.params.length) return expression.right;
    }
    return undefined;
  };
  // Values of `var x = ...` declarations that are plumbing: an accessor written as a function expression,
  // and a string array written as a literal once nothing but its accessor and its turning reads it.
  const plumbingValues = new Set();
  const turned = []; // rotation calls that were read
  const selfReplacing = new Map(); // accessor name -> its declaration, when the only other definition is its own replacement
  const findAccessor = (fn) => {
    if (!fn.params.length || fn.body.type !== 'BlockStatement') return undefined;
    const held = new Map();
    let { offset, arrayName } = scanAccessorBody(fn, held);
    if (offset === undefined) {
      const inner = selfReplacement(fn);
      if (inner) {
        const found = scanAccessorBody(inner, held);
        offset = found.offset;
        arrayName = found.arrayName ?? arrayName;
        const nodes = definitions.get(name(fn.id))?.nodes ?? [];
        if (offset !== undefined && arrayName !== undefined && nodes.length === 2 && nodes.includes(fn) && nodes.includes(inner)) selfReplacing.set(name(fn.id), fn);
      }
    }
    if (arrayName === undefined || offset === undefined) return undefined;
    if (stringArrays.get(arrayName)?.keep) {
      const inner = selfReplacement(fn) ?? fn;
      if (fn.async || fn.generator || inner.async || inner.generator ||
          fn.params.some(param => param.type !== 'Identifier') || inner.params.some(param => param.type !== 'Identifier')) return undefined;
      if (inner === fn) {
        if (fn.body.body.length !== 1) return undefined;
      } else {
        if (fn.body.body.length !== 2 || fn.body.body[0].type !== 'VariableDeclaration' ||
            fn.body.body[0].declarations.length !== 1 || inner.body.body.length !== 1) return undefined;
        const returnedCall = fn.body.body[1].type === 'ReturnStatement' ? fn.body.body[1].argument : undefined;
        if (returnedCall?.type !== 'CallExpression' || returnedCall.arguments.length !== fn.params.length ||
            !returnedCall.arguments.every((arg, i) => name(arg) === name(fn.params[i]))) return undefined;
        const decl = fn.body.body[0].declarations[0];
        if (decl.id.type !== 'Identifier' || decl.init?.type !== 'CallExpression' ||
            decl.init.arguments.length || name(decl.init.callee) !== arrayName) return undefined;
      }
      const ret = inner.body.body.at(-1);
      const expr = ret?.type === 'ReturnStatement' ? ret.argument : undefined;
      const parts = expr?.type === 'SequenceExpression' ? expr.expressions : [expr];
      const member = parts.at(-1);
      const param = name(inner.params[0]);
      const indexed = member?.type === 'MemberExpression' && member.computed &&
        (name(member.property) === param || (member.property.type === 'AssignmentExpression' && member.property.operator === '-=' && name(member.property.left) === param));
      const expected = (parts.length === 1 && member?.property?.type === 'AssignmentExpression') ||
        (parts.length === 2 && parts[0].type === 'AssignmentExpression' && parts[0].operator === '-=' &&
         name(parts[0].left) === param && name(member?.property) === param);
      const arrayObject = member?.object;
      const memberArray = arrayObject?.type === 'CallExpression' ? name(arrayObject.callee) : held.get(name(arrayObject));
      if (!indexed || !expected || memberArray !== arrayName) return undefined;
    }
    const text = source.slice(fn.start, fn.end);
    // The RC4 decoder is the one that XORs; the Base64 one only shifts and masks. The modulus is not
    // looked for as text, because the encoder can write 256 as arithmetic.
    let xors = false;
    full(fn, (node) => { if (node.type === 'BinaryExpression' && node.operator === '^') xors = true; });
    const alphabet = text.includes(OBFUSCATOR_ALPHABET) ? OBFUSCATOR_ALPHABET : text.includes(STANDARD_ALPHABET) ? STANDARD_ALPHABET : undefined;
    const encoding = !alphabet ? 'none' : xors || /%\s*0x100|%\s*256/.test(text) ? 'rc4' : 'base64';
    return { array: arrayName, offset, encoding, alphabet };
  };
  const considerAccessor = (fn, owner) => {
    const found = findAccessor(fn);
    if (found) { accessors.set(fn, found); if (owner) plumbing.push(owner); else plumbingValues.add(fn); }
  };
  // The one expression a name stands for: its only definition, or the declaration of a self-replacing accessor.
  const soleDefinition = (id) => {
    const entry = definitions.get(id);
    if (!entry || entry.unstable) return undefined;
    return entry.nodes.length === 1 ? entry.nodes[0] : selfReplacing.get(id);
  };
  for (const fn of functions.values()) considerAccessor(fn, fn);
  for (const entry of definitions.values()) {
    if (!entry.unstable && entry.nodes.length === 1 && entry.nodes[0].type === 'FunctionExpression') considerAccessor(entry.nodes[0], null);
  }
  if (accessors.size) for (const entry of stringArrays.values()) if (entry.node) {
    if (entry.keep) stats.plumbingKept = true; else plumbing.push(entry.node);
  }

  let xorDecoders = new Set();
  const wrappers = new Map(); // wrapper function -> { call, params }
  const forwardedCalls = new WeakSet();
  /** The value a wrapper passes on, given the values it was called with. */
  function forwarded(node, params, args) {
    const constant = numeric(node);
    if (constant !== undefined) return constant;
    if (node.type === 'Identifier') { const index = params.indexOf(name(node)); return index < args.length ? args[index] : UNKNOWN; }
    if (node.type === 'UnaryExpression') { const value = forwarded(node.argument, params, args); return typeof value === 'number' ? -value : UNKNOWN; }
    const left = forwarded(node.left, params, args);
    const right = forwarded(node.right, params, args);
    if (typeof left !== 'number' || typeof right !== 'number') return UNKNOWN;
    return node.operator === '+' ? left + right : left - right;
  }

  function accessorValue(fn, args) {
    const { array: arrayName, offset, encoding, alphabet } = accessors.get(fn);
    const store = stringArrays.get(arrayName);
    const index = toNum(args[0]);
    stats.accessorCalls++;
    if (!store.items || store.unsolved || index === UNKNOWN || !Number.isInteger(index - offset) || index - offset < 0 || index - offset >= store.items.length) { stats.unresolvedAccessorCalls++; return UNKNOWN; }
    const raw = store.items[(((index - offset + store.rotation) % store.items.length) + store.items.length) % store.items.length];
    let value = raw;
    if (encoding !== 'none') value = obfuscatorBase64(raw, alphabet);
    if (encoding === 'rc4' && value !== UNKNOWN) {
      const key = toStr(args[1]);
      value = key === UNKNOWN ? UNKNOWN : rc4(value, key);
    }
    if (value === UNKNOWN) stats.unresolvedAccessorCalls++;
    return value;
  }

  // --- evaluation ------------------------------------------------------------------------------
  function lookupGlobal(id) {
    if (id === 'undefined') return undefined;
    if (id === 'NaN') return NaN;
    if (id === 'Infinity') return Infinity;
    if (GLOBAL_OBJECTS.has(id)) return { t: 'global' };
    if (GLOBAL_NATIVES.has(id)) return native(id);
    return UNKNOWN;
  }

  const readEarly = createOrder(ast, name, (id) => !reassigned.has(id) && Boolean(soleDefinition(id)), runsAgain);

  function definitionAt(identifier, read = identifier) {
    if (identifier?.type !== 'Identifier') return undefined;
    const id = name(identifier);
    const definition = reassigned.has(id) ? undefined : soleDefinition(id);
    return definition && (!read || !readEarly(read, definition)) ? definition : undefined;
  }

  // Resolve browser globals and aliases for the rules without adding new foldable values.
  const isGlobalObject = (node) => evaluate(node)?.t === 'global';
  function isBrowserObject(node, matches, { receiver = isGlobalObject, destructure = false, bare = true } = {}) {
    for (let depth = 0; node && depth < 16; depth++) {
      if (node.type === 'ChainExpression') { node = node.expression; continue; }
      if (node.type === 'MemberExpression') {
        const key = node.computed ? evaluate(node.property) : name(node.property);
        return matches(key) && receiver(node.object);
      }
      if (node.type !== 'Identifier') return false;
      const id = name(node);
      if (!definitions.has(id)) return bare && matches(node.name) && !bindingOf.isBound(node);
      const alias = destructure && destructuredAliases.get(id);
      if (alias) {
        const { property, declaration } = alias;
        if (reassigned.has(id) || (node.start >= declaration.start && node.end <= declaration.end) ||
            readEarly(node, declaration.init)) return false;
        const key = property.computed ? evaluate(property.key) : property.key.name ?? property.key.value;
        return matches(key) && receiver(declaration.init);
      }
      node = definitionAt(node);
    }
    return false;
  }
  const isNavigator = (node) => isBrowserObject(node, (key) => key === 'navigator');
  const isCSS = (node) => isBrowserObject(node, (key) => key === 'CSS' && !reassigned.has(key), { destructure: true });
  function isAudioContext(node) {
    for (let depth = 0; node && depth < 16; depth++) {
      if (node.type === 'NewExpression') {
        return isBrowserObject(node.callee, (key) =>
          (key === 'AudioContext' || key === 'OfflineAudioContext') && !reassigned.has(key), { destructure: true });
      }
      node = node.type === 'ChainExpression' ? node.expression : definitionAt(node);
    }
    return false;
  }

  /** What a name stands for, where `at` (when given) reads it. */
  function identifier(id, depth, at) {
    if (reassigned.has(id)) return UNKNOWN;
    // A declaration without a modeled value can still shadow a built-in.
    if (!definitions.has(id)) return bindingOf.isBound(at) ? UNKNOWN : lookupGlobal(id);
    const node = soleDefinition(id);
    if (!node) return UNKNOWN;
    if (at && readEarly(at, node)) return UNKNOWN;
    if (isFunction(node)) return { t: 'fn', node };
    const value = evaluate(node, depth + 1);
    return isObject(value) && value.t === 'array' && (impure.has(id) || handedOver.has(id) || computedCalls.has(id)) ? UNKNOWN : value;
  }

  function member(object, key) {
    if (key === UNKNOWN) return UNKNOWN;
    const property = isObject(key) ? toStr(key) : typeof key === 'number' ? key : String(key);
    if (property === UNKNOWN) return UNKNOWN;
    if (object === UNKNOWN) return property === 'constructor' ? { t: 'unknown-constructor' } : UNKNOWN;
    if (object === undefined || object === null) return UNKNOWN;
    const index = typeof property === 'number' ? property : /^(0|[1-9]\d*)$/.test(property) ? Number(property) : undefined;
    if (typeof object === 'string') {
      if (index !== undefined) return object[index];
      if (property === 'length') return object.length;
      if (property === 'constructor') return native('String');
      return STRING_METHODS.has(property) ? { t: 'method', recv: object, name: property } : undefined;
    }
    if (typeof object === 'number') {
      if (property === 'constructor') return native('Number');
      return NUMBER_METHODS.has(property) ? { t: 'method', recv: object, name: property } : undefined;
    }
    if (typeof object === 'boolean') {
      if (property === 'constructor') return native('Boolean');
      return property === 'toString' ? { t: 'method', recv: object, name: property } : undefined;
    }
    switch (object.t) {
      case 'array':
        if (index !== undefined) return object.items[index];
        if (property === 'length') return object.items.length;
        if (property === 'constructor') return native('Array');
        return ARRAY_METHODS.has(property) ? { t: 'method', recv: object, name: property } : undefined;
      case 'native':
        if (property === 'constructor') return native('Function');
        if (property === 'name') return object.name.split('.').at(-1);
        if (object.name === 'String' && !impure.has('String') && (property === 'fromCharCode' || property === 'fromCodePoint')) return native('String.' + property);
        return UNKNOWN;
      case 'method':
      case 'code':
      case 'fn':
      case 'unknown-constructor':
        return property === 'constructor' ? native('Function') : UNKNOWN;
      case 'global':
        return lookupGlobal(property);
      case 'opaque':
        return property === 'constructor' && object.ctor ? native(object.ctor) : UNKNOWN;
      default:
        return UNKNOWN;
    }
  }

  function callMethod({ recv, name: method }, args) {
    if (args.some((arg) => arg === UNKNOWN)) return UNKNOWN;
    if (isObject(recv) && recv.t === 'array') {
      const { items } = recv;
      const plain = args.every(isPrimitive);
      switch (method) {
        case 'join': { const sep = args[0] === undefined ? ',' : toStr(args[0]); const parts = items.map((item) => (item == null ? '' : toStr(item))); return sep === UNKNOWN || parts.includes(UNKNOWN) ? UNKNOWN : cap(parts.join(sep)); }
        // Really the same array turned in place, so == must not tell it apart from the original.
        case 'reverse': return { ...array([...items].reverse()), inPlace: true };
        case 'slice': return plain ? array(items.slice(...args)) : UNKNOWN;
        case 'concat': {
          const total = args.reduce((sum, arg) => sum + (isObject(arg) && arg.t === 'array' ? arg.items.length : 1), items.length);
          if (total > MAX_ARRAY) { stats.exhausted = true; return UNKNOWN; }
          return array(items.concat(...args.map((arg) => (isObject(arg) && arg.t === 'array' ? arg.items : [arg]))));
        }
        case 'at': return plain ? items.at(args[0]) : UNKNOWN;
        // indexOf skips the holes of [,1], which the model cannot tell from a written undefined.
        case 'indexOf': return plain && !(args[0] === undefined && items.includes(undefined)) ? items.indexOf(...args) : UNKNOWN;
        case 'includes': return plain ? items.includes(...args) : UNKNOWN;
        case 'flat': {
          if (!plain) return UNKNOWN;
          const flattened = flatten(items, args[0] === undefined ? 1 : Math.trunc(Number(args[0])) || 0);
          if (flattened === undefined) stats.exhausted = true;
          return flattened ? array(flattened) : UNKNOWN;
        }
        case 'toString': return toStr(recv);
        case 'entries': case 'keys': case 'values': return { t: 'opaque', str: '[object Array Iterator]' };
        default: return UNKNOWN;
      }
    }
    if (!args.every(isPrimitive)) return UNKNOWN;
    if (typeof recv === 'number') {
      if (method === 'toString') { const radix = args[0] === undefined ? 10 : Number(args[0]); return Number.isInteger(radix) && radix >= 2 && radix <= 36 ? recv.toString(radix) : UNKNOWN; }
      if (method === 'toFixed') return Number.isInteger(args[0] ?? 0) && (args[0] ?? 0) >= 0 && (args[0] ?? 0) <= 20 ? recv.toFixed(args[0] ?? 0) : UNKNOWN;
      return recv;
    }
    if (typeof recv === 'boolean') return String(recv);
    if (method === 'split') {
      if (args[0] !== undefined && typeof args[0] !== 'string') return UNKNOWN;
      const parts = recv.split(args[0], args[1]); // the limit is a primitive: "" and false mean 0
      return parts.length > MAX_ARRAY ? UNKNOWN : array(parts);
    }
    if (method === 'replace' || method === 'replaceAll') {
      const [search, replacement] = args;
      if (typeof search !== 'string' || typeof replacement !== 'string') return UNKNOWN;
      // Replacement tokens can copy prefixes and suffixes on every match.
      if (method === 'replaceAll') {
        if (replacement.includes('$')) return UNKNOWN;
        const count = search ? Math.floor(recv.length / search.length) : recv.length + 1;
        if (recv.length + count * Math.max(0, replacement.length - search.length) > MAX_STRING) return UNKNOWN;
      }
    }
    if (method === 'repeat' && !(Number.isInteger(args[0]) && args[0] >= 0 && recv.length * args[0] <= MAX_STRING)) return UNKNOWN;
    if ((method === 'padStart' || method === 'padEnd') && !(Number.isInteger(args[0]) && args[0] <= MAX_STRING)) return UNKNOWN;
    try {
      // `method` is one of STRING_METHODS and every argument is a primitive, so this is a pure string operation.
      return cap(String.prototype[method].apply(recv, args));
    } catch {
      return UNKNOWN;
    }
  }

  function returnedBy(code) {
    // Function("return X")() is how encoders reach globals and characters they cannot spell.
    if (code === UNKNOWN || code.length > 4096) return UNKNOWN;
    let body;
    try {
      body = parse(`(function(){${code}\n})`, { ecmaVersion: 'latest' }).body[0].expression.body.body;
    } catch {
      return UNKNOWN;
    }
    if (body.length !== 1 || body[0].type !== 'ReturnStatement' || !body[0].argument) return UNKNOWN;
    const argument = body[0].argument;
    if (argument.type === 'ThisExpression') return { t: 'global' };
    if (argument.type === 'Identifier') return lookupGlobal(argument.name);
    if (argument.type === 'Literal') return argument.regex ? { t: 'opaque', str: argument.raw, ctor: 'RegExp' } : argument.value;
    if (argument.type === 'ObjectExpression' && !argument.properties.length) return { t: 'opaque', str: '[object Object]', ctor: 'Object' };
    return UNKNOWN;
  }

  function call(fn, args, depth) {
    if (fn === UNKNOWN || !isObject(fn)) return UNKNOWN;
    if (fn.t === 'method') return callMethod(fn, args);
    if (fn.t === 'code') return returnedBy(fn.code);
    if (fn.t === 'fn') {
      if (xorDecoders.has(fn.node)) return decodeXorBase64url(args[0], args[1] === undefined ? '#' : args[1]) ?? UNKNOWN;
      if (accessors.has(fn.node)) return accessorValue(fn.node, args);
      const wrapper = wrappers.get(fn.node);
      if (wrapper) return depth > MAX_DEPTH ? UNKNOWN : call(evaluate(wrapper.call.callee, depth + 1), wrapper.call.arguments.map((argument) => forwarded(argument, wrapper.params, args)), depth + 1);
      if (fn.node.params.length) return UNKNOWN;
      const body = fn.node.body;
      const returned = body.type !== 'BlockStatement' ? body
        : body.body.length === 1 && body.body[0].type === 'ReturnStatement' ? body.body[0].argument : undefined;
      return returned ? evaluate(returned, depth + 1) : UNKNOWN;
    }
    if (fn.t !== 'native') return UNKNOWN;
    const first = args[0];
    const text = () => (args.length ? toStr(first) : UNKNOWN);
    const pure = (operation) => { const input = text(); if (input === UNKNOWN) return UNKNOWN; try { return cap(operation(input)); } catch { return UNKNOWN; } };
    switch (fn.name) {
      case 'Function': return { t: 'code', code: args.length ? toStr(args.at(-1)) : '' };
      case 'String': return args.length ? toStr(first) : '';
      case 'Number': return args.length ? toNum(first) : 0;
      case 'Boolean': return truthy(first);
      case 'Array':
        // Array(length) creates holes, which this model cannot represent.
        if (args.length === 1 && typeof first === 'number') return UNKNOWN;
        return args.includes(UNKNOWN) ? UNKNOWN : array(args);
      case 'RegExp': return args.length ? UNKNOWN : { t: 'opaque', str: '/(?:)/' };
      case 'String.fromCharCode':
      case 'String.fromCodePoint': {
        if (args.length > MAX_ARRAY) return UNKNOWN;
        const codes = args.map(toNum);
        if (codes.includes(UNKNOWN)) return UNKNOWN;
        if (fn.name === 'String.fromCharCode') return String.fromCharCode(...codes);
        if (!codes.every(validCodePoint)) return UNKNOWN;
        return String.fromCodePoint(...codes);
      }
      case 'atob': return pure(latin1FromBase64);
      case 'btoa': return pure((input) => btoa(input));
      case 'escape': return pure((input) => escape(input));
      case 'unescape': return pure((input) => unescape(input));
      case 'decodeURIComponent': return pure((input) => decodeURIComponent(input));
      case 'decodeURI': return pure((input) => decodeURI(input));
      case 'encodeURIComponent': return pure((input) => encodeURIComponent(input));
      case 'encodeURI': return pure((input) => encodeURI(input));
      case 'parseInt': { const input = text(); const radix = args.length > 1 ? toNum(args[1]) : undefined; return input === UNKNOWN || radix === UNKNOWN ? UNKNOWN : parseInt(input, radix); }
      case 'parseFloat': { const input = text(); return input === UNKNOWN ? UNKNOWN : parseFloat(input); }
      default: return UNKNOWN;
    }
  }

  function binary(operator, left, right) {
    if (left === UNKNOWN || right === UNKNOWN) return UNKNOWN;
    if (operator === '===' || operator === '!==') {
      if (isObject(left) || isObject(right)) return UNKNOWN;
      return operator === '===' ? left === right : left !== right;
    }
    if ((operator === '==' || operator === '!=') && isObject(left) && isObject(right)) {
      // Two objects are equal only when they are the same one. Arrays made in two places are not; one
      // model can stand for several real arrays, such as the results of f() == f().
      if (left.t === 'native' && right.t === 'native') return (left.name === right.name) === (operator === '==');
      if (left.t === 'method' && right.t === 'method' && left.name === right.name &&
          typeof left.recv === typeof right.recv && left.recv.t === right.recv.t) return operator === '==';
      return left.t === 'array' && right.t === 'array' && left !== right && !left.inPlace && !right.inPlace ? operator === '!=' : UNKNOWN;
    }
    const a = isObject(left) ? toStr(left) : left;
    const b = isObject(right) ? toStr(right) : right;
    if (a === UNKNOWN || b === UNKNOWN) return UNKNOWN;
    switch (operator) {
      case '+': return typeof a === 'string' || typeof b === 'string' ? cap(String(a) + String(b)) : Number(a) + Number(b);
      case '-': return a - b;
      case '*': return a * b;
      case '/': return a / b;
      case '%': return a % b;
      case '**': return a ** b;
      case '|': return a | b;
      case '&': return a & b;
      case '^': return a ^ b;
      case '<<': return a << b;
      case '>>': return a >> b;
      case '>>>': return a >>> b;
      case '==': return a == b; // eslint-disable-line eqeqeq
      case '!=': return a != b; // eslint-disable-line eqeqeq
      case '<': return a < b;
      case '>': return a > b;
      case '<=': return a <= b;
      case '>=': return a >= b;
      default: return UNKNOWN;
    }
  }

  // Recognize only direct, unshadowed byte conversions. No mutable buffer is exposed to the model.
  function byteText(node, depth) {
    const global = (id, expected) => name(id) === expected && !definitions.has(expected) &&
      !reassigned.has(expected) && !impure.has(expected);
    const receiver = node.callee.object;
    const method = staticKey(node.callee);
    if (method === 'decode' && receiver.type === 'NewExpression' && global(receiver.callee, 'TextDecoder') &&
        !receiver.arguments.length && node.arguments.length === 1) {
      const view = node.arguments[0];
      if (view.type !== 'NewExpression' || !global(view.callee, 'Uint8Array') || view.arguments.length !== 1) return UNKNOWN;
      const input = evaluate(view.arguments[0], depth + 1);
      if (input?.t !== 'array' || !input.items.every(isPrimitive)) return UNKNOWN;
      conversionInputs.set(node, view.arguments);
      return new TextDecoder().decode(Uint8Array.from(input.items));
    }
    if (method !== 'toString' || receiver.type !== 'CallExpression' || receiver.callee.type !== 'MemberExpression' ||
        !global(receiver.callee.object, 'Buffer') || staticKey(receiver.callee) !== 'from' || receiver.arguments.length !== 2 ||
        node.arguments.length > 1 || (node.arguments.length && !['utf8', 'utf-8'].includes(evaluate(node.arguments[0], depth + 1)))) return UNKNOWN;
    const [text, encoding] = receiver.arguments.map((arg) => evaluate(arg, depth + 1));
    if (typeof text !== 'string' || text.length > MAX_STRING) return UNKNOWN;
    let data;
    if (encoding === 'hex' && text.length % 2 === 0 && /^[\da-f]*$/i.test(text)) data = decodeHex(text);
    else if ((encoding === 'base64' || encoding === 'base64url') && /^[\w+/-]*={0,2}$/.test(text)) {
      const raw = text.replace(/=+$/, '').replaceAll('-', '+').replaceAll('_', '/');
      if (raw.length % 4 === 1) return UNKNOWN;
      data = decodeBase64(raw.padEnd(Math.ceil(raw.length / 4) * 4, '='));
    } else return UNKNOWN;
    const decoded = cap(new TextDecoder('utf-8', { ignoreBOM: true }).decode(data));
    if (decoded !== UNKNOWN) conversionInputs.set(node, [...receiver.arguments, ...node.arguments]);
    return decoded;
  }

  // Model only the exact one-argument character conversion, never a general callback.
  function mapCharacters(items, callback, depth) {
    if (callback?.type !== 'ArrowFunctionExpression' || callback.async || callback.params.length !== 1) return UNKNOWN;
    const expr = callback.body;
    const param = name(callback.params[0]);
    if (!param || expr.type !== 'CallExpression' || expr.arguments.length !== 1 || name(expr.arguments[0]) !== param) return UNKNOWN;
    const fn = evaluate(expr.callee, depth + 1);
    if (!characterFunction(fn) || !items.every(Number.isFinite)) return UNKNOWN;
    if (fn.name === 'String.fromCodePoint' && !items.every(validCodePoint)) return UNKNOWN;
    return array(items.map((n) => fn.name === 'String.fromCodePoint' ? String.fromCodePoint(n) : String.fromCharCode(n)));
  }

  function compute(node, depth) {
    switch (node.type) {
      case 'Literal': return node.regex || typeof node.value === 'bigint' ? UNKNOWN : node.value;
      case 'TemplateLiteral': {
        let out = node.quasis[0].value.cooked ?? '';
        for (let index = 0; index < node.expressions.length; index++) {
          const part = toStr(evaluate(node.expressions[index], depth + 1));
          if (part === UNKNOWN) return UNKNOWN;
          out += part + (node.quasis[index + 1].value.cooked ?? '');
        }
        return cap(out);
      }
      case 'ArrayExpression': {
        if (node.elements.length > MAX_ARRAY) return UNKNOWN;
        const items = [];
        for (const element of node.elements) {
          if (element?.type === 'SpreadElement') return UNKNOWN;
          const value = element ? evaluate(element, depth + 1) : undefined;
          if (value === UNKNOWN) return UNKNOWN;
          items.push(value);
        }
        return array(items);
      }
      case 'Identifier': return identifier(name(node), depth, node);
      case 'UnaryExpression': {
        if (node.operator === 'void') return undefined;
        const value = evaluate(node.argument, depth + 1);
        if (value === UNKNOWN) return UNKNOWN;
        switch (node.operator) {
          case '!': return !truthy(value);
          case '+': return toNum(value);
          case '-': { const number = toNum(value); return number === UNKNOWN ? UNKNOWN : -number; }
          case '~': { const number = toNum(value); return number === UNKNOWN ? UNKNOWN : ~number; }
          default: return UNKNOWN;
        }
      }
      case 'BinaryExpression': {
        // Encoders emit `a+b+c+...` chains thousands of terms long; walk the left spine without recursion.
        const chain = [];
        let left = node;
        while (left.type === 'BinaryExpression' && !memo.has(left)) { chain.push(left); left = left.left; }
        let value = evaluate(left, depth + 1);
        for (let index = chain.length - 1; index >= 0; index--) {
          const link = chain[index];
          if (value !== UNKNOWN) {
            const right = evaluate(link.right, depth + 1);
            // a == a is the one comparison of two objects that is certain to find the same one.
            const same = isObject(value) && /^[!=]=$/.test(link.operator) && link.left.type === 'Identifier' && name(link.left) === name(link.right);
            value = same ? link.operator === '==' : binary(link.operator, value, right);
          }
          if (index > 0) memo.set(link, value);
        }
        return value;
      }
      case 'LogicalExpression': {
        const left = evaluate(node.left, depth + 1);
        const test = truthy(left);
        if (test === UNKNOWN) return UNKNOWN;
        if (node.operator === '&&') return test ? evaluate(node.right, depth + 1) : left;
        if (node.operator === '||') return test ? left : evaluate(node.right, depth + 1);
        return left === undefined || left === null ? evaluate(node.right, depth + 1) : left;
      }
      case 'ConditionalExpression': {
        const test = truthy(evaluate(node.test, depth + 1));
        return test === UNKNOWN ? UNKNOWN : evaluate(test ? node.consequent : node.alternate, depth + 1);
      }
      case 'SequenceExpression':
        // (a, b) is b. Whatever a does is kept in the readable source by the rewriter.
        return evaluate(node.expressions.at(-1), depth + 1);
      case 'MemberExpression': {
        if (node.object.type === 'Super') return UNKNOWN;
        const object = evaluate(node.object, depth + 1);
        const key = node.computed ? evaluate(node.property, depth + 1) : node.property.name;
        return member(object, key);
      }
      case 'CallExpression': {
        const packed = packerArguments(node);
        if (packed) {
          const words = evaluate(packed.words, depth + 1);
          return isObject(words) && words.t === 'array' && words.items.every((word) => typeof word === 'string')
            ? unpack(packed.payload, packed.radix, packed.count, words.items) : UNKNOWN;
        }
        if (node.callee.type === 'Super') return UNKNOWN;
        if (node.callee.type === 'MemberExpression') {
          if (staticKey(node.callee) === 'apply' && node.arguments.length === 2) {
            const fn = evaluate(node.callee.object, depth + 1);
            if (characterFunction(fn) && evaluate(node.arguments[0], depth + 1) == null) {
              const list = evaluate(node.arguments[1], depth + 1);
              const result = list?.t === 'array' ? call(fn, list.items, depth) : UNKNOWN;
              if (result !== UNKNOWN) conversionInputs.set(node, [node.callee.object, ...node.arguments]);
              return result;
            }
          }
          const decoded = byteText(node, depth);
          if (decoded !== UNKNOWN) return decoded;
        }
        // The lookup inside a wrapper is written in terms of its parameters: it has no value of its own,
        // and is not a lookup the analysis failed to read.
        if (forwardedCalls.has(node)) return UNKNOWN;
        const callee = evaluate(node.callee, depth + 1);
        if (callee === UNKNOWN) return UNKNOWN;
        if (node.arguments.some((arg) => arg.type === 'SpreadElement')) {
          if (!characterFunction(callee)) return UNKNOWN;
          const args = [];
          for (const arg of node.arguments) {
            if (arg.type === 'SpreadElement') {
              const spread = evaluate(arg.argument, depth + 1);
              if (spread?.t !== 'array' || args.length + spread.items.length > MAX_ARRAY) return UNKNOWN;
              args.push(...spread.items);
            } else args.push(evaluate(arg, depth + 1));
          }
          return call(callee, args, depth);
        }
        if (callee?.t === 'method' && callee.name === 'map' && node.arguments.length === 1) {
          return mapCharacters(callee.recv.items, node.arguments[0], depth);
        }
        // Literal patterns only. Never run an input regular expression in the host.
        if (callee?.t === 'method' && ['replace', 'replaceAll'].includes(callee.name) && node.arguments[0]?.regex) {
          const { pattern, flags } = node.arguments[0].regex;
          if (node.arguments.length !== 2 || !/^[\w #,:;-]+$/.test(pattern) ||
              !(flags === 'g' || (!flags && callee.name === 'replace'))) return UNKNOWN;
          return callMethod({ ...callee, name: flags ? 'replaceAll' : 'replace' }, [pattern, evaluate(node.arguments[1], depth + 1)]);
        }
        return call(callee, node.arguments.map((argument) => evaluate(argument, depth + 1)), depth);
      }
      case 'NewExpression': {
        const callee = evaluate(node.callee, depth + 1);
        if (!isObject(callee) || callee.t !== 'native' || !['Function', 'Array'].includes(callee.name)) return UNKNOWN;
        return call(callee, node.arguments.map((argument) => evaluate(argument, depth + 1)), depth);
      }
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        return { t: 'fn', node };
      case 'ChainExpression': return evaluate(node.expression, depth + 1);
      default: return UNKNOWN;
    }
  }

  function evaluate(node, depth = 0) {
    if (!node) return UNKNOWN;
    if (memo.has(node)) return memo.get(node);
    // Plain text and the names of built-ins cost nothing to read, so they never run out. The rotation
    // search is the exception: it forgets every result and starts over thousands of times.
    if (!searching && (node.type === 'Literal' || (node.type === 'Identifier' && !definitions.has(name(node))))) return compute(node, depth);
    if (++steps > (searching ? MAX_STEPS : maxSteps) || depth > MAX_DEPTH) { stats.exhausted = true; return UNKNOWN; }
    if (active.has(node)) return UNKNOWN;
    active.add(node);
    let value;
    try {
      value = compute(node, depth);
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      stats.exhausted = true;
      value = UNKNOWN;
    }
    active.delete(node);
    // The step budget counts expressions, not what they produce; large results are charged here.
    const size = typeof value === 'string' ? value.length : isObject(value) && value.t === 'array' ? value.items.length * 8 : 0;
    if (size > 1024 && PRODUCERS.has(node.type) && (bytes += size) > MAX_BYTES) { stats.exhausted = true; steps = maxSteps; value = UNKNOWN; }
    memo.set(node, value);
    return value;
  }

  // --- lookup wrappers ---------------------------------------------------------------------------
  // function w(a, b, c, d, e) { return accessor(e - 0x133, d); }
  // The encoder hides each lookup behind a function that reorders its arguments and shifts the index.
  // Such a function is read by putting the caller's values in place of its parameters; its body is
  // only ever parameters, numbers, + and -, so nothing of the script is run to do it.
  const forwardable = (node, params, depth = 0) => depth < 8 && (
    (node.type === 'Identifier' && params.includes(name(node))) || numeric(node) !== undefined ||
    (node.type === 'UnaryExpression' && node.operator === '-' && forwardable(node.argument, params, depth + 1)) ||
    (node.type === 'BinaryExpression' && (node.operator === '+' || node.operator === '-') &&
      forwardable(node.left, params, depth + 1) && forwardable(node.right, params, depth + 1)));
  if (accessors.size) {
    const candidates = [];
    full(ast, (node) => {
      if (!isFunction(node) || accessors.has(node) || !node.params.length || node.body.type !== 'BlockStatement' || node.body.body.length !== 1) return;
      const returned = node.body.body[0].type === 'ReturnStatement' ? node.body.body[0].argument : undefined;
      const params = node.params.map(name);
      if (returned?.type !== 'CallExpression' || returned.callee.type !== 'Identifier' || params.includes(undefined) || params.includes(name(returned.callee))) return;
      if (!returned.arguments.length || !returned.arguments.every((argument) => forwardable(argument, params))) return;
      candidates.push({ node, call: returned, params });
    });
    // A wrapper may forward to another wrapper, so keep going until a pass finds no new one.
    for (let found = true; found;) {
      found = false;
      for (const candidate of candidates) {
        if (wrappers.has(candidate.node)) continue;
        const target = evaluate(candidate.call.callee);
        if (!isObject(target) || target.t !== 'fn' || !(accessors.has(target.node) || wrappers.has(target.node))) continue;
        wrappers.set(candidate.node, candidate);
        if (candidate.node.type === 'FunctionDeclaration') plumbing.push(candidate.node);
        else plumbingValues.add(candidate.node);
        forwardedCalls.add(candidate.call);
        found = true;
      }
      memo.clear();
    }
  }

  // The rotation IIFE shuffles the array until a checksum of its entries matches a constant. Rather than
  // run it, try each rotation and keep the one whose checksum folds to the target.
  // The search has a budget of its own, so a decoy array cannot spend the steps the rest of the script
  // needs. A rotation that is not found leaves the array unread: its lookups answer unknown, not a guess.
  let tries = 0;
  // Only a call that does nothing but rotate may be dropped from the readable source.
  const onlyRotates = (fn) => {
    const [first, loop, ...rest] = fn.body.body.filter((statement) =>
      statement.type !== 'FunctionDeclaration' || !wrappers.has(statement));
    if (rest.length || first?.type !== 'VariableDeclaration' || loop?.type !== 'WhileStatement' || loop.body.type !== 'BlockStatement') return false;
    const [attempt, ...more] = loop.body.body;
    if (more.length || attempt?.type !== 'TryStatement' || attempt.finalizer || !attempt.handler) return false;
    const shuffle = (statement) => statement?.type === 'ExpressionStatement' && statement.expression.type === 'CallExpression' &&
      statement.expression.arguments.length === 1 && statement.expression.arguments[0].type === 'CallExpression' && !statement.expression.arguments[0].arguments.length;
    const [declared, test, ...tail] = attempt.block.body;
    return !tail.length && declared?.type === 'VariableDeclaration' && declared.declarations.length === 1 && test?.type === 'IfStatement' &&
      test.consequent.type === 'BreakStatement' && shuffle(test.alternate) &&
      attempt.handler.body.body.length === 1 && shuffle(attempt.handler.body.body[0]);
  };
  // Older releases of the encoder turn the array a fixed number of times instead:
  //   (function (list, n) { var turn = function (k) { while (--k) { list.push(list.shift()); } }; turn(++n); }(ARRAY, 0x1dd));
  // The self-defending form reaches the same call through function (f, m) { f(++m); }, from code that
  // first checks it has not been reformatted. Either way the array ends up turned n times. This is
  // only read when the one use of the turning function is that call, so nothing else can turn it too.
  const isTurn = (fn, list) => {
    if (fn?.type !== 'FunctionExpression' || fn.params.length !== 1 || fn.body.body.length !== 1) return false;
    const counter = name(fn.params[0]);
    const loop = fn.body.body[0];
    const step = loop.type === 'WhileStatement' && loop.body.type === 'BlockStatement' && loop.body.body.length === 1 ? loop.body.body[0].expression : undefined;
    const method = (call, key) => call?.type === 'CallExpression' && call.callee.type === 'MemberExpression' && name(call.callee.object) === list && staticKey(call.callee) === key;
    return Boolean(counter) && loop.test?.type === 'UpdateExpression' && loop.test.prefix && loop.test.operator === '--' && name(loop.test.argument) === counter &&
      method(step, 'push') && step.arguments.length === 1 && method(step.arguments[0], 'shift') && step.arguments[0].arguments.length === 0;
  };
  const increments = (node, id) => node?.type === 'UpdateExpression' && node.prefix && node.operator === '++' && name(node.argument) === id;
  const fixedRotation = (call) => {
    const fn = call.callee;
    if (fn.params.length !== 2 || call.arguments.length !== 2 || fn.body.type !== 'BlockStatement') return undefined;
    const [list, count] = fn.params.map(name);
    const times = numeric(call.arguments[1]);
    if (!list || !count || list === count || !Number.isInteger(times) || times < 0) return undefined;
    let turn;
    const passers = new Set(); // names of function (f, m) { f(++m); }
    const seen = new Map();
    full(fn.body, (node) => {
      if (node.type === 'Identifier') seen.set(name(node), (seen.get(name(node)) ?? 0) + 1);
      if (node.type !== 'VariableDeclarator' || !name(node.id) || node.init?.type !== 'FunctionExpression') return;
      if (isTurn(node.init, list)) turn = turn === undefined ? name(node.id) : null;
      const [first, second] = node.init.params.map(name);
      const only = node.init.body.body.length === 1 ? node.init.body.body[0].expression : undefined;
      if (node.init.params.length === 2 && only?.type === 'CallExpression' && name(only.callee) === first && only.arguments.length === 1 && increments(only.arguments[0], second)) passers.add(name(node.id));
    });
    // The array is touched by the turning function alone, which is used once, as is the count.
    if (!turn || seen.get(list) !== 2 || seen.get(turn) !== 2 || seen.get(count) !== 1) return undefined;
    let reached = 0;
    let direct;
    full(fn.body, (node) => {
      if (node.type !== 'CallExpression') return;
      if (name(node.callee) === turn && node.arguments.length === 1 && increments(node.arguments[0], count)) { reached++; direct = node; }
      if (passers.has(name(node.callee)) && node.arguments.length === 2 && name(node.arguments[0]) === turn && name(node.arguments[1]) === count) reached++;
    });
    if (reached !== 1) return undefined;
    const [declared, called] = fn.body.body;
    const plain = fn.body.body.length === 2 && declared.type === 'VariableDeclaration' && declared.declarations.length === 1 &&
      called.type === 'ExpressionStatement' && called.expression === direct;
    return { times, plain };
  };

  // Where each literal array's name is written, gathered once.
  let written;
  const usedOnlyBy = (id, call) => {
    if (accessors.size > 64) return false;
    if (!written) {
      written = new Map();
      full(ast, (node) => {
        if (node.type !== 'Identifier' || !stringArrays.get(name(node))?.literal) return;
        if (!written.has(name(node))) written.set(name(node), []);
        written.get(name(node)).push(node);
      });
    }
    const owners = [...accessors.keys(), call];
    let outside = 0;
    for (const node of written.get(id) ?? []) {
      if (!owners.some((owner) => node.start >= owner.start && node.end <= owner.end) && ++outside > 1) return false;
    }
    return outside === 1;
  };

  // Newer encoders keep the array call in a for-loop initializer and the checksum in the if itself.
  // Accept only the complete loop shape with matching push/shift operations in both paths.
  const compactRotation = (call) => {
    const fn = call.callee;
    if (call.arguments.length || fn.generator || fn.async || fn.params.some(param => param.type !== 'Identifier') || fn.body.type !== 'BlockStatement' || fn.body.body.length !== 1) return undefined;
    const loop = fn.body.body[0];
    if (loop.type !== 'ForStatement' || loop.test || loop.update || loop.init?.type !== 'VariableDeclaration' || loop.body.type !== 'TryStatement') return undefined;
    const attempt = loop.body, statements = attempt.block.body;
    if (attempt.finalizer || !attempt.handler || statements.length !== 2 || attempt.handler.body.body.length !== 1) return undefined;
    const test = statements[0], cmp = test.type === 'IfStatement' ? test.test : undefined;
    if (test.consequent?.type !== 'BreakStatement' || test.alternate || cmp?.type !== 'BinaryExpression' || !['===', '=='].includes(cmp.operator)) return undefined;
    const target = numeric(cmp.left), checksum = cmp.right;
    if (target === undefined) return undefined;
    const isShuffle = (statement, id) => {
      const push = statement?.type === 'ExpressionStatement' ? statement.expression : undefined;
      const shift = push?.arguments?.[0];
      const method = (call, key) => call?.type === 'CallExpression' && call.callee.type === 'MemberExpression' &&
        name(call.callee.object) === id && (staticKey(call.callee) ?? evaluate(call.callee.property)) === key;
      return method(push, 'push') && push.arguments.length === 1 && method(shift, 'shift') && shift.arguments.length === 0;
    };
    for (const decl of loop.init.declarations) {
      const init = decl.init;
      const id = name(decl.id), provider = init?.type === 'CallExpression' && init.arguments.length === 0 ? name(init.callee) : undefined;
      if (id && decl === loop.init.declarations.at(-1) &&
          loop.init.declarations.slice(0, -1).every(d => d.id.type === 'Identifier' && d.init?.type === 'Identifier') &&
          stringArrays.has(provider) && isShuffle(statements[1], id) && isShuffle(attempt.handler.body.body[0], id))
        return { provider, target, checksum };
    }
    return undefined;
  };
  const topLevelCalls = new WeakSet();
  const executableCalls = [];
  ancestor(ast, { CallExpression(node, _state, parents) {
    const enclosing = parents.slice(0, -1);
    if (enclosing.every((parent, i) => !isFunction(parent) ||
        (enclosing[i - 1]?.type === 'CallExpression' && enclosing[i - 1].callee === parent))) executableCalls.push(node);
    if (parents.slice(0, -1).every(parent => ['Program', 'ExpressionStatement', 'UnaryExpression', 'SequenceExpression'].includes(parent.type))) topLevelCalls.add(node);
  } });
  const providerUses = new Map();
  full(ast, node => {
    if (node.type !== 'Identifier' || !stringArrays.has(name(node))) return;
    if (!providerUses.has(name(node))) providerUses.set(name(node), []);
    providerUses.get(name(node)).push(node);
  });
  for (const id of impure) { const store = stringArrays.get(id); if (store) store.unsolved = true; }
  full(ast, (node) => {
    if (node.type !== 'CallExpression' || node.callee.type !== 'FunctionExpression') return;
    const compact = !node.arguments.length && topLevelCalls.has(node) ? compactRotation(node) : undefined;
    const store = stringArrays.get(compact?.provider ?? name(node.arguments[0]));
    if (!store || store.solved) return;
    if (compact) {
      const accessorFns = [...accessors].filter(([, entry]) => entry.array === compact.provider).map(([fn]) => fn);
      const owners = [store.node, node, ...accessorFns];
      if (executableCalls.some(call => {
        if (call.end > node.start) return false;
        const target = evaluate(call.callee);
        return target?.t === 'fn' && accessorFns.includes(target.node);
      })) { store.unsolved = true; return; }
      if ((providerUses.get(compact.provider) ?? []).some(use => !owners.some(owner => owner && use.start >= owner.start && use.end <= owner.end))) {
        store.unsolved = true;
        return;
      }
    }
    if (compact && !store.items) {
      const items = store.elements.map(element => evaluate(element));
      if (items.some(item => typeof item !== 'string')) { store.unsolved = true; return; }
      store.items = items;
      memo.clear();
    }
    if (!store.items) return;
    // Only for an array nothing else can have reordered: its name is used where it is declared, by its
    // accessors and by this one call. Otherwise it is left unread, like any rotation that cannot be solved.
    const fixed = store.tried || store.unsolved || !store.literal ? undefined : fixedRotation(node);
    if (fixed && !usedOnlyBy(name(node.arguments[0]), node)) { store.tried = true; store.unsolved = true; return; }
    if (fixed) {
      store.tried = true;
      store.rotation = fixed.times % store.items.length;
      store.solved = true;
      store.unsolved = false;
      if (fixed.plain) { plumbing.push(node); turned.push(node); } else stats.plumbingKept = true;
      return;
    }
    const target = compact?.target ?? (node.arguments.length === 2 ? numeric(node.arguments[1]) : undefined);
    let checksum = compact?.checksum;
    if (target !== undefined && !checksum) {
      full(node.callee.body, (inner) => {
        if (checksum || inner.type !== 'TryStatement') return;
        const first = inner.block.body[0];
        if (first?.type === 'VariableDeclaration') checksum = first.declarations[0].init;
      });
    }
    store.unsolved = true;
    if (!checksum || store.tried) return;
    store.tried = true;
    const saved = { steps, bytes, exhausted: stats.exhausted };
    steps = 0;
    bytes = 0;
    stats.exhausted = false;
    searching = true;
    for (let rotation = 0; rotation < store.items.length && tries < MAX_ROTATION_TRIES && !stats.exhausted; rotation++, tries++) {
      store.rotation = rotation;
      store.unsolved = false;
      memo.clear();
      const matched = evaluate(checksum) === target;
      store.unsolved = true;
      if (matched) { store.solved = true; store.unsolved = false; break; }
    }
    searching = false;
    if (!store.solved) store.rotation = 0;
    memo.clear();
    ({ steps, bytes } = saved);
    stats.exhausted = saved.exhausted;
    stats.accessorCalls = 0;
    stats.unresolvedAccessorCalls = 0;
    if (!store.solved) return;
    if (compact) { plumbing.push(node); stats.plumbingKept = true; }
    else if (onlyRotates(node.callee)) plumbing.push(node); else stats.plumbingKept = true;
  });
  // Start conservatively: a computed method may mutate its receiver, including when the key itself
  // depends on that receiver. Only release arrays whose calls all resolve to non-mutating methods.
  // String-array rotations and lookup wrappers are available now, so encoded "push" is recognized.
  const readOnlyReceivers = [];
  for (const [id, keys] of computedCalls) {
    if (keys.every((key) => {
      const method = evaluate(key);
      return typeof method === 'string' && ARRAY_METHODS.has(method) && !MUTATORS.has(method);
    })) readOnlyReceivers.push(id);
  }
  for (const id of readOnlyReceivers) computedCalls.delete(id);
  // Accessors read their tables directly, so invalidate those tables as well as ordinary array values.
  for (const id of computedCalls.keys()) {
    const store = stringArrays.get(id);
    if (store) store.unsolved = true;
  }
  if (computedCalls.size || readOnlyReceivers.length) memo.clear();

  // A literal array can go from the readable source when its name is used by its accessors and its
  // turning call and by nothing else, since those go too.
  const literalArrays = new Map();
  for (const found of accessors.values()) { const store = stringArrays.get(found.array); if (store?.literal && !store.unsolved) literalArrays.set(found.array, store); }
  // A string array whose order could not be worked out hides every string read from it, including through
  // lookups the evaluator never reaches, so it is counted whether or not any lookup was resolved.
  stats.unreadArrays = new Set([...accessors.values()].map((found) => found.array).filter((id) => stringArrays.get(id)?.unsolved)).size;
  if (literalArrays.size) {
    for (const [id, store] of literalArrays) {
      const call = turned.find((node) => name(node.arguments[0]) === id);
      if (call && usedOnlyBy(id, call)) plumbingValues.add(store.literal);
    }
  }
  // window[expr] = value: the name being replaced is known only now that expr can be folded.
  for (const key of computedGlobalWrites) {
    const property = evaluate(key);
    if (typeof property === 'string') reassigned.add(property);
  }
  if (computedGlobalWrites.length) memo.clear();

  // Every use of the accessor, or of a wrapper of it, must be one this evaluator reads: a call by name, or
  // handing it to an alias that can be followed. Any other use (an alias given a value twice, a ternary,
  // an object or array, an argument, .call) passes it somewhere the evaluator cannot follow, so the strings
  // read through it stay hidden. Each counts as a lookup left unresolved, which also keeps the accessor and
  // its array in the readable code for that use to reach. Uses inside the plumbing itself do not count.
  if (accessors.size) {
    const lookupFn = (target) => isObject(target) && target.t === 'fn' && (accessors.has(target.node) || wrappers.has(target.node));
    const lookups = new Set();
    for (const [id, entry] of definitions) {
      if (entry.nodes.some((node) => node.type === 'Identifier' || isFunction(node)) && lookupFn(identifier(id, 0))) lookups.add(id);
    }
    const inside = [...accessors.keys(), ...wrappers.keys(), ...[...stringArrays.values()].map((entry) => entry.node).filter(Boolean)];
    const accounted = new Set();
    full(ast, (node) => {
      if (node.type === 'CallExpression') accounted.add(node.callee);
      else if (node.type === 'VariableDeclarator') { accounted.add(node.id); if (lookups.has(name(node.id))) accounted.add(node.init); }
      else if (node.type === 'AssignmentExpression' && node.left.type === 'Identifier') { accounted.add(node.left); if (node.operator === '=' && lookups.has(name(node.left))) accounted.add(node.right); }
      else if (isFunction(node)) { accounted.add(node.id); for (const param of node.params) accounted.add(param); }
    });
    full(ast, (node) => {
      if (node.type !== 'Identifier' || accounted.has(node) || !lookups.has(name(node))) return;
      if (inside.some((fn) => node.start >= fn.start && node.end <= fn.end)) return;
      stats.unresolvedAccessorCalls++;
    });
  }

  xorDecoders = findXorDecoders(ast, { string: node => { const result = evaluate(node); return typeof result === 'string' ? result : undefined; }, definitionOf: node => node?.type === 'Identifier' ? soleDefinition(name(node)) : undefined }, bindingOf);
  memo.clear();
  const value = (node) => evaluate(node);
  return {
    value,
    isGlobalObject,
    isNavigator,
    isBrowserStorage(node) { return isBrowserObject(node, (key) => key === 'localStorage' || key === 'sessionStorage'); },
    isWorkerConstructor(node) { return isBrowserObject(node, (key) => key === 'Worker' || key === 'SharedWorker', { destructure: true }); },
    isServiceWorkerContainer(node) {
      return isBrowserObject(node, (key) => key === 'serviceWorker', { destructure: true, bare: false, receiver: isNavigator });
    },
    isWorklet(node) {
      return isBrowserObject(node, (key) => key === 'audioWorklet', { destructure: true, bare: false, receiver: isAudioContext }) ||
        isBrowserObject(node, (key) => key === 'paintWorklet', { destructure: true, bare: false, receiver: isCSS });
    },
    isURLConstructor(node) { return isBrowserObject(node, (key) => key === 'URL' && !reassigned.has(key)); },
    isRequestConstructor(node) { return isBrowserObject(node, (key) => key === 'Request' && !reassigned.has(key), { destructure: true }); },
    isImportScripts(node) { return isBrowserObject(node, (key) => key === 'importScripts', { destructure: true }); },
    isBrowserGlobal(node, target) { return isBrowserObject(node, (key) => key === target, { destructure: true }); },
    /** Source expressions that still need inspecting after recognizing the intrinsic wrapper. */
    conversionInputs(node) { return node.type === 'CallExpression' && value(node) !== UNKNOWN ? conversionInputs.get(node) : undefined; },
    /** The string a node folds to, or undefined. */
    string(node) { const result = value(node); return typeof result === 'string' ? result : undefined; },
    /** The name of the built-in a callee resolves to (eval, Function, setTimeout, ...), or undefined. */
    nativeName(node) { const result = value(node); return isObject(result) && result.t === 'native' ? result.name : undefined; },
    /** The function node an identifier or expression resolves to. */
    functionNode(node) { if (isFunction(node)) return node; const result = value(node); return isObject(result) && result.t === 'fn' ? result.node : undefined; },
    /** The single expression the variable an Identifier node refers to is ever given, when it has exactly one. */
    definitionOf(identifier) { return identifier?.type === 'Identifier' ? soleDefinition(name(identifier)) : undefined; },
    definitionAt,
    bindingDefinitionCount(identifier) {
      const id = name(identifier);
      return reassigned.has(id) ? undefined : definitions.get(id)?.count;
    },
    isAccessor(node) { const fn = this.functionNode(node); return Boolean(fn && (accessors.has(fn) || wrappers.has(fn))); },
    plumbing,
    /** Whether the value of a declaration is plumbing that goes once every lookup is resolved. */
    isPlumbingValue(node) { return plumbingValues.has(node); },
    stats,
    hasStringArray: accessors.size > 0,
  };
}
