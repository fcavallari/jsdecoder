// Static evaluation of constant expressions.
//
// Nothing from the analysed source is ever executed. Values are modelled: a string from the source is a
// JS string here, but an array is { t: 'array' }, a built-in is { t: 'native', name } and so on. Property
// names that come from the source are only ever looked up in the allowlists in this file, never on a real
// host object, so `x.constructor.constructor` yields a marker for Function and not Function itself.
import { full } from 'acorn-walk';
import { parse } from 'acorn';
import { decodeBase64 } from './bytes.js';

export const UNKNOWN = Symbol('unknown');

const MAX_STEPS = 400_000;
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
  'charAt', 'charCodeAt', 'at', 'concat', 'slice', 'substring', 'substr', 'split', 'toLowerCase', 'toUpperCase',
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

const isObject = (value) => value !== null && typeof value === 'object';
export const isPrimitive = (value) => value !== UNKNOWN && !isObject(value);
const native = (name) => ({ t: 'native', name });
const array = (items) => ({ t: 'array', items });
const cap = (text) => (typeof text === 'string' && text.length > MAX_STRING ? UNKNOWN : text);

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

// obfuscator.io stores its strings in Base64 with a lowercase-first alphabet, UTF-8 inside.
function obfuscatorBase64(text) {
  let bits = 0;
  let count = 0;
  const bytes = [];
  for (const char of text) {
    const index = OBFUSCATOR_ALPHABET.indexOf(char);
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

const name = (node) => (node?.type === 'Identifier' ? node.name : undefined);
const isFunction = (node) => ['FunctionExpression', 'ArrowFunctionExpression', 'FunctionDeclaration'].includes(node?.type);
const numeric = (node) => (node?.type === 'Literal' && typeof node.value === 'number' ? node.value
  : node?.type === 'UnaryExpression' && node.operator === '-' && typeof node.argument?.value === 'number' ? -node.argument.value
    : undefined);

function patternNames(pattern, out) {
  if (!pattern) return;
  switch (pattern.type) {
    case 'Identifier': out.push(pattern.name); break;
    case 'ObjectPattern': for (const property of pattern.properties) patternNames(property.value ?? property.argument, out); break;
    case 'ArrayPattern': for (const element of pattern.elements) patternNames(element, out); break;
    case 'RestElement': patternNames(pattern.argument, out); break;
    case 'AssignmentPattern': patternNames(pattern.left, out); break;
    default: break;
  }
}

// Dean Edwards' packer: eval(function(p,a,c,k,e,d){...}('payload', radix, count, 'w|o|r|d|s'.split('|'), 0, {}))
function packerArguments(node) {
  if (node.type !== 'CallExpression' || node.callee.type !== 'FunctionExpression') return undefined;
  const params = node.callee.params.map(name).join(',');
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

export function createEvaluator(ast, source) {
  let steps = 0;
  let bytes = 0;
  const definitions = new Map(); // name -> { nodes: [value nodes], unstable: boolean }
  const functions = new Map(); // name -> function node
  const stringArrays = new Map(); // array function or variable name -> { items, rotation, node }
  const accessors = new Map(); // function node -> { array, offset, encoding }
  const plumbing = []; // statements that only exist to hide strings
  const memo = new Map();
  const active = new Set();
  const stats = { accessorCalls: 0, unresolvedAccessorCalls: 0, exhausted: false, plumbingKept: false };

  const define = (id, node) => {
    if (!definitions.has(id)) definitions.set(id, { nodes: [], unstable: false });
    if (node) definitions.get(id).nodes.push(node); else definitions.get(id).unstable = true;
  };
  const unstable = (pattern) => { const names = []; patternNames(pattern, names); for (const id of names) define(id, null); };

  // A name stops being a constant once the script changes what it holds without assigning to it: a write
  // through a member (a[0] = x, window.a = x), an in-place array method, or handing the array to a
  // function called on the spot, which is how string arrays are rotated.
  const impure = new Set(); // names whose array may have been changed in place
  const reassigned = new Set(); // names given a new value through window.name = x
  const handedOver = new Set(); // names passed to an immediately-called function
  const computedGlobalWrites = []; // window[expr] = x: the name is known only once expr is folded
  const rootName = (node) => { while (node?.type === 'MemberExpression') node = node.object; return name(node); };
  const staticKey = (node) => (!node.computed ? node.property.name : typeof node.property.value === 'string' ? node.property.value : undefined);
  const memberWrite = (target) => {
    if (target?.type !== 'MemberExpression') return;
    const root = rootName(target);
    if (root) impure.add(root);
    if (target.object.type === 'Identifier' && GLOBAL_OBJECTS.has(target.object.name)) {
      const key = staticKey(target);
      if (key !== undefined) reassigned.add(key); else computedGlobalWrites.push(target.property);
    }
  };

  full(ast, (node) => {
    switch (node.type) {
      case 'CallExpression':
        if (node.callee.type === 'MemberExpression' && MUTATORS.has(staticKey(node.callee))) { const root = rootName(node.callee); if (root) impure.add(root); }
        // An array handed to any function may be changed by it.
        for (const argument of node.arguments) if (argument.type === 'Identifier') handedOver.add(argument.name);
        break;
      case 'NewExpression':
        for (const argument of node.arguments) if (argument.type === 'Identifier') handedOver.add(argument.name);
        break;
      case 'ReturnStatement':
        if (node.argument?.type === 'Identifier') handedOver.add(node.argument.name);
        break;
      case 'ArrayExpression':
        for (const element of node.elements) if (element?.type === 'Identifier') handedOver.add(element.name);
        break;
      case 'Property':
        if (node.value.type === 'Identifier') handedOver.add(node.value.name);
        break;
      case 'VariableDeclarator':
        // A second name for the same array: a change made through either shows through both.
        if (node.init?.type === 'Identifier') handedOver.add(node.init.name);
        if (node.id.type === 'Identifier') { if (node.init) define(node.id.name, node.init); else define(node.id.name, undefined); }
        else unstable(node.id);
        break;
      case 'FunctionDeclaration':
        if (node.id) { define(node.id.name, node); functions.set(node.id.name, node); }
        node.params.forEach(unstable);
        break;
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        node.params.forEach(unstable);
        break;
      case 'AssignmentExpression':
        if (node.left.type === 'Identifier') { if (node.operator === '=') define(node.left.name, node.right); else define(node.left.name, null); }
        else if (node.left.type !== 'MemberExpression') unstable(node.left);
        else memberWrite(node.left);
        if (node.right.type === 'Identifier') handedOver.add(node.right.name);
        break;
      case 'UpdateExpression':
        if (node.argument.type === 'Identifier') define(node.argument.name, null);
        else memberWrite(node.argument);
        break;
      case 'UnaryExpression':
        if (node.operator === 'delete') memberWrite(node.argument);
        break;
      case 'AssignmentPattern':
        if (node.right.type === 'Identifier') handedOver.add(node.right.name);
        break;
      case 'CatchClause': unstable(node.param); break;
      case 'ClassDeclaration': if (node.id) define(node.id.name, null); break;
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
    const items = body.length === 3 && body[0].type === 'VariableDeclaration' ? literalStrings(body[0].declarations[0]?.init) : undefined;
    const replaced = body[1]?.type === 'ExpressionStatement' ? body[1].expression : undefined;
    const replacesItself = replaced?.type === 'AssignmentExpression' && name(replaced.left) === id && replaced.right.type === 'FunctionExpression';
    if (items && replacesItself && body[2].type === 'ReturnStatement') stringArrays.set(id, { items, rotation: 0, node: fn, call: true });
  }
  for (const [id, entry] of definitions) {
    if (entry.unstable || entry.nodes.length !== 1) continue;
    const items = literalStrings(entry.nodes[0]);
    if (items && items.length >= 3) stringArrays.set(id, { items, rotation: 0, node: null, call: false });
  }

  // Reads the index offset and the array out of the first statements of an accessor body. `held` maps a
  // local variable to the array it was given, so a body that only indexes that variable still counts.
  const scanAccessorBody = (fn, held) => {
    const param = name(fn.params[0]);
    let offset;
    let arrayName;
    for (const statement of fn.body.body.slice(0, 4)) {
      const expression = statement.type === 'ExpressionStatement' ? statement.expression : undefined;
      if (expression?.type === 'AssignmentExpression' && name(expression.left) === param &&
          expression.right.type === 'BinaryExpression' && name(expression.right.left) === param) {
        const amount = numeric(expression.right.right);
        if (amount !== undefined) offset = expression.right.operator === '-' ? amount : expression.right.operator === '+' ? -amount : undefined;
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
    const own = fn.id?.name;
    if (!own) return undefined;
    for (const statement of fn.body.body.slice(0, 4)) {
      let expression = statement.type === 'ReturnStatement' ? statement.argument : statement.type === 'ExpressionStatement' ? statement.expression : undefined;
      if (expression?.type === 'SequenceExpression') expression = expression.expressions[0];
      if (expression?.type === 'AssignmentExpression' && expression.operator === '=' && name(expression.left) === own &&
          expression.right.type === 'FunctionExpression' && expression.right.params.length) return expression.right;
    }
    return undefined;
  };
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
        const nodes = definitions.get(fn.id.name)?.nodes ?? [];
        if (offset !== undefined && arrayName !== undefined && nodes.length === 2 && nodes.includes(fn) && nodes.includes(inner)) selfReplacing.set(fn.id.name, fn);
      }
    }
    if (arrayName === undefined || offset === undefined) return undefined;
    const text = source.slice(fn.start, fn.end);
    const encoding = !text.includes(OBFUSCATOR_ALPHABET) ? 'none' : /%\s*0x100|%\s*256/.test(text) ? 'rc4' : 'base64';
    return { array: arrayName, offset, encoding };
  };
  const considerAccessor = (fn, owner) => {
    const found = findAccessor(fn);
    if (found) { accessors.set(fn, found); if (owner) plumbing.push(owner); }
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
  if (accessors.size) for (const entry of stringArrays.values()) if (entry.node) plumbing.push(entry.node);

  function accessorValue(fn, args) {
    const { array: arrayName, offset, encoding } = accessors.get(fn);
    const store = stringArrays.get(arrayName);
    const index = toNum(args[0]);
    stats.accessorCalls++;
    if (store.unsolved || index === UNKNOWN || !Number.isInteger(index - offset)) { stats.unresolvedAccessorCalls++; return UNKNOWN; }
    const raw = store.items[(((index - offset + store.rotation) % store.items.length) + store.items.length) % store.items.length];
    let value = raw;
    if (encoding !== 'none') value = obfuscatorBase64(raw);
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

  function identifier(id, depth) {
    const entry = definitions.get(id);
    if (!entry) return lookupGlobal(id);
    const node = soleDefinition(id);
    if (!node || reassigned.has(id)) return UNKNOWN;
    if (isFunction(node)) return { t: 'fn', node };
    const value = evaluate(node, depth + 1);
    return isObject(value) && value.t === 'array' && (impure.has(id) || handedOver.has(id)) ? UNKNOWN : value;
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
        if (property === 'name') return object.name;
        if (object.name === 'String' && property === 'fromCharCode') return native('String.fromCharCode');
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
        case 'join': { const sep = args.length ? toStr(args[0]) : ','; const parts = items.map((item) => (item == null ? '' : toStr(item))); return sep === UNKNOWN || parts.includes(UNKNOWN) ? UNKNOWN : cap(parts.join(sep)); }
        case 'reverse': return array([...items].reverse());
        case 'slice': return plain ? array(items.slice(...args)) : UNKNOWN;
        case 'concat': {
          const total = args.reduce((sum, arg) => sum + (isObject(arg) && arg.t === 'array' ? arg.items.length : 1), items.length);
          if (total > MAX_ARRAY) { stats.exhausted = true; return UNKNOWN; }
          return array(items.concat(...args.map((arg) => (isObject(arg) && arg.t === 'array' ? arg.items : [arg]))));
        }
        case 'at': return plain ? items.at(args[0]) : UNKNOWN;
        case 'indexOf': return plain ? items.indexOf(args[0]) : UNKNOWN;
        case 'includes': return plain ? items.includes(args[0]) : UNKNOWN;
        case 'flat': {
          const total = items.reduce((sum, item) => sum + (isObject(item) && item.t === 'array' ? item.items.length : 1), 0);
          if (total > MAX_ARRAY) { stats.exhausted = true; return UNKNOWN; }
          return array(items.flatMap((item) => (isObject(item) && item.t === 'array' ? item.items : [item])));
        }
        case 'toString': return toStr(recv);
        case 'entries': case 'keys': case 'values': return { t: 'opaque', str: '[object Array Iterator]' };
        default: return UNKNOWN;
      }
    }
    if (!args.every(isPrimitive)) return UNKNOWN;
    if (typeof recv === 'number') {
      if (method === 'toString') { const radix = args[0] === undefined ? 10 : Number(args[0]); return Number.isInteger(radix) && radix >= 2 && radix <= 36 ? recv.toString(radix) : UNKNOWN; }
      if (method === 'toFixed') return Number.isInteger(args[0] ?? 0) && (args[0] ?? 0) <= 20 ? recv.toFixed(args[0] ?? 0) : UNKNOWN;
      return recv;
    }
    if (typeof recv === 'boolean') return String(recv);
    if (method === 'split') {
      if (args[0] !== undefined && typeof args[0] !== 'string') return UNKNOWN;
      const parts = recv.split(args[0], typeof args[1] === 'number' ? args[1] : undefined);
      return parts.length > MAX_ARRAY ? UNKNOWN : array(parts);
    }
    if ((method === 'replace' || method === 'replaceAll') && !(typeof args[0] === 'string' && typeof args[1] === 'string')) return UNKNOWN;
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
      if (accessors.has(fn.node)) return accessorValue(fn.node, args);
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
      case 'Array': return args.includes(UNKNOWN) ? UNKNOWN : array(args);
      case 'RegExp': return args.length ? UNKNOWN : { t: 'opaque', str: '/(?:)/' };
      case 'String.fromCharCode': {
        if (args.length > MAX_ARRAY) return UNKNOWN;
        const codes = args.map(toNum);
        return codes.includes(UNKNOWN) ? UNKNOWN : String.fromCharCode(...codes);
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
      case 'Identifier': return identifier(node.name, depth);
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
          value = value === UNKNOWN ? UNKNOWN : binary(link.operator, value, evaluate(link.right, depth + 1));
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
        // (a, b) is only b when a does nothing; folding it otherwise would drop a's effect from the readable source.
        if (!node.expressions.slice(0, -1).every((item) => item.type === 'Literal' || isPrimitive(evaluate(item, depth + 1)))) return UNKNOWN;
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
        if (node.callee.type === 'Super' || node.arguments.some((argument) => argument.type === 'SpreadElement')) return UNKNOWN;
        const callee = evaluate(node.callee, depth + 1);
        if (callee === UNKNOWN) return UNKNOWN;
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
    if (++steps > MAX_STEPS || depth > MAX_DEPTH) { stats.exhausted = true; return UNKNOWN; }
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
    if (size > 1024 && PRODUCERS.has(node.type) && (bytes += size) > MAX_BYTES) { stats.exhausted = true; steps = MAX_STEPS; value = UNKNOWN; }
    memo.set(node, value);
    return value;
  }

  // The rotation IIFE shuffles the array until a checksum of its entries matches a constant. Rather than
  // run it, try each rotation and keep the one whose checksum folds to the target.
  // The search has a budget of its own, so a decoy array cannot spend the steps the rest of the script
  // needs. A rotation that is not found leaves the array unread: its lookups answer unknown, not a guess.
  let tries = 0;
  // Only a call that does nothing but rotate may be dropped from the readable source.
  const onlyRotates = (fn) => {
    const [first, loop, ...rest] = fn.body.body;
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
  for (const id of impure) { const store = stringArrays.get(id); if (store) store.unsolved = true; }
  full(ast, (node) => {
    if (node.type !== 'CallExpression' || node.callee.type !== 'FunctionExpression' || !node.arguments.length) return;
    const store = stringArrays.get(name(node.arguments[0]));
    if (!store || store.solved) return;
    const target = node.arguments.length === 2 ? numeric(node.arguments[1]) : undefined;
    let checksum;
    if (target !== undefined) {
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
    for (let rotation = 0; rotation < store.items.length && tries < MAX_ROTATION_TRIES && !stats.exhausted; rotation++, tries++) {
      store.rotation = rotation;
      store.unsolved = false;
      memo.clear();
      const matched = evaluate(checksum) === target;
      store.unsolved = true;
      if (matched) { store.solved = true; store.unsolved = false; break; }
    }
    if (!store.solved) store.rotation = 0;
    memo.clear();
    ({ steps, bytes } = saved);
    stats.exhausted = saved.exhausted;
    stats.accessorCalls = 0;
    stats.unresolvedAccessorCalls = 0;
    if (!store.solved) return;
    if (onlyRotates(node.callee)) plumbing.push(node); else stats.plumbingKept = true;
  });
  // window[expr] = value: the name being replaced is known only now that expr can be folded.
  for (const key of computedGlobalWrites) {
    const property = evaluate(key);
    if (typeof property === 'string') reassigned.add(property);
  }
  if (computedGlobalWrites.length) memo.clear();

  const value = (node) => evaluate(node);
  return {
    value,
    /** The string a node folds to, or undefined. */
    string(node) { const result = value(node); return typeof result === 'string' ? result : undefined; },
    /** The name of the built-in a callee resolves to (eval, Function, setTimeout, ...), or undefined. */
    nativeName(node) { const result = value(node); return isObject(result) && result.t === 'native' ? result.name : undefined; },
    /** The source of a Function() built from folded text, when `node` evaluates to one. */
    builtCode(node) { const result = value(node); return isObject(result) && result.t === 'code' && result.code !== UNKNOWN ? result.code : undefined; },
    /** The function node an identifier or expression resolves to. */
    functionNode(node) { if (isFunction(node)) return node; const result = value(node); return isObject(result) && result.t === 'fn' ? result.node : undefined; },
    /** The single expression a name is ever given, when it has exactly one. */
    definitionOf(id) { return soleDefinition(id); },
    isAccessor(node) { const fn = this.functionNode(node); return Boolean(fn && accessors.has(fn)); },
    plumbing,
    stats,
    hasStringArray: accessors.size > 0,
  };
}
