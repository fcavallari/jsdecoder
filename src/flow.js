// Source-to-sink data flow: does something sensitive reach something that leaves the page?
//
// The analysis tracks lexical bindings within one script. Any assignment of tainted data marks the
// binding throughout that script. Findings require an absolute URL, or an unresolved destination
// for cookies, keystrokes and clipboard text.
import { full, fullAncestor } from 'acorn-walk';
import { UNKNOWN } from './fold.js';
import { patternIdentifiers } from './scope.js';

const KEY_EVENTS = new Set(['keydown', 'keyup', 'keypress']);
const CLIPBOARD_EVENTS = new Set(['paste', 'copy', 'cut']);
const KEY_PROPERTIES = new Set(['key', 'keyCode', 'which', 'code', 'charCode']);
const LABELS = { cookie: 'cookies', storage: 'browser storage', form: 'form values', keys: 'keystrokes', clipboard: 'clipboard text' };
const REACH = { relative: 0, unresolved: 1, absolute: 2 };
const ALWAYS_SENSITIVE = new Set(['cookie', 'keys', 'clipboard']);

const name = (node) => (node?.type === 'Identifier' ? node.name : undefined);
const isFunction = (node) => ['FunctionExpression', 'ArrowFunctionExpression', 'FunctionDeclaration'].includes(node?.type);

function children(node) {
  const out = [];
  for (const [key, child] of Object.entries(node)) {
    if (key === 'loc' || key === 'type') continue;
    if (Array.isArray(child)) { for (const item of child) if (item && typeof item.type === 'string') out.push(item); }
    else if (child && typeof child.type === 'string') out.push(child);
  }
  return out;
}

/** What a variable may be given: x = a ? new XMLHttpRequest() : new ActiveXObject(...), or x = y = new ... */
function given(node, depth = 0) {
  if (!node || depth > 8) return [];
  if (node.type === 'ConditionalExpression') return [...given(node.consequent, depth + 1), ...given(node.alternate, depth + 1)];
  if (node.type === 'LogicalExpression') return [...given(node.left, depth + 1), ...given(node.right, depth + 1)];
  if (node.type === 'AssignmentExpression') return given(node.right, depth + 1);
  return [node];
}

export function collectFlows(ast, evaluator, helpers, bindingOf) {
  const { property, documentObject, isLocationCall, isLocationWrite, isSendBeacon, isClipboardRead, isNewBrowser, prefix } = helpers;
  const keyOf = (node) => node?.type === 'Identifier' ? bindingOf(node) : undefined;
  const tainted = new Map(); // binding -> Set of kinds
  const keyParams = new Set(); // first parameter of key event listeners
  const clipboardParams = new Set();
  const globalClipboardHandlers = [];
  const functionBindings = new Set();
  // Which receiver each binding can refer to. Aliases of one receiver share its XHR URL.
  const held = new Map();
  const holder = (node) => held.get(keyOf(node));
  const calls = new WeakMap();
  const receiverArguments = new Map(); // parameter binding -> argument binding, when consistent across calls
  const minimumArity = new Map();
  const fetchParameters = new Set(); // an anonymous inline call passes the browser API to `fetch`
  const writes = new Map();
  const flows = [];
  const records = new WeakMap();
  const uncertainRecords = new WeakSet();

  const opaqueProducer = (node) => {
    const expression = node.type === 'ChainExpression' ? node.expression : node;
    return ['CallExpression', 'NewExpression', 'AwaitExpression'].includes(expression.type) && evaluator.value(node) === UNKNOWN;
  };
  const isRecord = (node) => {
    if (node?.type !== 'ObjectExpression') return false;
    let ownValue = false;
    for (const entry of node.properties) {
      if (entry.type !== 'Property' || entry.kind !== 'init') return false;
      const key = (entry.computed ? undefined : name(entry.key)) ?? entry.key.value;
      if (key === undefined || key === '__proto__') return false;
      if (key === 'value') {
        // An opaque producer can return form data that the taint pass cannot follow.
        if (given(entry.value).some(opaqueProducer)) return false;
        ownValue = true;
      }
    }
    return ownValue;
  };
  const recordOrigin = (node) => {
    if (!node) return undefined;
    if (records.has(node)) return records.get(node);
    const aliases = new Set();
    let current = node;
    while (current?.type === 'Identifier' && bindingOf.isBound(current) && !records.has(current) && !aliases.has(current)) {
      aliases.add(current);
      current = evaluator.definitionAt(current);
    }
    const origin = records.has(current) ? records.get(current) : isRecord(current) ? current : undefined;
    if (current) records.set(current, origin);
    for (const alias of aliases) records.set(alias, origin);
    return origin;
  };
  const markUncertain = (node) => {
    const origin = recordOrigin(node);
    if (origin) uncertainRecords.add(origin);
  };
  const isMemberRead = (node, ancestors) => {
    const member = ancestors.at(-2);
    if (member?.type !== 'MemberExpression' || member.object !== node) return false;
    const chain = ancestors.at(-3)?.type === 'ChainExpression';
    const access = chain ? ancestors.at(-3) : member;
    const parent = ancestors.at(chain ? -4 : -3);
    const outer = ancestors.at(chain ? -5 : -4);
    if (parent?.type === 'AssignmentExpression' || parent?.type === 'AssignmentPattern' ||
        parent?.type === 'ForInStatement' || parent?.type === 'ForOfStatement') return parent.left !== access;
    if (parent?.type === 'UpdateExpression' || (parent?.type === 'UnaryExpression' && parent.operator === 'delete')) return false;
    if (parent?.type === 'CallExpression' || parent?.type === 'NewExpression') return parent.callee !== access;
    if (parent?.type === 'Property' && outer?.type === 'ObjectPattern') return false;
    return !['ArrayPattern', 'ObjectPattern', 'RestElement', 'TaggedTemplateExpression'].includes(parent?.type);
  };

  const destination = (node) => {
    const text = node ? prefix(node) : undefined;
    if (text === undefined || text === '') return { kind: 'unresolved', label: 'a destination built at run time' };
    const trimmed = text.trim();
    if (/^([a-z][a-z0-9+.-]*:)?\/\//i.test(trimmed)) return { kind: 'absolute', label: trimmed.replace(/[?#].*$/, '').slice(0, 80) };
    return { kind: 'relative', label: trimmed };
  };

  const isImage = (node) => isNewBrowser(node, 'Image') || (node?.type === 'CallExpression' && property(node.callee) === 'createElement' &&
    documentObject(node.callee.object) &&
    ['img', 'image'].includes(String(evaluator.string(node.arguments[0])).toLowerCase()));

  const resolvesTo = (node, matches) => {
    for (let depth = 0; node && depth < 16; depth++) {
      if (matches(node)) return true;
      node = node.type === 'ChainExpression' ? node.expression : evaluator.definitionAt(node);
    }
    return false;
  };
  const isClipboardEventTarget = (node) => resolvesTo(node, (target) =>
    documentObject(target) || evaluator.isGlobalObject(target) ||
    (['body', 'documentElement'].includes(property(target)) && documentObject(target.object)) ||
    (target.type === 'CallExpression' && ['querySelector', 'getElementById'].includes(property(target.callee)) &&
      documentObject(target.callee.object)));
  const noteClipboardParam = (handler) => {
    const params = evaluator.functionNode(handler)?.params;
    const key = keyOf(params?.[0]);
    if (key && !params.slice(1).some((param) => keyOf(param) === key)) clipboardParams.add(key);
  };
  const isClipboardEventRead = (callee) => property(callee) === 'getData' && resolvesTo(callee.object, (data) =>
    property(data) === 'clipboardData' && resolvesTo(data.object, (event) => {
      const key = keyOf(event);
      return clipboardParams.has(key) && !writes.has(key) && !functionBindings.has(key);
    }));

  const sourceKind = (node) => {
    if ((node.type === 'Identifier' || node.type === 'MemberExpression') && evaluator.isBrowserStorage(node)) return 'storage';
    if (node.type === 'MemberExpression') {
      const key = property(node);
      if (key === 'cookie' && documentObject(node.object)) return 'cookie';
      if (key === 'value') {
        const record = recordOrigin(node.object);
        if (!record || uncertainRecords.has(record)) return 'form';
      }
      if (KEY_PROPERTIES.has(key) && keyParams.has(keyOf(node.object))) return 'keys';
    }
    if (node.type === 'CallExpression') {
      if (isClipboardRead(node.callee) || isClipboardEventRead(node.callee)) return 'clipboard';
    }
    return undefined;
  };

  const taintOf = (node, into = new Set(), depth = 0) => {
    if (!node) return into;
    // Nesting this deep is not followed; saying so keeps the verdict from calling the code fully read.
    if (depth > 200) { evaluator.stats.exhausted = true; return into; }
    const kind = sourceKind(node);
    if (kind) into.add(kind);
    if (node.type === 'Identifier') for (const item of tainted.get(keyOf(node)) ?? []) into.add(item);
    if (isFunction(node)) return into;
    for (const child of children(node)) {
      if (node.type === 'MemberExpression' && child === node.property && !node.computed) continue;
      if (node.type === 'Property' && child === node.key && child !== node.value && !node.computed) continue;
      taintOf(child, into, depth + 1);
    }
    return into;
  };

  let changed = false;
  const mark = (id, kinds) => {
    if (!id || !kinds.size) return;
    if (!tainted.has(id)) tainted.set(id, new Set());
    const set = tainted.get(id);
    for (const kind of kinds) if (!set.has(kind)) { set.add(kind); changed = true; }
  };
  const rootBinding = (node) => { let current = node; while (current?.type === 'MemberExpression') current = current.object; return keyOf(current); };
  const noteWrites = (pattern) => {
    for (const identifier of patternIdentifiers(pattern)) {
      const key = bindingOf(identifier);
      writes.set(key, (writes.get(key) ?? 0) + 1);
    }
  };

  fullAncestor(ast, (node, _state, ancestors) => {
    // A record must stay within member reads and aliases with a single stable definition.
    if (node.type === 'Identifier' || node.type === 'ObjectExpression') {
      const parent = ancestors.at(-2);
      const memberRead = isMemberRead(node, ancestors);
      const declarator = parent?.type === 'VariableDeclarator';
      const localAlias = declarator && parent.init === node && ancestors.at(-4)?.type !== 'ExportNamedDeclaration' &&
        evaluator.definitionAt(parent.id, null) === node;
      if (!memberRead && !localAlias && !(declarator && parent.id === node)) markUncertain(node);
    }
    if (node.type === 'ExportNamedDeclaration' && !node.source) {
      for (const specifier of node.specifiers) markUncertain(specifier.local);
    }
    if (node.type === 'CallExpression') {
      const { callee, arguments: args } = node;
      const globalListener = name(callee) === 'addEventListener' && !bindingOf.isBound(callee);
      if (property(callee) === 'addEventListener' || globalListener) {
        const event = evaluator.string(args[0]);
        if (!globalListener && KEY_EVENTS.has(event)) {
          const listener = evaluator.functionNode(args[1]);
          const key = keyOf(listener?.params[0]);
          if (key) keyParams.add(key);
        }
        if (CLIPBOARD_EVENTS.has(event)) {
          if (globalListener) globalClipboardHandlers.push(args[1]);
          else if (isClipboardEventTarget(callee.object)) noteClipboardParam(args[1]);
        }
      }
    }
    if (node.type === 'AssignmentExpression' && /^onkey(down|up|press)$/.test(property(node.left) ?? '')) {
      const listener = evaluator.functionNode(node.right);
      const key = keyOf(listener?.params[0]);
      if (key) keyParams.add(key);
    }
    if (node.type === 'AssignmentExpression' && node.operator === '=' && /^on(paste|copy|cut)$/.test(property(node.left) ?? '') &&
        isClipboardEventTarget(node.left.object)) noteClipboardParam(node.right);
    if (node.type === 'CallExpression') {
      const target = evaluator.functionNode(node.callee);
      if (target) {
        calls.set(node, target);
        const spread = node.arguments.findIndex((argument) => argument.type === 'SpreadElement');
        const arity = Math.min(target.params.length, spread === -1 ? node.arguments.length : spread);
        minimumArity.set(target, Math.min(minimumArity.get(target) ?? arity, arity));
        if (node.callee === target && !target.id) {
          const index = target.params.findLastIndex((param) => name(param) === 'fetch');
          if (index >= 0 && index < arity && evaluator.nativeName(node.arguments[index]) === 'fetch') {
            fetchParameters.add(keyOf(target.params[index]));
          }
        }
        for (let index = 0; index < arity; index++) {
          const id = keyOf(target.params[index]);
          if (!id) continue;
          const argument = keyOf(node.arguments[index]);
          if (argument === id) continue;
          // Combining different receivers here could pair a destination from one call with data from another.
          if (!receiverArguments.has(id)) receiverArguments.set(id, argument);
          else if (receiverArguments.get(id) !== argument) receiverArguments.set(id, undefined);
        }
      }
    }
    const target = node.type === 'VariableDeclarator' ? node.id : node.type === 'AssignmentExpression' ? node.left : undefined;
    if (node.type === 'AssignmentExpression' || (node.type === 'VariableDeclarator' && node.init)) noteWrites(target);
    if (node.type === 'FunctionDeclaration' && node.id) {
      functionBindings.add(keyOf(node.id));
      if (node.id.name === 'fetch') noteWrites(node.id);
    }
    if (node.type === 'UpdateExpression') noteWrites(node.argument);
    if (node.type === 'ForInStatement' || node.type === 'ForOfStatement') {
      if (node.left.type === 'VariableDeclaration') for (const declaration of node.left.declarations) noteWrites(declaration.id);
      else noteWrites(node.left);
    }
    const key = keyOf(target);
    if (key) for (const value of given(node.init ?? node.right)) {
      const holds = { request: isNewBrowser(value, 'XMLHttpRequest'), socket: isNewBrowser(value, 'WebSocket'), image: isImage(value) };
      if (!holds.request && !holds.socket && !holds.image) continue;
      if (!held.has(key)) held.set(key, {});
      const entry = held.get(key);
      if (holds.request) entry.request = true;
      if (holds.image) entry.image = true;
      // Of several addresses, the one that says most about where the data goes.
      if (holds.socket) {
        const to = destination(value.arguments[0]);
        if (!entry.socket || REACH[to.kind] > REACH[entry.socket.kind]) entry.socket = to;
      }
    }
  });
  if (!writes.has('addEventListener')) {
    for (const handler of globalClipboardHandlers) noteClipboardParam(handler);
  }
  // Missing arguments and unknown spread positions invalidate a link, without walking
  // the full parameter list at every call.
  for (const [target, arity] of minimumArity) {
    for (let index = arity; index < target.params.length; index++) receiverArguments.delete(keyOf(target.params[index]));
  }
  for (const [parameter, argument] of receiverArguments) {
    if (writes.has(parameter) || (writes.get(argument) ?? 0) > 1) receiverArguments.delete(parameter);
  }

  for (let pass = 0; pass < 12; pass++) {
    changed = false;
    for (const [parameter, argument] of receiverArguments) {
      const entry = held.get(argument);
      if (entry && !held.has(parameter)) {
        held.set(parameter, entry);
        changed = true;
      }
    }
    full(ast, (node) => {
      if (node.type === 'VariableDeclarator' && node.init) mark(keyOf(node.id), taintOf(node.init));
      if (node.type === 'AssignmentExpression') mark(rootBinding(node.left), taintOf(node.right));
      if (node.type === 'CallExpression') {
        const method = property(node.callee);
        if (['push', 'unshift', 'append', 'set', 'add'].includes(method)) {
          const kinds = new Set();
          for (const argument of node.arguments) taintOf(argument, kinds);
          mark(rootBinding(node.callee.object), kinds);
        }
        // promise.then(text => ...) and array.forEach(item => ...): the callback's first parameter carries the data.
        if (['then', 'forEach', 'map'].includes(method) && isFunction(node.arguments[0])) {
          mark(keyOf(node.arguments[0].params[0]), taintOf(node.callee.object));
        }
        const target = calls.get(node);
        if (target && !isFunction(node.callee)) node.arguments.forEach((argument, index) => mark(keyOf(target.params[index]), taintOf(argument)));
      }
    });
    if (!changed) break;
  }

  full(ast, (node) => {
    if (node.type !== 'CallExpression' || property(node.callee) !== 'open') return;
    const entry = holder(node.callee.object);
    if (entry?.request) entry.url = node.arguments[1];
  });

  const report = (node, kinds, dest, how) => {
    const leaving = [...kinds].filter((kind) => dest.kind === 'absolute' || (dest.kind === 'unresolved' && ALWAYS_SENSITIVE.has(kind)));
    if (!leaving.length) return false;
    const detail = `${leaving.map((kind) => LABELS[kind]).join(', ')} → ${dest.label} (${how})`;
    flows.push({ id: 'data-exfiltration', node, detail });
    if (leaving.includes('form')) flows.push({ id: 'form-capture', node, detail });
    if (leaving.includes('keys')) flows.push({ id: 'keystroke-capture', node, detail });
    return true;
  };

  const bodyTaint = (options) => {
    const kinds = new Set();
    if (!options) return kinds;
    if (options.type !== 'ObjectExpression') return taintOf(options, kinds);
    for (const item of options.properties) {
      // Tokens in headers are ordinary authentication; only what travels as the payload counts.
      if (item.type === 'Property' && (name(item.key) ?? item.key.value) === 'headers') continue;
      taintOf(item.value ?? item.argument, kinds);
    }
    return kinds;
  };

  full(ast, (node) => {
    if (isNewBrowser(node, 'XMLHttpRequest')) flows.push({ id: 'network-request', node });
    if (node.type === 'CallExpression') {
      if (isClipboardEventRead(node.callee)) flows.push({ id: 'clipboard-access', node });
      const method = property(node.callee);
      const calleeBinding = keyOf(node.callee);
      const fetchCall = (name(node.callee) === 'fetch' && !bindingOf.isBound(node.callee)) ||
        (fetchParameters.has(calleeBinding) && !writes.has(calleeBinding)) ||
        evaluator.nativeName(node.callee) === 'fetch';
      if (fetchCall) {
        flows.push({ id: 'network-request', node });
        const kinds = taintOf(node.arguments[0]);
        for (const kind of bodyTaint(node.arguments[1])) kinds.add(kind);
        report(node, kinds, destination(node.arguments[0]), 'fetch');
      } else if (isSendBeacon(node.callee)) {
        flows.push({ id: 'network-request', node });
        const kinds = taintOf(node.arguments[0]);
        taintOf(node.arguments[1], kinds);
        report(node, kinds, destination(node.arguments[0]), 'sendBeacon');
      } else if (method === 'send' && holder(node.callee.object)) {
        const { request, url, socket } = holder(node.callee.object);
        const kinds = taintOf(node.arguments[0]);
        const sent = request && report(node, url ? taintOf(url, new Set(kinds)) : kinds, destination(url), 'XMLHttpRequest');
        if (socket && !sent) report(node, kinds, socket, 'WebSocket');
      } else if (isLocationCall(node.callee)) {
        const kinds = taintOf(node.arguments[0]);
        if (report(node, kinds, destination(node.arguments[0]), 'redirect')) flows.push({ id: 'redirect', node });
      }
    }
    if (node.type === 'AssignmentExpression' && node.left.type === 'MemberExpression' && property(node.left) === 'src' &&
        (isImage(node.left.object) || holder(node.left.object)?.image)) {
      report(node, taintOf(node.right), destination(node.right), 'image beacon');
    }
    if (node.type === 'AssignmentExpression' && isLocationWrite(node.left)) {
      const kinds = taintOf(node.right);
      const dest = destination(node.right);
      const constructed = dest.kind === 'absolute' && node.right.type !== 'Literal';
      if (report(node, kinds, dest, 'redirect') || constructed) flows.push({ id: 'redirect', node, detail: dest.label });
    }
  });

  return flows;
}
