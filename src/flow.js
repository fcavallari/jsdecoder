// Source-to-sink data flow: does something sensitive reach something that leaves the page?
//
// The analysis is name-based and flow-insensitive within one script: a variable that is ever assigned
// tainted data is tainted everywhere. That over-approximates, so findings are limited to destinations that
// are absolute URLs, or (for cookies, keystrokes and clipboard text) destinations that could not be read.
import { full } from 'acorn-walk';

const KEY_EVENTS = new Set(['keydown', 'keyup', 'keypress']);
const KEY_PROPERTIES = new Set(['key', 'keyCode', 'which', 'code', 'charCode']);
const LABELS = { cookie: 'cookies', storage: 'browser storage', form: 'form values', keys: 'keystrokes', clipboard: 'clipboard text' };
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

export function collectFlows(ast, evaluator, helpers) {
  const { property, browserObject, isNew, prefix } = helpers;
  const tainted = new Map(); // variable name -> Set of kinds
  const keyParams = new Set(); // first parameter of key event listeners
  const requests = new Map(); // XHR variable name -> url node
  const sockets = new Map(); // WebSocket variable name -> url node
  const images = new Set(); // variables holding an Image or <img>
  const flows = [];

  const isImage = (node) => isNew(node, 'Image') || (node?.type === 'CallExpression' && property(node.callee) === 'createElement' &&
    ['img', 'image'].includes(String(evaluator.string(node.arguments[0])).toLowerCase()));

  const sourceKind = (node) => {
    if (node.type === 'Identifier' && (node.name === 'localStorage' || node.name === 'sessionStorage')) return 'storage';
    if (node.type === 'MemberExpression') {
      const key = property(node);
      if (key === 'cookie' && browserObject(node.object, 'document')) return 'cookie';
      if (browserObject(node, 'localStorage') || browserObject(node, 'sessionStorage')) return 'storage';
      if (key === 'value') return 'form';
      if (KEY_PROPERTIES.has(key) && keyParams.has(name(node.object))) return 'keys';
    }
    if (node.type === 'CallExpression') {
      const method = property(node.callee);
      if ((method === 'readText' || method === 'read') && property(node.callee.object) === 'clipboard') return 'clipboard';
      if (method === 'getData' && property(node.callee.object) === 'clipboardData') return 'clipboard';
    }
    return undefined;
  };

  const taintOf = (node, into = new Set(), depth = 0) => {
    if (!node) return into;
    // Nesting this deep is not followed; saying so keeps the verdict from calling the code fully read.
    if (depth > 200) { evaluator.stats.exhausted = true; return into; }
    const kind = sourceKind(node);
    if (kind) into.add(kind);
    if (node.type === 'Identifier') for (const item of tainted.get(node.name) ?? []) into.add(item);
    if (isFunction(node)) return into;
    for (const child of children(node)) {
      if (node.type === 'MemberExpression' && child === node.property && !node.computed) continue;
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
  const root = (node) => { let current = node; while (current?.type === 'MemberExpression') current = current.object; return name(current); };

  full(ast, (node) => {
    if (node.type === 'CallExpression' && property(node.callee) === 'addEventListener' &&
        KEY_EVENTS.has(evaluator.string(node.arguments[0]))) {
      const listener = evaluator.functionNode(node.arguments[1]);
      if (name(listener?.params[0])) keyParams.add(listener.params[0].name);
    }
    if (node.type === 'AssignmentExpression' && /^onkey(down|up|press)$/.test(property(node.left) ?? '')) {
      const listener = evaluator.functionNode(node.right);
      if (name(listener?.params[0])) keyParams.add(listener.params[0].name);
    }
    const target = node.type === 'VariableDeclarator' ? name(node.id) : node.type === 'AssignmentExpression' ? name(node.left) : undefined;
    if (target) for (const value of given(node.init ?? node.right)) {
      if (isNew(value, 'XMLHttpRequest')) requests.set(target, undefined);
      if (isNew(value, 'WebSocket')) sockets.set(target, value.arguments[0]);
      if (isImage(value)) images.add(target);
    }
  });
  full(ast, (node) => {
    if (node.type === 'CallExpression' && property(node.callee) === 'open' && requests.has(name(node.callee.object))) {
      requests.set(node.callee.object.name, node.arguments[1]);
    }
  });

  for (let pass = 0; pass < 12; pass++) {
    changed = false;
    full(ast, (node) => {
      if (node.type === 'VariableDeclarator' && node.init) mark(name(node.id), taintOf(node.init));
      if (node.type === 'AssignmentExpression') mark(root(node.left), taintOf(node.right));
      if (node.type === 'CallExpression') {
        const method = property(node.callee);
        if (['push', 'unshift', 'append', 'set', 'add'].includes(method)) {
          const kinds = new Set();
          for (const argument of node.arguments) taintOf(argument, kinds);
          mark(root(node.callee.object), kinds);
        }
        // promise.then(text => ...) and array.forEach(item => ...): the callback's first parameter carries the data.
        if (['then', 'forEach', 'map'].includes(method) && isFunction(node.arguments[0])) {
          mark(name(node.arguments[0].params[0]), taintOf(node.callee.object));
        }
        const target = evaluator.functionNode(node.callee);
        if (target && !isFunction(node.callee)) node.arguments.forEach((argument, index) => mark(name(target.params[index]), taintOf(argument)));
      }
    });
    if (!changed) break;
  }

  const destination = (node) => {
    const text = node ? prefix(node) : undefined;
    if (text === undefined || text === '') return { kind: 'unresolved', label: 'a destination built at run time' };
    const trimmed = text.trim();
    if (/^([a-z][a-z0-9+.-]*:)?\/\//i.test(trimmed)) return { kind: 'absolute', label: trimmed.replace(/[?#].*$/, '').slice(0, 80) };
    return { kind: 'relative', label: trimmed };
  };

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
    if (node.type === 'CallExpression') {
      const method = property(node.callee);
      const fetchCall = name(node.callee) === 'fetch' || evaluator.nativeName(node.callee) === 'fetch';
      if (fetchCall) {
        const kinds = taintOf(node.arguments[0]);
        for (const kind of bodyTaint(node.arguments[1])) kinds.add(kind);
        report(node, kinds, destination(node.arguments[0]), 'fetch');
      } else if (method === 'sendBeacon') {
        const kinds = taintOf(node.arguments[0]);
        taintOf(node.arguments[1], kinds);
        report(node, kinds, destination(node.arguments[0]), 'sendBeacon');
      } else if (method === 'send' && requests.has(name(node.callee.object))) {
        const url = requests.get(node.callee.object.name);
        const kinds = taintOf(node.arguments[0]);
        if (url) taintOf(url, kinds);
        report(node, kinds, destination(url), 'XMLHttpRequest');
      } else if (method === 'send' && sockets.has(name(node.callee.object))) {
        report(node, taintOf(node.arguments[0]), destination(sockets.get(node.callee.object.name)), 'WebSocket');
      } else if ((method === 'replace' || method === 'assign') && /location$/.test(property(node.callee.object) ?? name(node.callee.object) ?? '')) {
        const kinds = taintOf(node.arguments[0]);
        if (report(node, kinds, destination(node.arguments[0]), 'redirect')) flows.push({ id: 'redirect', node });
      }
    }
    if (node.type === 'AssignmentExpression' && node.left.type === 'MemberExpression' && property(node.left) === 'src' &&
        (isImage(node.left.object) || images.has(name(node.left.object)))) {
      report(node, taintOf(node.right), destination(node.right), 'image beacon');
    }
    if (node.type === 'AssignmentExpression') {
      const key = property(node.left);
      const target = name(node.left) ?? (key === 'href' ? property(node.left.object) ?? name(node.left.object) : key);
      if (target !== 'location') return;
      const kinds = taintOf(node.right);
      const dest = destination(node.right);
      const constructed = dest.kind === 'absolute' && node.right.type !== 'Literal';
      if (report(node, kinds, dest, 'redirect') || constructed) flows.push({ id: 'redirect', node, detail: dest.label });
    }
  });

  return flows;
}
