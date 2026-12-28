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
const FIELD_EVENTS = new Set(['change', 'input', 'submit', 'focus', 'blur', 'click']);
const CALLBACK_METHODS = new Set(['then', 'forEach', 'map', 'addEventListener', 'from', 'filter', 'slice']);
const GLOBAL_RECEIVER = Symbol('browser global');
const DOCUMENT_RECEIVER = Symbol('browser document');
const ARRAY_RECEIVER = Symbol('browser Array');
const KEY_PROPERTIES = new Set(['key', 'keyCode', 'which', 'code', 'charCode']);
const EVENT_TARGETS = ['target', 'currentTarget', 'srcElement'];
const MAX_PARTS = 8; // properties of one record followed by name; with more, the whole record counts
const MAX_RECORD_ENTRIES = 256;
const MAX_RECORD_DEPTH = 8;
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

const STRAIGHT = new Set(['ExpressionStatement', 'VariableDeclaration', 'VariableDeclarator', 'ReturnStatement', 'UnaryExpression', 'AwaitExpression', 'ChainExpression']);
const ORDERED = new Set(['Program', 'BlockStatement', 'SequenceExpression']);

const MAX_ADDRESSES = 3; // named in one finding
const LOOPS = new Set(['ForStatement', 'ForInStatement', 'ForOfStatement', 'WhileStatement', 'DoWhileStatement']);

/** The function a call runs in, and the statement lists, sequences and loops around it there, innermost first. */
function placeOf(ancestors) {
  const around = [];
  const loops = [];
  let index = ancestors.length - 2;
  // A class field runs when an object is made, not where it is written.
  for (; index >= 0 && !isFunction(ancestors[index]) && ancestors[index].type !== 'PropertyDefinition'; index--) {
    if (ORDERED.has(ancestors[index].type)) around.push(ancestors[index]);
    else if (LOOPS.has(ancestors[index].type)) loops.push(ancestors[index]);
  }
  return { owner: ancestors[index], around, loops };
}

/** The lists among them in which the call always runs, whatever the conditions around the list are. */
function alwaysRunsIn(ancestors) {
  const lists = [];
  for (let index = ancestors.length - 2; index >= 0; index--) {
    const node = ancestors[index];
    if (ORDERED.has(node.type)) lists.push(node);
    if (node.type !== 'SequenceExpression' && !STRAIGHT.has(node.type)) break;
  }
  return lists;
}

/** How many of the ascending numbers are below a limit. */
function countBelow(numbers, limit) {
  let low = 0;
  let high = numbers.length;
  while (low < high) { const middle = (low + high) >> 1; if (numbers[middle] < limit) low = middle + 1; else high = middle; }
  return low;
}

const grouped = (map, key, create) => { if (!map.has(key)) map.set(key, create()); return map.get(key); };

/**
 * The addresses a request was opened with, and which of them a given send() can go to: the last open()
 * that certainly ran before it in the same function, those after that one that may have run, and any in
 * other functions: a getter, toString() or an event can call one with nothing to show for it in between.
 * Addresses alike in what they reveal are kept together, so thousands stay cheap.
 */
function requestAddresses() {
  const kinds = new Map(); // what an address reveals -> { taint, reach, places: function -> { starts, destinations } }
  const certain = new Map(); // statement list -> positions of the opens that always run in it
  return {
    add({ start, owner, lists }, to, taint) {
      const alike = grouped(kinds, `${to.kind} ${[...taint].sort()}`, () => ({ taint, reach: REACH[to.kind], places: new Map() }));
      const place = grouped(alike.places, owner, () => ({ starts: [], destinations: [] }));
      place.starts.push(start);
      place.destinations.push(to);
      for (const list of lists) grouped(certain, list, () => []).push(start);
    },
    /** [{ to: [destinations], taint, reach }], the most revealing first. */
    before({ start, end }, { owner, around, loops }, callsItself) {
      let from = -1;
      for (const list of around) {
        const starts = certain.get(list) ?? [];
        const count = countBelow(starts, start);
        if (count) from = Math.max(from, starts[count - 1]);
      }
      // The next turn of a loop entered after that open() can use one written below the send(), and the
      // arguments of the send() itself run before it.
      const until = callsItself ? Infinity : loops.findLast((loop) => loop.start > from)?.end ?? end;
      const reached = (limit) => {
        const out = [];
        for (const { taint, reach, places } of kinds.values()) {
          const to = [];
          const own = places.get(owner);
          const count = own ? countBelow(own.starts, limit) : 0;
          if (count && own.starts[count - 1] >= from) to.push(own.destinations[count - 1]);
          for (const [other, { destinations }] of places) {
            if (to.length >= MAX_ADDRESSES) break;
            if (other !== owner) to.push(destinations.at(-1));
          }
          if (to.length) out.push({ to, taint, reach });
        }
        return out.sort((a, b) => b.reach - a.reach);
      };
      // With no certain open() before it, a function may have run already, open() below included.
      const found = reached(from < 0 && owner ? Infinity : until);
      return found.length ? found : reached(Infinity);
    },
  };
}

export function collectFlows(ast, evaluator, helpers, bindingOf) {
  const {
    property, documentObject, isLocationCall, isLocationWrite, isSendBeacon, isClipboardRead, isNewBrowser, prefix,
    resolveNetworkURL, isDocumentElement,
  } = helpers;
  const keyOf = (node) => node?.type === 'Identifier' ? bindingOf(node) : undefined;
  const tainted = new Map(); // binding -> Set of kinds
  const keyParams = new Set(); // first parameter of key event listeners
  const clipboardParams = new Set();
  const fieldEventParams = new Set();
  const eventHandlers = [];
  const takenOut = []; // { value, member }: const { member: value } = object
  const opens = [];
  const functionBindings = new Set();
  // Which receiver each binding can refer to. Aliases of one receiver share its XHR URL.
  const held = new Map();
  const holder = (node) => held.get(keyOf(node));
  const calls = new WeakMap();
  const recursive = new Set(); // functions that call themselves
  const fields = new Set(); // bindings that hold a form field
  const fieldLists = new Set(); // bindings that hold a list of them
  const replacedMethods = new Map();
  const listenerThis = new WeakMap(); // `this` -> the regular function that supplies it
  const fieldListeners = new WeakSet();
  const receiverArguments = new Map(); // parameter binding -> argument binding, when consistent across calls
  const minimumArity = new Map();
  const fetchParameters = new Set(); // an anonymous inline call passes the browser API to `fetch`
  const writes = new Map();
  const flows = [];
  const records = new WeakMap();
  const uncertainRecords = new WeakSet();
  const literalKeys = new WeakMap();
  const destructuredLiteralKeys = new WeakMap();
  const patternKey = ({ computed, key }) => (computed ? evaluator.string(key) : key.name ?? String(key.value));

  const opaqueProducer = (node) => {
    const expression = node.type === 'ChainExpression' ? node.expression : node;
    return ['CallExpression', 'NewExpression', 'AwaitExpression'].includes(expression.type) && evaluator.value(node) === UNKNOWN;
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
    const origin = records.has(current) ? records.get(current) : current?.type === 'ObjectExpression' ? current : undefined;
    if (current) records.set(current, origin);
    for (const alias of aliases) records.set(alias, origin);
    return origin;
  };
  const markUncertain = (node) => {
    const origin = recordOrigin(node);
    if (origin) uncertainRecords.add(origin);
  };
  const markReceiverUncertain = (member) => {
    if (member?.type !== 'MemberExpression') return;
    let receiver = member.object;
    while (receiver.type === 'MemberExpression') receiver = receiver.object;
    markUncertain(receiver);
  };
  // Resolve only plain, unescaped records. Spreads are applied in source order, so later keys win.
  const readEntries = (node, depth, budget, literalSnapshot = false) => {
    const origin = recordOrigin(node);
    if (!origin || (!literalSnapshot && uncertainRecords.has(origin)) || depth > MAX_RECORD_DEPTH) return undefined;
    const entries = new Map();
    for (const entry of origin.properties) {
      if (--budget.left < 0) return undefined;
      if (entry.type === 'SpreadElement') {
        const spread = readEntries(entry.argument, depth + 1, budget);
        if (!spread) return undefined;
        for (const [key, value] of spread) entries.set(key, value);
      } else {
        const key = patternKey(entry);
        if (entry.kind !== 'init' || key === undefined || key === '__proto__') return undefined;
        entries.set(key, entry.value);
      }
    }
    return entries;
  };
  const entriesOf = (node) => node && grouped(literalKeys, node, () => readEntries(node, 0, { left: MAX_RECORD_ENTRIES }));
  const isNativeFetch = (callee) => (name(callee) === 'fetch' && !bindingOf.isBound(callee)) ||
    evaluator.nativeName(callee) === 'fetch' || evaluator.isBrowserGlobal(callee, 'fetch');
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
    const text = node ? resolveNetworkURL(node) ?? prefix(node) : undefined;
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
  const receiverIdentity = (node) => {
    if (documentObject(node)) return DOCUMENT_RECEIVER;
    if (evaluator.isGlobalObject(node)) return GLOBAL_RECEIVER;
    if (evaluator.isBrowserGlobal(node, 'Array')) return ARRAY_RECEIVER;
    for (let depth = 0; node && depth < 16; depth++) {
      const target = node.type === 'ChainExpression' ? node.expression : evaluator.definitionAt(node);
      if (!target) return keyOf(node) ?? node;
      node = target;
    }
    return undefined;
  };
  const methodAvailable = (receiver, method) => !replacedMethods.size || !replacedMethods.get(receiverIdentity(receiver))?.has(method);
  const recordMethodWrite = (target) => {
    const method = property(target);
    if (CALLBACK_METHODS.has(method)) grouped(replacedMethods, receiverIdentity(target.object), () => new Set()).add(method);
  };
  const isDOMTarget = (node, depth = 0) => depth < 8 && (isDocumentElement(node) || resolvesTo(node, (target) =>
    documentObject(target) ||
    (property(target) === 'activeElement' && documentObject(target.object)) ||
    (target.type === 'CallExpression' &&
      ['querySelector', 'getElementById', 'createElement', 'createElementNS', 'closest'].includes(property(target.callee)) &&
      isDOMTarget(target.callee.object, depth + 1))));
  const isBrowserEventTarget = (node) => isDOMTarget(node) || evaluator.isGlobalObject(node);
  const unboundElement = (node) => name(node) && !bindingOf.isBound(node);
  const isFieldEventParam = (node) => resolvesTo(node, (target) => fieldEventParams.has(keyOf(target)) && !writes.has(keyOf(target)));
  const noteClipboardParam = (handler) => {
    const params = evaluator.functionNode(handler)?.params;
    const key = keyOf(params?.[0]);
    if (key && !writes.has(key) && !params.slice(1).some((param) => keyOf(param) === key)) clipboardParams.add(key);
  };
  const keyHandlers = new Set(); // one handler is often registered at many sites
  const noteKeyParam = (handler) => {
    const listener = evaluator.functionNode(handler);
    if (!listener || keyHandlers.has(listener)) return;
    keyHandlers.add(listener);
    const [first] = listener.params;
    const param = first?.type === 'AssignmentPattern' ? first.left : first;
    if (param?.type !== 'ObjectPattern') {
      const key = keyOf(param);
      if (key && !writes.has(key) && !listener.params.slice(1).some((other) => keyOf(other) === key)) keyParams.add(key);
      return;
    }
    for (const property of param.properties) {
      const binding = property.type === 'RestElement' ? property.argument : property.value;
      if (patternIdentifiers(binding).some((identifier) => writes.has(keyOf(identifier)))) continue;
      if (property.type === 'RestElement') keyParams.add(keyOf(binding));
      else if (KEY_PROPERTIES.has(patternKey(property))) markPattern(binding, new Set(['keys']));
    }
  };
  const noteTakenOut = (pattern, object) => {
    if (pattern?.type === 'AssignmentPattern') pattern = pattern.left;
    if (pattern?.type !== 'ObjectPattern') return;
    for (const property of pattern.properties) {
      const key = property.type === 'RestElement' ? undefined : patternKey(property);
      if (key === undefined) continue;
      const member = { type: 'MemberExpression', computed: true, object, property: { type: 'Literal', value: key } };
      takenOut.push({ value: property.value, member });
      noteTakenOut(property.value, member);
    }
  };
  // { value } is also what refs, props, iterators and stream readers hold, so here it takes an object that
  // is recognisably a field: found in the document, or the target of an event.
  const isFieldList = (node, depth = 0) => {
    if (!node || depth > 8) return false;
    if (node.type === 'Identifier') return fieldLists.has(keyOf(node));
    if (node.type === 'ArrayExpression') return node.elements.length === 1 && node.elements[0]?.type === 'SpreadElement' && isFieldList(node.elements[0].argument, depth + 1);
    // document.forms, form.elements, and a form itself: document.forms[0].card
    if (node.type === 'MemberExpression') {
      const key = property(node);
      if (key === 'forms') return documentObject(node.object);
      if (key === 'elements') return isDOMTarget(node.object) || unboundElement(node.object) || isFieldList(node.object, depth + 1);
      return property(node.object) === 'forms' && documentObject(node.object.object);
    }
    if (node.type !== 'CallExpression') return false;
    const method = property(node.callee) ?? '';
    return (/^(querySelectorAll|getElementsBy(Name|TagName|ClassName))$/.test(method) && isDOMTarget(node.callee.object)) ||
      (['$', 'jQuery'].includes(name(node.callee)) && !bindingOf.isBound(node.callee)) ||
      (method === 'from' && evaluator.isBrowserGlobal(node.callee.object, 'Array') &&
        methodAvailable(node.callee.object, method) && isFieldList(node.arguments[0], depth + 1)) ||
      (['filter', 'slice'].includes(method) && methodAvailable(node.callee.object, method) && isFieldList(node.callee.object, depth + 1));
  };
  const isField = (node) => given(node).some((item) => {
    const target = item.type === 'ChainExpression' ? item.expression : item;
    if (target.type === 'Identifier') return fields.has(keyOf(target));
    if (target.type === 'ThisExpression') return fieldListeners.has(listenerThis.get(target));
    if (target.type === 'CallExpression') {
      const method = property(target.callee);
      return (['querySelector', 'getElementById'].includes(method) && isDOMTarget(target.callee.object)) ||
        (method === 'closest' && (isDOMTarget(target.callee.object) || unboundElement(target.callee.object))) ||
        (['item', 'namedItem'].includes(method) && isFieldList(target.callee.object));
    }
    return target.type === 'MemberExpression' &&
      ((EVENT_TARGETS.includes(property(target)) && isFieldEventParam(target.object)) ||
      (property(target) === 'activeElement' && documentObject(target.object)) || isFieldList(target.object));
  });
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
        const entries = entriesOf(node.object);
        // An opaque producer can return form data that the taint pass cannot follow.
        if (!entries || given(entries.get('value')).some(opaqueProducer)) return 'form';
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
    if (node.type === 'MemberExpression') {
      const key = property(node);
      const entries = key === undefined ? undefined : entriesOf(node.object);
      if (entries) {
        taintOf(entries.get(key), into, depth + 1);
        return into;
      }
    }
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
  let version = 0; // how many times anything below has grown
  const grow = (set, kinds) => { for (const kind of kinds) if (!set.has(kind)) { set.add(kind); changed = true; version++; } };
  // `tainted` says that a binding holds the data somewhere. For taking it apart by name it also matters
  // where: `whole` when it was given the data itself, `parts` when only one property was.
  const whole = new Map(); // binding -> kinds
  const parts = new Map(); // binding -> property name -> kinds
  const mark = (id, kinds) => {
    if (!id || !kinds.size) return;
    grow(grouped(tainted, id, () => new Set()), kinds);
    grow(grouped(whole, id, () => new Set()), kinds);
  };
  const markPart = (id, key, kinds) => {
    if (!id || !kinds.size) return;
    const known = grouped(parts, id, () => new Map());
    if (!known.has(key) && known.size >= MAX_PARTS) { mark(id, kinds); return; }
    grow(grouped(tainted, id, () => new Set()), kinds);
    grow(grouped(known, key, () => new Set()), kinds);
  };
  /** object.key = data, object.key.inner = data, object.key.push(data) */
  const markTarget = (target, kinds) => {
    let first;
    let root = target;
    while (root?.type === 'MemberExpression') { first = root; root = root.object; }
    const id = keyOf(root);
    const key = first && property(first);
    if (key === undefined) mark(id, kinds); else markPart(id, key, kinds);
  };
  const markedPatterns = new WeakMap(); // pattern -> kinds its names already have
  const markPattern = (pattern, kinds) => {
    if (!pattern || !kinds.size) return;
    if (pattern.type === 'Identifier') { mark(keyOf(pattern), kinds); return; }
    if (pattern.type === 'MemberExpression') { markTarget(pattern, kinds); return; }
    const had = grouped(markedPatterns, pattern, () => new Set());
    if ([...kinds].every((kind) => had.has(kind))) return;
    for (const kind of kinds) had.add(kind);
    // A list holds the patterns that take the same property.
    if (Array.isArray(pattern)) for (const item of pattern) markPattern(item, kinds);
    else for (const identifier of patternIdentifiers(pattern)) mark(keyOf(identifier), kinds);
  };
  const patternParts = new WeakMap(); // object pattern -> { byKey: name -> patterns, rest }
  const partsOf = (pattern) => grouped(patternParts, pattern, () => {
    const byKey = new Map();
    let rest;
    for (const property of pattern.properties) {
      if (property.type === 'RestElement') rest = property.argument;
      // One whose name is not known may be any of them.
      else grouped(byKey, patternKey(property), () => []).push(property.value);
    }
    return { byKey, rest };
  });
  const note = (set, id) => { if (id && !set.has(id)) { set.add(id); changed = true; version++; } };
  /** The pattern is given a form field: const { value } = field, or a name for the field itself. */
  const takeField = (pattern) => {
    if (pattern?.type === 'AssignmentPattern') pattern = pattern.left;
    if (pattern?.type === 'Identifier') note(fields, keyOf(pattern));
    if (pattern?.type === 'ObjectPattern') markPattern(partsOf(pattern).byKey.get('value'), new Set(['form']));
  };
  const takeEventTargets = (pattern) => {
    if (pattern?.type !== 'ObjectPattern') return;
    for (const key of EVENT_TARGETS) for (const target of partsOf(pattern).byKey.get(key) ?? []) takeField(target);
  };
  const noteFieldEvent = (handler) => {
    const listener = evaluator.functionNode(handler);
    if (!listener || fieldListeners.has(listener)) return;
    fieldListeners.add(listener);
    const first = listener.params[0];
    const pattern = first?.type === 'AssignmentPattern' ? first.left : first;
    if (pattern?.type !== 'ObjectPattern') {
      const key = keyOf(pattern);
      if (key && !writes.has(key)) fieldEventParams.add(key);
      return;
    }
    takeEventTargets(pattern);
  };
  const readFrom = new WeakMap(); // pattern -> binding -> the version it was last read at
  /** Marks the names of a pattern with what they take from `source`, matched by property where that is known. */
  const takeFrom = (pattern, source) => {
    if (pattern?.type === 'AssignmentPattern') pattern = pattern.left;
    if (!pattern || !source) return;
    if (pattern.type === 'ArrayPattern') {
      if (source.type === 'ArrayExpression' && source.elements.every((element) => element?.type !== 'SpreadElement')) {
        pattern.elements.forEach((element, index) => {
          if (element?.type !== 'RestElement') takeFrom(element, source.elements[index]);
          else for (const item of source.elements.slice(index)) markPattern(element, taintOf(item));
        });
        return;
      }
      const kinds = taintOf(source);
      // const [cart, setCart] = useState(saved): the second one changes the state and holds none of it.
      const hook = source.type === 'CallExpression' && pattern.elements.length === 2 &&
        /^use(State|Reducer)$/.test(name(source.callee) ?? property(source.callee)) && !evaluator.functionNode(source.callee);
      markPattern(hook ? pattern.elements[0] : pattern, kinds);
      return;
    }
    if (pattern.type !== 'ObjectPattern' && pattern.type !== 'Identifier') { markPattern(pattern, taintOf(source)); return; }
    if (pattern.type === 'ObjectPattern' && isFieldEventParam(source)) takeEventTargets(pattern);
    if (isField(source)) takeField(pattern);
    if (pattern.type === 'Identifier' && isFieldList(source)) note(fieldLists, keyOf(pattern));
    const id = keyOf(source);
    if (id) {
      const seen = grouped(readFrom, pattern, () => new Map());
      if (seen.get(id) === version) return;
      seen.set(id, version);
    }
    const entries = source.type === 'ObjectExpression'
      ? grouped(destructuredLiteralKeys, source, () => readEntries(source, 0, { left: MAX_RECORD_ENTRIES }, true))
      : entriesOf(source);
    const known = parts.get(id) ?? [];
    if (id) {
      const kind = sourceKind(source);
      markPattern(pattern, new Set([...(whole.get(id) ?? []), ...(kind ? [kind] : [])]));
    } else if (!entries) markPattern(pattern, taintOf(source));
    if (pattern.type === 'Identifier') {
      // A copy of a record, or a parameter given one, holds the data in the same properties.
      for (const [key, value] of entries ?? []) markPart(keyOf(pattern), key, taintOf(value));
      for (const [key, kinds] of known) markPart(keyOf(pattern), key, kinds);
      return;
    }
    const { byKey, rest } = partsOf(pattern);
    if (documentObject(source)) markPattern(byKey.get('cookie'), new Set(['cookie']));
    if (byKey.has(undefined)) markPattern(byKey.get(undefined), id ? tainted.get(id) ?? new Set() : taintOf(source));
    for (const [key, value] of entries ?? []) {
      const targets = byKey.get(key);
      if (targets?.length === 1) takeFrom(targets[0], value); else if (targets || rest) markPattern(targets ?? rest, taintOf(value));
    }
    for (const [key, kinds] of known) markPattern(byKey.get(key) ?? rest, kinds);
  };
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
      const declarator = parent?.type === 'VariableDeclarator';
      const memberRead = isMemberRead(node, ancestors) || (declarator && parent.init === node && parent.id.type === 'ObjectPattern' &&
        parent.id.properties.every((property) => property.type === 'Property'));
      const localAlias = declarator && parent.init === node && ancestors.at(-4)?.type !== 'ExportNamedDeclaration' &&
        evaluator.definitionAt(parent.id, null) === node;
      const recordSpread = parent?.type === 'SpreadElement' && ancestors.at(-3)?.type === 'ObjectExpression';
      const optionsRead = parent?.arguments?.[1] === node && parent.arguments[0].type !== 'SpreadElement' &&
        ((parent.type === 'CallExpression' && isNativeFetch(parent.callee)) ||
        (parent.type === 'NewExpression' && evaluator.isRequestConstructor(parent.callee)));
      if (!memberRead && !localAlias && !recordSpread && !optionsRead && !(declarator && parent.id === node)) markUncertain(node);
    }
    if (node.type === 'ThisExpression') {
      const owner = ancestors.findLast((item) => item.type === 'FunctionExpression' || item.type === 'FunctionDeclaration');
      if (owner) listenerThis.set(node, owner);
    }
    if (node.type === 'ExportNamedDeclaration' && !node.source) {
      for (const specifier of node.specifiers) markUncertain(specifier.local);
    }
    if (node.type === 'CallExpression') {
      const { callee, arguments: args } = node;
      if (callee.object?.type === 'MemberExpression') markReceiverUncertain(callee.object);
      const globalListener = name(callee) === 'addEventListener' && !bindingOf.isBound(callee);
      if (property(callee) === 'addEventListener' || globalListener) {
        const event = evaluator.string(args[0]);
        const browserTarget = globalListener || isBrowserEventTarget(callee.object);
        if (browserTarget && KEY_EVENTS.has(event)) eventHandlers.push([noteKeyParam, args[1], callee]);
        if (browserTarget && CLIPBOARD_EVENTS.has(event)) eventHandlers.push([noteClipboardParam, args[1], callee]);
        if ((browserTarget || unboundElement(callee.object)) && FIELD_EVENTS.has(event)) {
          eventHandlers.push([noteFieldEvent, args[1], callee]);
        }
      }
      if (property(callee) === 'open') opens.push({ node, owner: placeOf(ancestors).owner, lists: alwaysRunsIn(ancestors) });
    }
    if (node.type === 'AssignmentExpression') {
      const bare = name(node.left) && !bindingOf.isBound(node.left);
      const handler = bare ? node.left.name : property(node.left);
      if (node.operator === '=' && handler?.startsWith('on')) {
        const event = handler.slice(2);
        const browserTarget = bare || isBrowserEventTarget(node.left.object);
        if (browserTarget && KEY_EVENTS.has(event)) eventHandlers.push([noteKeyParam, node.right]);
        if (browserTarget && CLIPBOARD_EVENTS.has(event)) eventHandlers.push([noteClipboardParam, node.right]);
        if ((browserTarget || unboundElement(node.left.object)) && FIELD_EVENTS.has(event)) {
          eventHandlers.push([noteFieldEvent, node.right]);
        }
      }
      noteTakenOut(node.left, node.right);
    }
    if (node.type === 'VariableDeclarator' && node.init) noteTakenOut(node.id, node.init);
    if (node.type === 'CallExpression') {
      const target = evaluator.functionNode(node.callee);
      if (target) {
        calls.set(node, target);
        if (!recursive.has(target) && ancestors.includes(target)) recursive.add(target);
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
    if (node.type === 'AssignmentExpression') {
      markReceiverUncertain(node.left);
      recordMethodWrite(node.left);
    }
    if (node.type === 'UpdateExpression' || (node.type === 'UnaryExpression' && node.operator === 'delete')) {
      markReceiverUncertain(node.argument);
      recordMethodWrite(node.argument);
    }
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
  for (const [note, handler, callee] of eventHandlers) {
    if (callee?.type === 'Identifier' && (writes.has('addEventListener') || replacedMethods.get(GLOBAL_RECEIVER)?.has('addEventListener'))) continue;
    if (callee?.type === 'MemberExpression' && !methodAvailable(callee.object, 'addEventListener')) continue;
    note(handler);
  }
  for (const { value, member } of takenOut) {
    const kind = sourceKind(member);
    if (!kind || kind === 'form') continue; // takeFrom() decides whether { value } comes from a field
    markPattern(value, new Set([kind]));
    if (kind === 'cookie' || kind === 'storage') flows.push({ id: 'sensitive-browser-data', node: value });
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
      if (node.type === 'VariableDeclarator') takeFrom(node.id, node.init);
      if (node.type === 'AssignmentExpression' || node.type === 'AssignmentPattern') takeFrom(node.left, node.right);
      if (node.type === 'ForOfStatement' && isFieldList(node.right)) {
        takeField(node.left.type === 'VariableDeclaration' ? node.left.declarations[0].id : node.left);
      }
      if (node.type === 'CallExpression') {
        const method = property(node.callee);
        if (['push', 'unshift', 'append', 'set', 'add'].includes(method)) {
          const kinds = new Set();
          for (const argument of node.arguments) taintOf(argument, kinds);
          markTarget(node.callee.object, kinds);
        }
        // The first callback parameter receives a promise result or an item from a collection.
        if (['then', 'forEach', 'map'].includes(method) && methodAvailable(node.callee.object, method)) {
          const receiver = node.callee.object;
          const fieldList = method !== 'then' && isFieldList(receiver);
          const clipboardPromise = method === 'then' && resolvesTo(receiver, (target) =>
            target.type === 'CallExpression' && isClipboardRead(target.callee));
          const argument = node.arguments[0];
          const knownReceiver = fieldList || clipboardPromise;
          const callback = knownReceiver || (isFunction(argument) && !recordOrigin(receiver))
            ? evaluator.functionNode(argument) : undefined;
          const parameter = callback?.params[0];
          if (parameter && patternIdentifiers(parameter).every((identifier) => !writes.has(keyOf(identifier)))) {
            if (fieldList) takeField(parameter);
            else markPattern(parameter, taintOf(receiver));
          }
        }
        const target = calls.get(node);
        if (target && !isFunction(node.callee)) node.arguments.forEach((argument, index) => takeFrom(target.params[index], argument));
      }
    });
    if (!changed) break;
  }

  // The walk reports a call after what is inside it, so nested ones can come out of order.
  opens.sort((a, b) => a.node.start - b.node.start);
  for (const { node, owner, lists } of opens) {
    const entry = holder(node.callee.object);
    if (!entry?.request) continue;
    entry.addresses ??= requestAddresses();
    entry.addresses.add({ start: node.start, owner, lists }, destination(node.arguments[1]), taintOf(node.arguments[1]));
  }

  const report = (node, kinds, dest, how) => {
    const leaving = [...kinds].filter((kind) => dest.kind === 'absolute' || (dest.kind === 'unresolved' && ALWAYS_SENSITIVE.has(kind)));
    if (!leaving.length) return false;
    const detail = `${leaving.map((kind) => LABELS[kind]).join(', ')} → ${dest.label} (${how})`;
    flows.push({ id: 'data-exfiltration', node, detail });
    if (leaving.includes('form')) flows.push({ id: 'form-capture', node, detail });
    if (leaving.includes('keys')) flows.push({ id: 'keystroke-capture', node, detail });
    return true;
  };

  const addBody = (body, kinds) => {
    if (!body) return false;
    taintOf(body, kinds);
    const value = evaluator.value(body);
    // A nullish RequestInit.body can inherit the body from a Request.
    return value !== UNKNOWN && value != null;
  };
  const addFetchBody = (options, kinds) => {
    if (!options) return false;
    const entries = entriesOf(options);
    if (entries) return addBody(entries.get('body'), kinds);
    const literal = options.type === 'ObjectExpression' ? options : recordOrigin(options);
    if (literal && (literal === options || !uncertainRecords.has(literal))) {
      // Even with an unknown spread, a body assigned later takes precedence.
      let opaqueOverride = false;
      for (let index = literal.properties.length - 1; index >= 0; index--) {
        const entry = literal.properties[index];
        if (entry.type === 'SpreadElement') {
          const spread = entriesOf(entry.argument);
          if (spread?.has('body')) return addBody(spread.get('body'), kinds) && !opaqueOverride;
          if (!spread) {
            taintOf(entry.argument, kinds);
            opaqueOverride = true;
          }
        } else {
          const key = patternKey(entry);
          if (key === 'body') return entry.kind === 'init' && addBody(entry.value, kinds) && !opaqueOverride;
          if (key === undefined || key === '__proto__') {
            taintOf(entry.value, kinds);
            opaqueOverride = true;
          }
        }
      }
    } else {
      const id = keyOf(options);
      if (parts.has(id)) {
        for (const kind of whole.get(id) ?? []) kinds.add(kind);
        for (const kind of parts.get(id).get('body') ?? []) kinds.add(kind);
      } else taintOf(options, kinds);
    }
    return false;
  };
  const nativeRequest = (node) => {
    for (let depth = 0; node && depth < 16; depth++) {
      if (node.type === 'NewExpression' && evaluator.isRequestConstructor(node.callee)) return node;
      node = node.type === 'ChainExpression' ? node.expression : evaluator.definitionAt(node);
    }
    return undefined;
  };
  const fetchFlow = ([input, options]) => {
    const kinds = new Set();
    let replacesBody = addFetchBody(options, kinds);
    for (let depth = 0; depth < 8; depth++) {
      const request = nativeRequest(input);
      if (!request) break;
      [input, options] = request.arguments;
      if (!replacesBody) replacesBody = addFetchBody(options, kinds);
    }
    taintOf(input, kinds);
    return { kinds, to: destination(input) };
  };

  fullAncestor(ast, (node, _state, ancestors) => {
    if (isNewBrowser(node, 'XMLHttpRequest')) flows.push({ id: 'network-request', node });
    if (node.type === 'CallExpression') {
      if (isClipboardEventRead(node.callee)) flows.push({ id: 'clipboard-access', node });
      const method = property(node.callee);
      const calleeBinding = keyOf(node.callee);
      const fetchCall = isNativeFetch(node.callee) || (fetchParameters.has(calleeBinding) && !writes.has(calleeBinding));
      if (fetchCall) {
        flows.push({ id: 'network-request', node });
        const { kinds, to } = fetchFlow(node.arguments);
        report(node, kinds, to, 'fetch');
      } else if (isSendBeacon(node.callee)) {
        flows.push({ id: 'network-request', node });
        const kinds = taintOf(node.arguments[0]);
        taintOf(node.arguments[1], kinds);
        report(node, kinds, destination(node.arguments[0]), 'sendBeacon');
      } else if (method === 'send' && holder(node.callee.object)) {
        const { request, addresses, socket } = holder(node.callee.object);
        const place = placeOf(ancestors);
        const kinds = taintOf(node.arguments[0]);
        const targets = addresses?.before(node, place, recursive.has(place.owner)) ?? [{ to: [destination(undefined)], taint: [], reach: REACH.unresolved }];
        let sent = false;
        // Every address of one reach goes into one finding: they carry different data to different places.
        for (const reach of request ? [REACH.absolute, REACH.unresolved] : []) {
          const alike = targets.filter((target) => target.reach === reach);
          if (!alike.length) continue;
          const carried = new Set([...kinds, ...alike.flatMap(({ taint }) => [...taint])]);
          const labels = [...new Set(alike.flatMap(({ to }) => to.map(({ label }) => label)))].slice(0, MAX_ADDRESSES);
          sent = report(node, carried, { kind: alike[0].to[0].kind, label: labels.join(', ') }, 'XMLHttpRequest') || sent;
        }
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
