// Source-to-sink data flow: does something sensitive reach something that leaves the page?
//
// The analysis tracks lexical bindings within one script. Any assignment of tainted data marks the
// binding throughout that script. Findings require an absolute URL, or an unresolved destination
// for cookies, keystrokes and clipboard text.
import { full, fullAncestor } from 'acorn-walk';
import { UNKNOWN } from './fold.js';
import { patternIdentifiers } from './scope.js';
import { collectNetworkCalls } from './network-calls.js';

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
const REQUEST_METHODS = new Set(['open', 'send', 'abort']);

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

const statementList = (lists) => lists.find((list) => list.type !== 'SequenceExpression');

/** A direct opening in either arm can establish a new state at an if/else join. */
function openBranch(ancestors) {
  for (let index = ancestors.length - 2; index >= 0; index--) {
    const node = ancestors[index];
    if (node.type === 'IfStatement') {
      const arm = ancestors[index + 1];
      if (node.alternate && (arm === node.consequent || arm === node.alternate)) {
        return { node, arm, lists: alwaysRunsIn(ancestors.slice(0, index + 1)) };
      }
      break;
    }
    if (!STRAIGHT.has(node.type) && !ORDERED.has(node.type)) break;
  }
  return undefined;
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
  const kinds = new Map(); // what a request reveals -> candidates grouped by function
  const certain = new Map(); // statement list -> positions of the opens that always run in it
  const branches = new Map();
  let joins;
  const completedJoins = () => {
    if (joins) return joins;
    joins = new Map();
    for (const [node, { arms, lists }] of branches) {
      if (arms.size !== 2) continue;
      const floor = Math.min(...arms.values());
      for (const list of lists) grouped(joins, list, () => ({ ends: [], floors: [] })).ends.push([node.end, floor]);
    }
    for (const join of joins.values()) {
      const sites = join.ends.sort(([a], [b]) => a - b);
      join.ends = sites.map(([end]) => end);
      join.floors = sites.map(([, floor]) => floor);
    }
    return joins;
  };
  return {
    add({ start, owner, lists, branch }, { to, taint, carriesBody }) {
      const alike = grouped(kinds, `${to.kind} ${carriesBody} ${[...taint].sort()}`, () => ({
        taint, carriesBody, reach: REACH[to.kind], places: new Map(),
      }));
      const place = grouped(alike.places, owner, () => ({ starts: [], destinations: [], recent: [] }));
      const index = place.starts.length;
      // Keep a bounded prefix summary so repeated URLs cannot hide a distinct alternative.
      const previous = place.recent.at(-1) ?? [];
      const distinct = previous.filter((other) => place.destinations[other].label !== to.label);
      place.starts.push(start);
      place.destinations.push(to);
      place.recent.push([index, ...distinct.slice(0, MAX_ADDRESSES - 1)]);
      for (const list of lists) grouped(certain, list, () => []).push(start);
      if (branch) grouped(branches, branch.node, () => ({ arms: new Map(), lists: branch.lists })).arms.set(branch.arm, start);
    },
    /** [{ to: [destinations], taint, reach }], the most revealing first. */
    before({ start, end }, { owner, around, loops }, callsItself, bounded) {
      let from = -1;
      const joins = completedJoins();
      for (const list of around) {
        const starts = certain.get(list) ?? [];
        const count = countBelow(starts, start);
        if (count) from = Math.max(from, starts[count - 1]);
        const join = joins.get(list);
        const joined = join ? countBelow(join.ends, start + 1) : 0;
        if (joined) from = Math.max(from, join.floors[joined - 1]);
      }
      // The next turn of a loop entered after that open() can use one written below the send(), and the
      // arguments of the send() itself run before it.
      const until = callsItself ? Infinity : loops.findLast((loop) => loop.start > from)?.end ?? end;
      const reached = (limit) => {
        const out = [];
        for (const { taint, carriesBody, reach, places } of kinds.values()) {
          const to = new Map();
          const collect = ({ starts, destinations, recent }, index, floor) => {
            for (const candidate of recent[index] ?? []) {
              if (starts[candidate] < floor) break;
              const destination = destinations[candidate];
              to.set(destination.label, destination);
              if (to.size >= MAX_ADDRESSES) break;
            }
          };
          const own = places.get(owner);
          if (own) collect(own, countBelow(own.starts, limit) - 1, from);
          let visited = 0;
          for (const [other, place] of places) {
            if (to.size >= MAX_ADDRESSES || visited >= MAX_ADDRESSES) break;
            if (other === owner) continue;
            collect(place, place.starts.length - 1, -1);
            visited++;
          }
          if (to.size) out.push({ to: [...to.values()], taint, carriesBody, reach });
        }
        return out.sort((a, b) => b.reach - a.reach);
      };
      // With no certain open() before it, a function may have run already, open() below included.
      const found = reached(!bounded && from < 0 && owner ? Infinity : until);
      return found.length || bounded ? found : reached(Infinity);
    },
  };
}

export function collectFlows(ast, evaluator, helpers, bindingOf) {
  const {
    property, documentObject, isLocationCall, isLocationWrite, isClipboardRead, isNewBrowser, prefix,
    resolveNetworkURL, urlConstruction, isDocumentElement,
  } = helpers;
  const { invocations, optionsReads, requests, argumentElement } = collectNetworkCalls(ast, evaluator, helpers, bindingOf);
  const keyOf = (node) => node?.type === 'Identifier' ? bindingOf(node) : undefined;
  const tainted = new Map(); // binding -> Set of kinds
  const keyParams = new Set(); // first parameter of key event listeners
  const clipboardParams = new Set();
  const fieldEventParams = new Set();
  const eventHandlers = [];
  const takenOut = []; // { value, member }: const { member: value } = object
  const requestOperations = [];
  const requestEscapes = [];
  const functionBindings = new Set();
  // Which receiver each binding can refer to. Aliases of one receiver share its XHR URL.
  const held = new Map();
  const holder = (node) => held.get(keyOf(node));
  const xhrInstances = new WeakMap();
  const receiverWrites = new Map();
  const writePlaces = new WeakMap();
  const receiverCache = new WeakMap();
  const calls = new WeakMap();
  const recursive = new Set(); // functions that call themselves
  const fields = new Set(); // bindings that hold a form field
  const fieldLists = new Set(); // bindings that hold a list of them
  const replacedMethods = new Map();
  const listenerThis = new WeakMap(); // `this` -> the regular function that supplies it
  const fieldListeners = new WeakSet();
  const receiverArguments = new Map(); // parameter binding -> argument binding, when consistent across calls
  const minimumArity = new Map();
  const writes = new Map();
  const flows = [];
  const records = new WeakMap();
  const uncertainRecords = new WeakSet();
  const optionChanges = new WeakMap();
  const fetchSites = new WeakMap();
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
    while (current && !records.has(current) && !aliases.has(current)) {
      const member = current.type === 'MemberExpression';
      if (!member && (current.type !== 'Identifier' || !bindingOf.isBound(current))) break;
      aliases.add(current);
      current = member ? argumentElement(current) : evaluator.definitionAt(current);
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
  const noteOptionChange = (node, ancestors, key, value, unknown = true) => {
    const origin = recordOrigin(node);
    if (!origin) return;
    const changes = grouped(optionChanges, origin, () => []);
    if (changes.length > MAX_RECORD_ENTRIES) return;
    const { owner, loops } = placeOf(ancestors);
    const operation = ancestors.at(-1);
    let index = ancestors.length - 1;
    while (ancestors[index - 1]?.type === 'SequenceExpression') index--;
    const parent = ancestors[index - 1];
    const argumentOf = ['CallExpression', 'NewExpression'].includes(parent?.type) &&
      parent.arguments.includes(ancestors[index]) ? parent : undefined;
    changes.push({
      end: operation.end, owner, loops, argumentOf, block: statementList(alwaysRunsIn(ancestors)), key, value, unknown,
    });
  };
  const markReceiverUncertain = (member, ancestors) => {
    if (member?.type !== 'MemberExpression') return;
    let receiver = member.object;
    while (receiver.type === 'MemberExpression' && !recordOrigin(receiver)) receiver = receiver.object;
    markUncertain(receiver);
    const site = ancestors.at(-1);
    const key = property(member);
    const direct = member.object === receiver && (site.left === member || site.argument === member);
    if (direct && key !== undefined && !['body', 'method', '__proto__'].includes(key)) return;
    const selected = direct && (key === 'body' || key === 'method');
    const assignment = site.type === 'AssignmentExpression' && site.operator === '=';
    const removal = site.type === 'UnaryExpression' && site.operator === 'delete';
    noteOptionChange(receiver, ancestors, selected ? key : undefined,
      selected && assignment ? site.right : undefined, !selected || !(assignment || removal));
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
  const xhrAt = (node, place, depth = 0) => {
    if (!node || depth >= 16) return undefined;
    if (receiverCache.has(node)) return receiverCache.get(node);
    let entry;
    if (node.type === 'ChainExpression' || (node.type === 'AssignmentExpression' && node.operator === '=')) {
      entry = xhrAt(node.expression ?? node.right, place, depth + 1);
    } else if (isNewBrowser(node, 'XMLHttpRequest')) {
      entry = grouped(xhrInstances, node, () => ({ request: true, creation: node }));
    } else if (['ObjectExpression', 'ArrayExpression', 'Literal'].includes(node.type)) {
      entry = null; // a proven local replacement
    } else if (node.type === 'Identifier') {
      const history = receiverWrites.get(keyOf(node));
      let value = evaluator.definitionAt(node);
      if (!value && history?.ordered && history.owner === place.owner && !place.loops.length && !recursive.has(place.owner)) {
        const count = countBelow(history.ends, node.start + 1);
        const write = history.sites[count - 1];
        if (write?.block && place.around.includes(write.block)) value = write.value;
      }
      if (value) entry = xhrAt(value, writePlaces.get(value) ?? place, depth + 1);
    }
    receiverCache.set(node, entry);
    return entry;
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
  const noteRequestEscape = (value, ancestors) => {
    for (const alternative of given(value)) {
      if (alternative.type === 'Identifier') requestEscapes.push({ value: alternative, place: placeOf(ancestors) });
    }
  };

  fullAncestor(ast, (node, _state, ancestors) => {
    if (invocations.get(node)?.kind === 'fetch' || requests.has(node)) {
      fetchSites.set(node, { ...placeOf(ancestors), end: node.end, node });
    }
    // A record must stay within member reads and aliases with a single stable definition.
    if (node.type === 'Identifier' || node.type === 'ObjectExpression' ||
        (node.type === 'MemberExpression' && argumentElement(node))) {
      const parent = ancestors.at(-2);
      const declarator = parent?.type === 'VariableDeclarator';
      const memberRead = isMemberRead(node, ancestors) || (declarator && parent.init === node && parent.id.type === 'ObjectPattern' &&
        parent.id.properties.every((property) => property.type === 'Property'));
      const localAlias = declarator && parent.init === node && ancestors.at(-4)?.type !== 'ExportNamedDeclaration' &&
        evaluator.definitionAt(parent.id, null) === node;
      const recordSpread = parent?.type === 'SpreadElement' && ancestors.at(-3)?.type === 'ObjectExpression';
      const member = parent?.type === 'MemberExpression' && parent.object === node;
      const optionsRead = optionsReads.has(node) || (parent?.type === 'SequenceExpression' &&
        parent.expressions.at(-1) === node && optionsReads.has(parent));
      if (!memberRead && !localAlias && !recordSpread && !optionsRead && !(declarator && parent.id === node)) {
        markUncertain(node);
        // Direct member operations are recorded at their enclosing write or call.
        const accessParent = ancestors.at(-3);
        const patternTarget = ['ArrayPattern', 'ObjectPattern', 'AssignmentPattern', 'RestElement'].includes(accessParent?.type) ||
          (accessParent?.type === 'Property' && ancestors.at(-4)?.type === 'ObjectPattern');
        if (!member || patternTarget) {
          const key = patternTarget ? property(parent) : undefined;
          noteOptionChange(node, ancestors, key === '__proto__' ? undefined : key);
        }
      }
      if (recordSpread) fetchSites.set(parent, { ...placeOf(ancestors), end: parent.end });
    }
    if (node.type === 'ThisExpression') {
      const owner = ancestors.findLast((item) => item.type === 'FunctionExpression' || item.type === 'FunctionDeclaration');
      if (owner) listenerThis.set(node, owner);
    }
    if (node.type === 'ExportNamedDeclaration' && !node.source) {
      for (const specifier of node.specifiers) {
        markUncertain(specifier.local);
        noteOptionChange(specifier.local, ancestors);
      }
    }
    if (node.type === 'CallExpression') {
      const { callee, arguments: args } = node;
      if (callee.object?.type === 'MemberExpression') markReceiverUncertain(callee.object, ancestors);
      else if (callee.type === 'MemberExpression') noteOptionChange(callee.object, ancestors);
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
      const method = property(callee);
      if (REQUEST_METHODS.has(method)) requestOperations.push({
        node, method, place: placeOf(ancestors), lists: alwaysRunsIn(ancestors),
        branch: method === 'open' ? openBranch(ancestors) : undefined,
      });
      for (const argument of args) noteRequestEscape(argument, ancestors);
    }
    if (node.type === 'NewExpression') for (const argument of node.arguments) noteRequestEscape(argument, ancestors);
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
      noteRequestEscape(node.left.object, ancestors);
      if (node.left.type !== 'Identifier') noteRequestEscape(node.right, ancestors);
      noteTakenOut(node.left, node.right);
    }
    if (node.type === 'ReturnStatement') noteRequestEscape(node.argument, ancestors);
    if (node.type === 'Property' && ancestors.at(-2)?.type === 'ObjectExpression') noteRequestEscape(node.value, ancestors);
    if (node.type === 'ArrayExpression') for (const element of node.elements) noteRequestEscape(element, ancestors);
    if (node.type === 'VariableDeclarator' && node.init) noteTakenOut(node.id, node.init);
    if (node.type === 'CallExpression') {
      const target = evaluator.functionNode(node.callee);
      if (target) {
        calls.set(node, target);
        if (!recursive.has(target) && ancestors.includes(target)) recursive.add(target);
        const spread = node.arguments.findIndex((argument) => argument.type === 'SpreadElement');
        const arity = Math.min(target.params.length, spread === -1 ? node.arguments.length : spread);
        minimumArity.set(target, Math.min(minimumArity.get(target) ?? arity, arity));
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
      markReceiverUncertain(node.left, ancestors);
      recordMethodWrite(node.left);
    }
    if (node.type === 'UpdateExpression' || (node.type === 'UnaryExpression' && node.operator === 'delete')) {
      markReceiverUncertain(node.argument, ancestors);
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
      else {
        noteWrites(node.left);
        markReceiverUncertain(node.left, ancestors);
      }
    }
    const key = keyOf(target);
    const value = node.init ?? (node.operator === '=' ? node.right : undefined);
    if (value?.type === 'ConditionalExpression' || value?.type === 'LogicalExpression') noteRequestEscape(value, ancestors);
    if (value && key && bindingOf.isBound(target)) {
      const place = placeOf(ancestors);
      const block = statementList(alwaysRunsIn(ancestors));
      writePlaces.set(value, { ...place, block });
      grouped(receiverWrites, key, () => ({ sites: [] })).sites.push({ end: node.end, value, owner: place.owner, block });
    }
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
  for (const [key, history] of receiverWrites) {
    const { sites } = history;
    sites.sort((a, b) => a.end - b.end);
    history.ends = sites.map(({ end }) => end);
    history.values = sites.map(({ value }) => value);
    history.owner = sites[0].owner;
    history.ordered = sites.length === writes.get(key) && sites.every((site) => site.owner === history.owner);
  }
  // Share the instance with ordinary aliases and with the existing same-argument helper path.
  for (const [key, { values }] of receiverWrites) {
    if (values.length !== 1 || writes.get(key) !== 1) continue;
    const value = values[0];
    const entry = xhrAt(value, writePlaces.get(value));
    if (entry) held.set(key, entry);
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

  const requestReceivers = new WeakMap();
  const linearOperations = new Map();
  const uncertainInstances = new WeakSet();
  const escapedInstances = new WeakSet();
  const linearSends = new WeakMap();
  for (const { value, place } of requestEscapes) {
    const resolved = xhrAt(value, place);
    const receiver = resolved === undefined ? holder(value) : resolved;
    if (receiver?.request) escapedInstances.add(receiver);
  }
  // Keep the candidate index in source order. A nested call can be visited before its receiver's call.
  requestOperations.sort((a, b) => a.node.start - b.node.start);
  for (const operation of requestOperations) {
    const { node, method, place, lists, branch } = operation;
    const object = node.callee.object;
    const resolved = xhrAt(object, place);
    const fallback = holder(object);
    const entry = resolved === undefined ? fallback : resolved;
    if (!entry?.request) continue;
    if (method === 'send') requestReceivers.set(node, entry);
    if (method === 'open') {
      const to = destination(node.arguments[1]);
      const verb = evaluator.string(node.arguments[0])?.toUpperCase();
      operation.target = { to, taint: taintOf(node.arguments[1]), carriesBody: verb !== 'GET' && verb !== 'HEAD' };
      const site = { start: node.start, owner: place.owner, lists };
      (entry.addresses ??= requestAddresses()).add({ ...site, branch: resolved ? branch : undefined }, operation.target);
      if (fallback?.request && fallback !== entry) (fallback.addresses ??= requestAddresses()).add(site, operation.target);
    }
    const creation = writePlaces.get(entry.creation);
    if (resolved && creation?.block && creation.block === statementList(lists) && creation.owner === place.owner &&
        !place.loops.length && !recursive.has(place.owner)) {
      grouped(linearOperations, entry, () => []).push(operation);
    } else uncertainInstances.add(entry);
  }
  for (const [entry, operations] of linearOperations) {
    if (uncertainInstances.has(entry) || escapedInstances.has(entry)) continue;
    let opened;
    // Every operation in this list must run in order on this particular instance.
    for (const { node, method, target } of operations) {
      if (method === 'open') opened = target;
      else if (method === 'send') {
        linearSends.set(node, opened ? [{ ...opened, to: [opened.to], reach: REACH[opened.to.kind] }] : []);
        opened = undefined;
      }
      // abort() before the first send leaves the request open. After a send it still needs to reopen.
    }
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
  const reportRequest = (node, kinds, targets) => {
    const groups = new Map();
    for (const { reach, to, taint, carriesBody } of targets) {
      if (reach === REACH.relative) continue;
      const carried = new Set([...(carriesBody ? kinds : []), ...taint]);
      const leaving = [...carried].filter((kind) => reach === REACH.absolute || ALWAYS_SENSITIVE.has(kind));
      if (!leaving.length) continue;
      const group = grouped(groups, `${reach} ${[...leaving].sort()}`, () => ({
        kinds: leaving, kind: to[0].kind, labels: new Set(),
      }));
      for (const { label } of to) if (group.labels.size < MAX_ADDRESSES) group.labels.add(label);
    }
    let sent = false;
    for (const { kinds, kind, labels } of groups.values()) {
      sent = report(node, kinds, { kind, label: [...labels].join(', ') }, 'XMLHttpRequest') || sent;
    }
    return sent;
  };

  const absentOption = { values: [], opaque: [], missing: true };
  const opaqueOption = (source) => ({ ...absentOption, opaque: [source] });
  const knownOption = (value) => value ? { ...absentOption, values: [value], missing: false } : absentOption;
  const mergeOption = (a, b) => ({
    values: [...a.values, ...b.values], opaque: [...a.opaque, ...b.opaque], missing: a.missing || b.missing,
  });
  const overlayOption = (a, b) => b.missing
    ? { ...mergeOption(a, b), missing: a.missing } : b;

  // Read the selected dictionary property at the constructor, call, or spread that consumes it.
  const optionAt = (node, key, site, budget, depth = 0) => {
    while (node?.type === 'SequenceExpression') node = node.expressions.at(-1);
    if (!node) return absentOption;
    const origin = recordOrigin(node);
    if (!origin) return evaluator.value(node) == null ? absentOption : opaqueOption(node);
    if (depth > MAX_RECORD_DEPTH || !site) return opaqueOption(node);
    let selected = absentOption;
    for (const entry of origin.properties) {
      if (--budget.left < 0) return opaqueOption(node);
      if (entry.type === 'SpreadElement') {
        const copy = optionAt(entry.argument, key, fetchSites.get(entry), budget, depth + 1);
        selected = overlayOption(selected, copy);
      } else {
        const member = patternKey(entry);
        if (member === key) selected = entry.kind === 'init' ? knownOption(entry.value) : opaqueOption();
        else if (member === undefined || member === '__proto__') selected = overlayOption(selected, opaqueOption(entry.value));
      }
    }
    const changes = optionChanges.get(origin);
    if (!changes) return selected;
    if (changes.length > MAX_RECORD_ENTRIES) return mergeOption(selected, opaqueOption(node));
    let escaped = false;
    for (const change of changes) {
      if (change.key !== undefined && change.key !== key) continue;
      const sameOwner = site.owner === change.owner;
      const sharedLoop = site.loops.some((loop) => change.loops.includes(loop));
      if (sameOwner && !sharedLoop && change.end > site.end) continue;
      const next = change.unknown ? opaqueOption(node) : knownOption(change.value);
      // Unknown operations can change descriptors and prevent subsequent writes.
      escaped ||= change.unknown && change.key === undefined;
      const definite = !escaped && sameOwner && !sharedLoop && change.end <= site.end &&
        (site.around.includes(change.block) || (site.node && site.node === change.argumentOf));
      selected = definite ? next : mergeOption(selected, next);
    }
    return selected;
  };

  const valueAlternatives = (node, depth = 0) => {
    while (node.type === 'SequenceExpression') node = node.expressions.at(-1);
    if (depth >= MAX_RECORD_DEPTH || evaluator.value(node) !== UNKNOWN) return [node];
    if (node.type === 'ConditionalExpression') {
      return [...valueAlternatives(node.consequent, depth + 1), ...valueAlternatives(node.alternate, depth + 1)];
    }
    const source = evaluator.definitionAt(node);
    return source ? valueAlternatives(source, depth + 1) : [node];
  };
  const stringResult = (node) => node?.type === 'TemplateLiteral' ||
    (node?.type === 'BinaryExpression' && node.operator === '+' &&
      [node.left, node.right].some((operand) => operand.type === 'TemplateLiteral' || typeof evaluator.value(operand) === 'string'));
  const definitelyNonNull = (node, depth = 0) => {
    if (depth >= MAX_RECORD_DEPTH) return false;
    const value = evaluator.value(node);
    if (value !== UNKNOWN) return value != null;
    if (stringResult(node) || ['ObjectExpression', 'ArrayExpression', 'NewExpression'].includes(node.type)) return true;
    const source = evaluator.definitionAt(node);
    return Boolean(source && valueAlternatives(source).every((part) => definitelyNonNull(part, depth + 1)));
  };
  const fetchMethod = (selection, inherited) => {
    const methods = new Set();
    if (selection.missing) methods.add(inherited);
    if (selection.opaque.length) methods.add(undefined);
    for (const node of selection.values) for (const part of valueAlternatives(node)) {
      const value = evaluator.value(part);
      if (value === undefined) methods.add(inherited);
      else if (typeof value === 'string') methods.add(['GET', 'HEAD'].includes(value.toUpperCase()) ? 'bodyless' : 'body-capable');
      else methods.add(undefined);
    }
    return methods.size === 1 ? methods.values().next().value : undefined;
  };
  const fetchBody = (selection, inherited) => {
    const kinds = new Set();
    let mayInherit = selection.missing || selection.opaque.length > 0;
    for (const node of selection.values) {
      const values = valueAlternatives(node);
      if (values.some((part) => evaluator.value(part) != null && !(part.type === 'UnaryExpression' && part.operator === 'void'))) {
        taintOf(node, kinds);
      }
      mayInherit ||= !values.every((part) => definitelyNonNull(part));
    }
    for (const source of selection.opaque) {
      const id = keyOf(source);
      if (parts.has(id)) {
        for (const kind of whole.get(id) ?? []) kinds.add(kind);
        for (const kind of parts.get(id).get('body') ?? []) kinds.add(kind);
      } else taintOf(source, kinds);
    }
    if (mayInherit) for (const kind of inherited.kinds) kinds.add(kind);
    return { kinds, absent: mayInherit && inherited.absent };
  };
  const nativeRequest = (node) => {
    for (let depth = 0; node && depth < 16; depth++) {
      if (requests.has(node)) return node;
      node = node.type === 'ChainExpression' ? node.expression : evaluator.definitionAt(node);
    }
    return undefined;
  };
  const emptyBody = { kinds: new Set(), absent: true };
  const isFetchURL = (input) => input && valueAlternatives(input).every((value) =>
    typeof evaluator.value(value) === 'string' || stringResult(value) ||
    Boolean(urlConstruction(value)) || resolveNetworkURL(value) !== undefined);
  const fetchState = ({ args: [input, options], opaqueOptions }, node, depth = 0) => {
    const request = depth < 8 ? nativeRequest(input) : undefined;
    const inherited = request ? fetchState(requests.get(request), request, depth + 1) : {
      input, body: emptyBody, method: isFetchURL(input) ? 'bodyless' : undefined,
    };
    if (!inherited) return undefined;
    const site = fetchSites.get(node);
    const selection = (key) => opaqueOptions ? opaqueOption() : optionAt(options, key, site, { left: MAX_RECORD_ENTRIES });
    const method = fetchMethod(selection('method'), inherited.method);
    const body = fetchBody(selection('body'), inherited.body);
    // A rejected Request construction cannot be made valid by a later fetch override.
    if (method === 'bodyless' && !body.absent) return undefined;
    return { input: inherited.input, method, body: method === 'bodyless' ? emptyBody : body };
  };

  fullAncestor(ast, (node, _state, ancestors) => {
    if (isNewBrowser(node, 'XMLHttpRequest')) flows.push({ id: 'network-request', node });
    if (node.type === 'CallExpression') {
      if (isClipboardEventRead(node.callee)) flows.push({ id: 'clipboard-access', node });
      const method = property(node.callee);
      const invocation = invocations.get(node);
      if (invocation?.kind === 'fetch') {
        flows.push({ id: 'network-request', node });
        const state = fetchState(invocation, node);
        if (state) report(node, taintOf(state.input, new Set(state.body.kinds)), destination(state.input), 'fetch');
      } else if (invocation?.kind === 'sendBeacon') {
        flows.push({ id: 'network-request', node });
        const [input, payload] = invocation.args;
        const kinds = taintOf(input);
        taintOf(payload, kinds);
        report(node, kinds, destination(input), 'sendBeacon');
      } else if (method === 'send') {
        const request = requestReceivers.get(node);
        const socket = request?.creation ? undefined : holder(node.callee.object)?.socket;
        if (!request && !socket) return;
        const place = placeOf(ancestors);
        const kinds = taintOf(node.arguments[0]);
        const creation = writePlaces.get(request?.creation);
        const callsItself = recursive.has(place.owner);
        const bounded = creation?.block && creation.owner === place.owner && place.around.includes(creation.block) &&
          !place.loops.length && !callsItself && !escapedInstances.has(request);
        const targets = linearSends.get(node) ?? request?.addresses?.before(node, place, callsItself, bounded) ??
          (bounded ? [] : [{ to: [destination(undefined)], taint: [], reach: REACH.unresolved, carriesBody: true }]);
        const sent = request && reportRequest(node, kinds, targets);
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
