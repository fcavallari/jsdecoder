// Whether a variable is certainly read before the script gives it its value.
//
// The answer is yes only when it can be shown: both places run once, in the order they are written, or
// inside functions whose every call is known. A loop that holds both, a callback, a timer, a function
// handed to something else or that anything outside the script could call, or anything not understood
// answers no: hiding a value that is there would cost more than showing one that is not there yet.

const SKIP_KEYS = new Set(['type', 'start', 'end', 'loc', 'range']);
const LOOPS = new Set(['ForStatement', 'ForInStatement', 'ForOfStatement', 'WhileStatement', 'DoWhileStatement']);
const FUNCTIONS = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);
const MAX_WORK = 200_000; // places looked at in one script
const MAX_DEPTH = 200;

/** Parts of a script that do not run in the order they are written, or run more than once. */
function unordered(node) {
  if (LOOPS.has(node.type)) return true;
  // Every test is tried before a default that is written above it.
  if (node.type === 'SwitchStatement') return node.cases.some(({ test }) => test && !['Literal', 'Identifier'].includes(test.type));
  // { a = first } = second
  if (node.type === 'VariableDeclarator') return node.id.type !== 'Identifier';
  return node.type === 'AssignmentExpression' && ['ObjectPattern', 'ArrayPattern'].includes(node.left.type);
}

/**
 * `nameOf` gives the binding key of an Identifier; `isConstant` says whether a key has one definition.
 * `runsAgain` is set for code that may run more than once as a whole, such as a handler or a timer's text.
 */
export function createOrder(ast, nameOf, isConstant, runsAgain = false) {
  let places; // node -> { owner, loopEnd }: the function it runs in, and the end of the outermost unordered part there
  const program = { node: ast, depth: 0 };
  let work = 0;
  let evaluates = false; // a direct eval can call any function in reach by name
  let climbs = false; // f.caller hands out whatever function called f
  const uses = new Map(); // binding key -> the call each use of it makes, or undefined for any other use

  const read = () => {
    places = new Map();
    const stack = [[ast, null, program, 0, undefined]];
    while (stack.length) {
      const [node, parent, owner, loopEnd, call] = stack.pop();
      let inside = owner;
      let end = loopEnd;
      places.set(node, { owner, loopEnd, declared: parent?.type === 'VariableDeclarator' });
      if (FUNCTIONS.has(node.type)) {
        inside = { node, depth: owner.depth + 1, place: { owner, loopEnd, at: node.start }, opaque: node.async || node.generator, call };
        if (node.type === 'FunctionDeclaration') inside.name = node.id ? nameOf(node.id) : undefined;
        else if (node.id) inside.opaque = true; // it can call itself again later
        else if (parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier') inside.name = nameOf(parent.id);
        end = 0;
      } else if (node.type === 'PropertyDefinition' || node.type === 'StaticBlock') {
        inside = { node, depth: owner.depth + 1, place: { owner, loopEnd, at: node.start }, opaque: true };
        end = 0;
      } else if (unordered(node)) end = Math.max(loopEnd, node.end);
      else if (node.type === 'Identifier') {
        const declared = (parent?.type === 'VariableDeclarator' || parent?.type === 'FunctionDeclaration') && parent.id === node;
        const key = declared ? undefined : nameOf(node);
        if (key !== undefined) { if (!uses.has(key)) uses.set(key, []); uses.get(key).push(call); }
        if (node.name === 'eval') evaluates = true;
      }
      if (node.name === 'caller' || node.value === 'caller') climbs = true;
      if (node.type === 'MetaProperty' || (node.type === 'Identifier' && node.name === 'arguments')) {
        // Through arguments.callee or new.target a function can call itself again. Arrows have neither of their own.
        let own = owner;
        while (own.node.type === 'ArrowFunctionExpression') { own.opaque = true; own = own.place.owner; }
        own.opaque = true;
      }
      for (const [key, child] of Object.entries(node)) {
        if (SKIP_KEYS.has(key)) continue;
        // A name written as a property or a label is not a use of the variable.
        if ((key === 'property' && node.type === 'MemberExpression' && !node.computed) || (key === 'key' && !node.computed)) {
          if (child.name === 'caller') climbs = true;
          continue;
        }
        if (key === 'label') continue;
        // (function () {})(), (function () {}).call(this) and f() all run the function there and then.
        const immediate = node.type === 'CallExpression' && key === 'callee' ? node
          : node.type === 'MemberExpression' && key === 'object' && call && !node.computed && ['call', 'apply'].includes(node.property.name) ? call : undefined;
        for (const item of Array.isArray(child) ? child : [child]) {
          if (item && typeof item.type === 'string') stack.push([item, node, inside, end, immediate]);
        }
      }
    }
  };

  /** Every call of a function, or undefined when it may also be called from somewhere unknown. */
  const callsOf = (fn) => {
    if (climbs) return undefined;
    if (fn.call) return [fn.call];
    // A function of the page itself is within reach of its other scripts, its markup and its timers.
    if (evaluates || fn.name === undefined || !fn.place.owner.place || !isConstant(fn.name)) return undefined;
    const all = uses.get(fn.name) ?? [];
    fn.known ??= all.every(Boolean);
    return fn.known ? all : undefined;
  };
  const placeOf = (call) => ({ ...places.get(call), at: call.end });
  /** Whether a function runs a single time, so that no second run finds what the first one left. */
  const runsOnce = (fn, depth = 0) => {
    if (fn.node === ast) return !runsAgain;
    const sites = fn.opaque || depth > MAX_DEPTH ? undefined : callsOf(fn);
    if (sites?.length !== 1) return false;
    const { owner, loopEnd } = places.get(sites[0]);
    return !loopEnd && runsOnce(owner, depth + 1);
  };

  // Follows both places out through the functions they are in until they share one. `open` holds the
  // functions being followed for that same place. Meeting one again means it calls itself, which only
  // happens after something else calls it, so its other calls decide: the answer is then undefined.
  const every = (fn, open, compare) => {
    if (open.has(fn)) return undefined;
    const sites = callsOf(fn);
    if (!sites) return false;
    open.add(fn);
    let result;
    for (const call of sites) {
      const one = compare(placeOf(call));
      if (one === false) { result = false; break; }
      result ??= one;
    }
    open.delete(fn);
    // A function that nothing calls says nothing about when its body runs.
    return result ?? (open.size ? undefined : false);
  };
  const before = (readAt, writeAt, reading, writing, depth) => {
    if (++work > MAX_WORK || depth > MAX_DEPTH) return false;
    if (readAt.owner === writeAt.owner) {
      return readAt.at < writeAt.at && readAt.loopEnd < writeAt.at && ((writeAt.declared && readAt.owner !== program) || runsOnce(readAt.owner));
    }
    if (readAt.owner.depth >= writeAt.owner.depth) {
      return !readAt.owner.opaque && every(readAt.owner, reading, (place) => before(place, writeAt, reading, writing, depth + 1));
    }
    // `declared` is dropped on the way out: a variable of the inner function is never read out here.
    const fn = writeAt.owner;
    if (fn.node.type !== 'FunctionDeclaration') {
      // Whoever calls a function expression, it cannot run before the place it is written.
      if (before(readAt, { ...fn.place, declared: false }, reading, writing, depth + 1)) return true;
    }
    if (fn.opaque) return false;
    return every(fn, writing, (place) => before(readAt, { ...place, declared: false }, reading, writing, depth + 1));
  };

  const answers = new WeakMap();
  /** `identifier` reads a variable whose one value is the expression `value`. */
  return (identifier, value) => {
    if (value.type === 'FunctionDeclaration') return false; // in place before anything runs
    if (answers.has(identifier)) return answers.get(identifier);
    if (!places) read();
    const readAt = places.get(identifier);
    const writeAt = places.get(value);
    const early = Boolean(readAt && writeAt) &&
      before({ ...readAt, at: identifier.start }, { ...writeAt, at: value.end }, new Set(), new Set(), 0) === true;
    answers.set(identifier, early);
    return early;
  };
}
