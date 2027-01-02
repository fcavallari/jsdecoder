// Rewrites source text so that everything the evaluator could fold is shown as the value it folds to.
// Works by splicing literals into the original text, so untouched code keeps its exact shape.
import { isPrimitive, UNKNOWN } from './fold.js';
import { directiveBoundary } from './parse.js';

const MAX_INLINE = 4096;
const FOLDABLE = new Set([
  'CallExpression', 'BinaryExpression', 'MemberExpression', 'TemplateLiteral', 'UnaryExpression',
  'LogicalExpression', 'ConditionalExpression',
]);
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/;
const WORD = /^[\w$]$/;
const SKIP_KEYS = new Set(['type', 'start', 'end', 'loc', 'range']);

function literalText(value) {
  if (typeof value === 'string') return value.length <= MAX_INLINE ? JSON.stringify(value) : undefined;
  if (typeof value === 'boolean') return String(value);
  if (Object.is(value, -0)) return '(-0)';
  if (typeof value === 'number' && Number.isFinite(value)) return value < 0 ? `(${value})` : String(value);
  return undefined;
}

const ACTS = new Set(['AssignmentExpression', 'UpdateExpression', 'AwaitExpression', 'YieldExpression', 'TaggedTemplateExpression', 'ImportExpression', 'ClassExpression']);
const UNCERTAIN_RECEIVERS = new Set(['fn', 'code', 'unknown-constructor']);
const isCall = (node) => node.type === 'CallExpression' || node.type === 'NewExpression';
const spreadCall = (node) => isCall(node) && node.arguments.some((arg) => arg.type === 'SpreadElement');
/**
 * Finds what an expression does besides having a value: atob("aGk=", send()) is "hi", but it also calls
 * send. The evaluator reads the value and ignores the rest, so a fold has to keep it.
 */
function createEffects(evaluator) {
  const known = new Map(); // node -> whether running it does something
  const callers = new Set(); // calls whose value is known but whose function does something: the call is kept
  const control = (node) => node.type === 'LogicalExpression' ? node.left
    : node.type === 'ConditionalExpression' ? node.test : undefined;
  // An observable read may affect the choice. void always supplies undefined after evaluating its operand.
  const decision = (test) => test.type === 'UnaryExpression' && test.operator === 'void' ? undefined
    : known.get(test) ? UNKNOWN : evaluator.value(test);
  // v ? 1 : send(), v?.[send()]: whether send runs is not known, so the choice has to be kept with it.
  const undecided = (node) => {
    const test = control(node);
    return node.type === 'ChainExpression' || (test && decision(test) === UNKNOWN);
  };
  const effectfulRead = (node) => {
    if (node.type === 'ThisExpression') return true;
    if (node.type === 'Identifier') return evaluator.value(node) === UNKNOWN;
    if (node.type === 'MemberExpression') {
      const object = evaluator.value(node.object);
      const value = evaluator.value(node);
      // The model recognizes .constructor on functions, but a local function can override it.
      return object === UNKNOWN || object == null || UNCERTAIN_RECEIVERS.has(object.t) || value === UNKNOWN || value === undefined;
    }
    // An unbound name is harmless under typeof, but a name in its temporal dead zone still throws.
    return node.type === 'UnaryExpression' && node.operator === 'typeof' &&
      node.argument.type === 'Identifier' && evaluator.value(node.argument) === UNKNOWN;
  };
  const acts = (node) => {
    if (ACTS.has(node.type) || (node.type === 'UnaryExpression' && node.operator === 'delete') || effectfulRead(node)) return true;
    if (isCall(node)) return spreadCall(node) || evaluator.value(node) === UNKNOWN;
    // Extracting only the operands would lose the reads of copied properties or an iterator.
    if (node.type === 'ArrayExpression') return node.elements.some((element) => element?.type === 'SpreadElement');
    if (node.type === 'ObjectExpression') {
      return node.properties.some((property) => property.type === 'SpreadElement' ||
        (property.computed && !isPrimitive(evaluator.value(property.key))));
    }
    return false;
  };
  // The parts of an expression that run whenever it does.
  const parts = (node) => {
    if (/Function/.test(node.type) || node.type === 'Literal' || node.type === 'Identifier') return [];
    const inputs = evaluator.conversionInputs(node);
    if (inputs) return inputs;
    if (node.type === 'MemberExpression') return node.computed ? [node.object, node.property] : [node.object];
    if (node.type === 'Property') return node.computed ? [node.key, node.value] : [node.value];
    if (node.type === 'LogicalExpression') {
      const left = decision(node.left);
      const decided = left === UNKNOWN ? false : node.operator === '??' ? left !== undefined && left !== null
        : Boolean(left) === (node.operator === '||');
      return decided ? [node.left] : [node.left, node.right];
    }
    if (node.type === 'ConditionalExpression') {
      const test = decision(node.test);
      return test === UNKNOWN ? [node.test, node.consequent, node.alternate] : [node.test, test ? node.consequent : node.alternate];
    }
    const out = [];
    for (const [key, child] of Object.entries(node)) {
      if (SKIP_KEYS.has(key)) continue;
      if (Array.isArray(child)) { for (const item of child) if (typeof item?.type === 'string') out.push(item); }
      else if (typeof child?.type === 'string') out.push(child);
    }
    return out;
  };
  // What a call the evaluator followed returns: function () { return void send() || "a"; }
  const returned = (node) => {
    if (node.type !== 'CallExpression' || evaluator.value(node) === UNKNOWN) return undefined;
    const fn = evaluator.functionNode(node.callee);
    if (!fn || fn.params.length) return undefined;
    return fn.body.type !== 'BlockStatement' ? fn.body : fn.body.body[0]?.type === 'ReturnStatement' ? fn.body.body[0].argument : undefined;
  };
  // Without recursion, since encoders write expressions thousands of terms deep; each node is looked at once.
  const has = (root) => {
    const stack = [root];
    const opened = new Set();
    while (stack.length) {
      const node = stack.at(-1);
      if (known.has(node)) { stack.pop(); continue; }
      const test = control(node);
      if (test && !known.has(test) && !opened.has(test)) { stack.push(test); continue; }
      const inner = parts(node);
      const body = returned(node);
      if (body) inner.push(body);
      if (!opened.has(node)) {
        opened.add(node);
        if (acts(node)) { known.set(node, true); continue; }
        for (const item of inner) if (!known.has(item) && !opened.has(item)) stack.push(item);
        continue;
      }
      known.set(node, inner.some((item) => known.get(item)));
      if (body && known.get(body)) callers.add(node);
      stack.pop();
    }
    return known.get(root);
  };
  /** The outermost expressions in `root` that do something, in order. It can be `root` itself. */
  const list = (root) => {
    const out = [];
    const stack = [root];
    while (stack.length) {
      const node = stack.pop();
      if (!has(node)) continue;
      // Keep a read or invocation whole when its receiver or callee could have effects.
      if (acts(node) || undecided(node) || callers.has(node) || node.type === 'MemberExpression' ||
          (isCall(node) && !evaluator.conversionInputs(node) && has(node.callee))) out.push(node);
      else for (const item of parts(node)) stack.push(item);
    }
    return out.sort((a, b) => a.start - b.start);
  };
  const originalControl = (node) => {
    const test = control(node) ?? node.test ?? (node.type === 'SwitchStatement' ? node.discriminant : undefined);
    return test && has(test) && decision(test) === UNKNOWN ? test : undefined;
  };
  return { has, list, undecided, originalControl };
}

export function rewrite(ast, source, evaluator) {
  const effects = createEffects(evaluator);
  const edits = [];
  const removable = [];
  const boundaries = new Map();
  const plumbing = new Set(evaluator.plumbing);

  const candidate = (node, parent, key) => {
    if (!FOLDABLE.has(node.type)) return undefined;
    if (parent?.type === 'AssignmentExpression' && key === 'left') return undefined;
    if (parent?.type === 'UpdateExpression' || (parent?.type === 'UnaryExpression' && ['delete', 'typeof'].includes(parent.operator))) return undefined;
    if (parent?.type === 'TaggedTemplateExpression') return undefined;
    if (node.type === 'UnaryExpression' && node.argument.type === 'Literal' && typeof node.argument.value === 'number') return undefined;
    const value = evaluator.value(node);
    if (value === UNKNOWN) return undefined;
    // Leave ordinary arithmetic alone; only show numbers that were hidden behind hex or lookups.
    if (typeof value === 'number' && !/0x|\(/i.test(source.slice(node.start, node.end))) return undefined;
    const text = literalText(value);
    // 97.toString() does not parse; (97).toString() does.
    const receiver = parent?.type === 'MemberExpression' && key === 'object';
    return text !== undefined && typeof value === 'number' && receiver && !text.startsWith('(') ? `(${text})` : text;
  };
  // Taking a statement out of `if (x) statement; else ...` must leave a statement behind.
  let incomplete = false;
  const BLOCKS = new Set(['Program', 'BlockStatement', 'StaticBlock', 'SwitchCase']);
  const removeStatement = (node, parent) => {
    if (!parent || BLOCKS.has(parent.type)) removable.push({ start: node.start, end: node.end, text: boundaries.get(node) ?? '' });
    else if (/^Export/.test(parent.type)) incomplete = true;
    else removable.push({ start: node.start, end: node.end, text: ';' });
  };

  const isPlumbing = (node) => {
    while (node.type === 'UnaryExpression') node = node.argument;
    return plumbing.has(node);
  };
  // Declarators that go with the plumbing: an alias of the accessor, an accessor written as a function
  // expression, and a string array written as a literal.
  const isAccessorAlias = (declarator) => Boolean(declarator.init) && declarator.id.type === 'Identifier' &&
    ((declarator.init.type === 'Identifier' && evaluator.isAccessor(declarator.init)) || evaluator.isPlumbingValue(declarator.init));
  const GAP = String.raw`(?:\s|/\*[^]*?\*/|//[^\n]*\n)*`;
  const COMMA_GAP = new RegExp(`^${GAP},${GAP}$`);
  const OPEN_COMMA_GAP = new RegExp(`^${GAP},(${GAP}(?:\\(${GAP})*)$`);
  const commaOnly = (from, to) => COMMA_GAP.test(source.slice(from.end, to.start));

  // Marks the droppable entries of a comma-separated list for removal, each with one comma, and returns
  // the entries that are left to read. An entry is kept when taking it out could unbalance the text.
  const dropFromList = (items, drop, protectDirective = false, grouped = false) => {
    const kept = [];
    const first = items.findIndex((item) => !drop(item));
    if (first < 0) return kept;
    // Keep the comma operator if removing plumbing could expose a lone string as a directive.
    const prefix = protectDirective && items.every((item, index) => index === first || drop(item)) ? '0, ' : '';
    // Acorn omits grouping parentheses from expression ranges. Keep opening groups belonging to the
    // surviving expression in `(rotate(), ((payload())))`; deleting them would unbalance its suffix.
    const gaps = items.slice(0, first).map((item, index) => {
      const next = items[index + 1];
      if (commaOnly(item, next)) return '';
      return grouped ? OPEN_COMMA_GAP.exec(source.slice(item.end, next.start))?.[1] : undefined;
    });
    const leading = gaps.every((gap) => gap !== undefined);
    if (leading && (first > 0 || prefix)) removable.push({ start: items[0].start, end: items[first].start, text: prefix + gaps.join('') });
    else if (first > 0) incomplete = true;
    for (let index = first; index < items.length; index++) {
      if (!drop(items[index])) kept.push(items[index]);
      else if (commaOnly(items[index - 1], items[index])) removable.push({ start: items[index - 1].end, end: items[index].end, text: '' });
      else incomplete = true; // it stays, so what it refers to must stay too
    }
    return kept;
  };

  // Statements that follow one with no semicolon. A fold that starts with ( would turn the two into a call.
  const unseparated = new Set();
  // `used` is false for an expression kept only for what it does: its value need not be shown.
  const visit = (node, parent, key, used = true, preserveValue = false) => {
    if (!node || typeof node.type !== 'string') return;
    // An object environment can change what any name in the body reads.
    if (node.type === 'WithStatement') {
      incomplete = true;
      visit(node.object, node, 'object', true, preserveValue);
      return;
    }
    const boundary = directiveBoundary(node, source);
    if (boundary) boundaries.set(boundary.statement, boundary.separator);
    if (plumbing.has(node)) {
      // A declaration can be taken out whole. An expression can only go with its statement or from a comma list.
      if (node.type === 'FunctionDeclaration') removeStatement(node, parent); else incomplete = true;
      return;
    }
    if (node.type === 'ExpressionStatement') {
      const parts = node.expression.type === 'SequenceExpression' ? node.expression.expressions : [node.expression];
      if (parts.every(isPlumbing)) { removeStatement(node, parent); return; }
    }
    // (rotate(array, 0x1234), payload()): the rotation call goes, the payload beside it stays and is read.
    if (node.type === 'SequenceExpression' && node.expressions.some(isPlumbing)) {
      if (node.expressions.every(isPlumbing)) { incomplete = true; return; }
      for (const item of dropFromList(node.expressions, isPlumbing, boundaries.has(parent) && node.start === parent.start, true)) {
        visit(item, node, 'expressions', true, preserveValue);
      }
      return;
    }
    if (node.type === 'VariableDeclaration' && parent?.type !== 'ForStatement' && node.declarations.some(isAccessorAlias)) {
      if (node.declarations.every(isAccessorAlias)) { removeStatement(node, parent); return; }
      for (const item of dropFromList(node.declarations, isAccessorAlias)) visit(item, node, 'declarations');
      return;
    }
    const folded = candidate(node, parent, key);
    const text = preserveValue && folded !== undefined && effects.has(node) ? undefined : folded;
    let kept = text !== undefined ? effects.list(node) : undefined;
    if (parent?.type === 'ExpressionStatement' || (parent?.type === 'SequenceExpression' && node !== parent.expressions.at(-1))) used = false;
    if ((kept?.[0] === node && (!used || effects.undecided(node))) || kept?.some(spreadCall)) kept = undefined;
    if (kept && !kept.length) {
      // A bare string at the end of a directive prologue would extend it.
      const replacement = boundaries.has(parent) && text.startsWith('"') ? `(${text})` : text;
      edits.push({ start: node.start, end: node.end, text: replacement });
      return;
    }
    if (kept) {
      // atob("aGk=", send()) becomes (send(), "hi"): the text around each kept part is replaced.
      let from = node.start;
      kept.forEach((item, index) => {
        edits.push({ start: from, end: item.start, text: index ? ', ' : '(' });
        visit(item, null, null, false);
        from = item.end;
      });
      edits.push({ start: from, end: node.end, text: `, ${text})` });
      return;
    }
    // A lookup that stayed in the source still needs its accessor.
    if (node.type === 'CallExpression' && evaluator.hasStringArray) {
      const value = evaluator.string(node);
      if (value !== undefined && (value.length > MAX_INLINE || evaluator.isAccessor(node.callee))) incomplete = true;
    }
    if (node.type === 'Literal' && typeof node.value === 'string' && /\\[xu]/.test(node.raw) && node.value.length <= MAX_INLINE &&
        !(parent?.type === 'ExpressionStatement' && parent.directive)) {
      edits.push({ start: node.start, end: node.end, text: JSON.stringify(node.value) });
      return;
    }
    if (node.type === 'MemberExpression' && node.computed && node.object.type !== 'Super') {
      const property = evaluator.string(node.property);
      const numeric = node.object.type === 'Literal' && typeof node.object.value === 'number';
      // Only the brackets are replaced, so parentheses and comments around the receiver stay where they are.
      // The search starts before the key, whose own text may begin with a bracket: a[['x'].join('')].
      const bracket = source.lastIndexOf('[', node.property.start - 1);
      const direct = bracket >= node.object.end && /^[\s(]*$/.test(source.slice(bracket + 1, node.property.start));
      const between = direct ? source.slice(node.object.end, bracket) : undefined;
      if (property !== undefined && IDENTIFIER.test(property) && !numeric && between !== undefined && !effects.has(node.property)) {
        const optional = between.lastIndexOf('?.');
        edits.push(optional >= 0
          ? { start: node.object.end + optional, end: node.end, text: `?.${property}` }
          : { start: bracket, end: node.end, text: `.${property}` });
        visit(node.object, node, 'object', true, preserveValue);
        return;
      }
    }
    const originalControl = effects.originalControl(node);
    for (const [childKey, child] of Object.entries(node)) {
      if (SKIP_KEYS.has(childKey)) continue;
      if (node.type === 'MemberExpression' && childKey === 'property' && !node.computed) continue;
      if (node.type === 'Property' && childKey === 'key' && !node.computed) continue;
      if (Array.isArray(child)) {
        let before;
        for (const item of child) {
          if (item?.type === 'ExpressionStatement' && before && source.charAt(before.end - 1) !== ';') unseparated.add(item.start);
          visit(item, node, childKey, true, preserveValue);
          before = item;
        }
      } else if (child && typeof child.type === 'string') visit(child, node, childKey, true, preserveValue || child === originalControl);
    }
  };

  try {
    visit(ast, null, null);
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    return { code: source, changes: 0 };
  }

  // The string array, its accessor and the rotation loop are only noise once every lookup is resolved.
  // Unless all of it can go, all of it stays: plumbing was skipped during the walk, so it is still self-consistent.
  const resolved = evaluator.hasStringArray && evaluator.stats.accessorCalls > 0 && evaluator.stats.unresolvedAccessorCalls === 0 &&
    !evaluator.stats.plumbingKept && !incomplete;
  if (resolved) edits.push(...removable);

  // At one place, an insertion goes before what follows it, and the longest replacement goes first.
  const inserts = (edit) => edit.start === edit.end;
  edits.sort((a, b) => a.start - b.start || inserts(b) - inserts(a) || b.end - a.end);
  // The output is gathered as pieces and joined once. Reading the last character of a string that is
  // being appended to makes the engine flatten it every time, which is quadratic over many edits.
  const pieces = [];
  const replacements = [];
  let length = 0;
  let last = '';
  const put = (text) => {
    if (!text) return;
    pieces.push(text);
    length += text.length;
    last = text.charAt(text.length - 1);
  };
  let cursor = 0;
  let changes = 0;
  for (const edit of edits) {
    if (edit.start < cursor) continue;
    put(source.slice(cursor, edit.start));
    const start = length;
    if (edit.text.startsWith('(') && unseparated.delete(edit.start)) put(';');
    // return!![] must not become returntrue, nor typeof(x) typeof"y" glued to a name on either side.
    if (WORD.test(last) && WORD.test(edit.text.charAt(0))) put(' ');
    put(edit.text);
    if (WORD.test(edit.text.charAt(edit.text.length - 1)) && WORD.test(source.charAt(edit.end))) put(' ');
    replacements.push({ start, end: length, sourceStart: edit.start, sourceEnd: edit.end });
    cursor = edit.end;
    changes++;
  }
  put(source.slice(cursor));
  if (!changes) return { code: source, changes };
  const untrimmed = pieces.join('');
  const code = untrimmed.trimStart();
  return { code, changes, replacements, trimStart: untrimmed.length - code.length };
}
