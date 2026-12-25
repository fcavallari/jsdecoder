// Rewrites source text so that everything the evaluator could fold is shown as the value it folds to.
// Works by splicing literals into the original text, so untouched code keeps its exact shape.
import { UNKNOWN } from './fold.js';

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
  if (typeof value === 'number' && Number.isFinite(value)) return value < 0 ? `(${value})` : String(value);
  return undefined;
}

export function rewrite(ast, source, evaluator) {
  const edits = [];
  const removable = [];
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
    if (!parent || BLOCKS.has(parent.type)) removable.push({ start: node.start, end: node.end, text: '' });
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
  const commaOnly = (from, to) => COMMA_GAP.test(source.slice(from.end, to.start));

  // Marks the droppable entries of a comma-separated list for removal, each with one comma, and returns
  // the entries that are left to read. An entry is kept when taking it out could unbalance the text.
  const dropFromList = (items, drop) => {
    const kept = [];
    const first = items.findIndex((item) => !drop(item));
    if (first < 0) return kept;
    const leading = items.slice(0, first).every((item, index) => commaOnly(item, items[index + 1]));
    if (first > 0 && leading) removable.push({ start: items[0].start, end: items[first].start, text: '' });
    else if (first > 0) incomplete = true;
    for (let index = first; index < items.length; index++) {
      if (!drop(items[index])) kept.push(items[index]);
      else if (commaOnly(items[index - 1], items[index])) removable.push({ start: items[index - 1].end, end: items[index].end, text: '' });
      else incomplete = true; // it stays, so what it refers to must stay too
    }
    return kept;
  };

  const visit = (node, parent, key) => {
    if (!node || typeof node.type !== 'string') return;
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
      for (const item of dropFromList(node.expressions, isPlumbing)) visit(item, node, 'expressions');
      return;
    }
    if (node.type === 'VariableDeclaration' && parent?.type !== 'ForStatement' && node.declarations.some(isAccessorAlias)) {
      if (node.declarations.every(isAccessorAlias)) { removeStatement(node, parent); return; }
      for (const item of dropFromList(node.declarations, isAccessorAlias)) visit(item, node, 'declarations');
      return;
    }
    const text = candidate(node, parent, key);
    if (text !== undefined) { edits.push({ start: node.start, end: node.end, text }); return; }
    // A resolved lookup can still be too large to inline. Its accessor must remain available.
    if (node.type === 'CallExpression' && evaluator.hasStringArray) {
      const value = evaluator.string(node);
      if (value !== undefined && value.length > MAX_INLINE) incomplete = true;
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
      if (property !== undefined && IDENTIFIER.test(property) && !numeric && between !== undefined) {
        const optional = between.lastIndexOf('?.');
        edits.push(optional >= 0
          ? { start: node.object.end + optional, end: node.end, text: `?.${property}` }
          : { start: bracket, end: node.end, text: `.${property}` });
        visit(node.object, node, 'object');
        return;
      }
    }
    for (const [childKey, child] of Object.entries(node)) {
      if (SKIP_KEYS.has(childKey)) continue;
      if (node.type === 'MemberExpression' && childKey === 'property' && !node.computed) continue;
      if (node.type === 'Property' && childKey === 'key' && !node.computed) continue;
      if (Array.isArray(child)) for (const item of child) visit(item, node, childKey);
      else if (child && typeof child.type === 'string') visit(child, node, childKey);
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

  edits.sort((a, b) => a.start - b.start || b.end - a.end);
  // The output is gathered as pieces and joined once. Reading the last character of a string that is
  // being appended to makes the engine flatten it every time, which is quadratic over many edits.
  const pieces = [];
  let last = '';
  const put = (text) => {
    if (!text) return;
    pieces.push(text);
    last = text.charAt(text.length - 1);
  };
  let cursor = 0;
  let changes = 0;
  for (const edit of edits) {
    if (edit.start < cursor) continue;
    put(source.slice(cursor, edit.start));
    // return!![] must not become returntrue, nor typeof(x) typeof"y" glued to a name on either side.
    if (WORD.test(last) && WORD.test(edit.text.charAt(0))) put(' ');
    put(edit.text);
    if (WORD.test(edit.text.charAt(edit.text.length - 1)) && WORD.test(source.charAt(edit.end))) put(' ');
    cursor = edit.end;
    changes++;
  }
  put(source.slice(cursor));
  return { code: changes ? pieces.join('').replace(/^[\s;]+/, '') : source, changes };
}
