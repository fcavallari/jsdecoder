// Rewrites source text so that everything the evaluator could fold is shown as the value it folds to.
// Works by splicing literals into the original text, so untouched code keeps its exact shape.
import { UNKNOWN } from './fold.js';

const MAX_INLINE = 4096;
const FOLDABLE = new Set([
  'CallExpression', 'BinaryExpression', 'MemberExpression', 'TemplateLiteral', 'UnaryExpression',
  'LogicalExpression', 'ConditionalExpression',
]);
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/;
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
    return literalText(value);
  };

  const visit = (node, parent, key) => {
    if (!node || typeof node.type !== 'string') return;
    if (plumbing.has(node)) { removable.push(node); return; }
    if (node.type === 'ExpressionStatement') {
      let inner = node.expression;
      while (inner.type === 'UnaryExpression' || inner.type === 'SequenceExpression') inner = inner.argument ?? inner.expressions[0];
      if (plumbing.has(inner)) { removable.push(node); return; }
    }
    if (node.type === 'VariableDeclaration' && node.declarations.length === 1 && node.declarations[0].init &&
        node.declarations[0].init.type === 'Identifier' && evaluator.isAccessor(node.declarations[0].init) && parent?.type !== 'ForStatement') {
      removable.push(node);
      return;
    }
    const text = candidate(node, parent, key);
    if (text !== undefined) { edits.push({ start: node.start, end: node.end, text }); return; }
    if (node.type === 'Literal' && typeof node.value === 'string' && /\\[xu]/.test(node.raw) && node.value.length <= MAX_INLINE &&
        !(parent?.type === 'ExpressionStatement' && parent.directive)) {
      edits.push({ start: node.start, end: node.end, text: JSON.stringify(node.value) });
      return;
    }
    if (node.type === 'MemberExpression' && node.computed && node.object.type !== 'Super') {
      const property = evaluator.string(node.property);
      const numeric = node.object.type === 'Literal' && typeof node.object.value === 'number';
      // Only the brackets are replaced, so parentheses and comments around the receiver stay where they are.
      const bracket = source.lastIndexOf('[', node.property.start);
      const between = bracket >= node.object.end ? source.slice(node.object.end, bracket) : undefined;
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
  const resolved = evaluator.hasStringArray && evaluator.stats.accessorCalls > 0 && evaluator.stats.unresolvedAccessorCalls === 0;
  if (resolved) for (const node of removable) edits.push({ start: node.start, end: node.end, text: '' });
  else if (removable.length) {
    // Plumbing was skipped during the walk; nothing inside it is rewritten, which keeps it self-consistent.
  }

  edits.sort((a, b) => a.start - b.start || b.end - a.end);
  let code = '';
  let cursor = 0;
  let changes = 0;
  for (const edit of edits) {
    if (edit.start < cursor) continue;
    code += source.slice(cursor, edit.start) + edit.text;
    cursor = edit.end;
    changes++;
  }
  code += source.slice(cursor);
  return { code: changes ? code.replace(/^[\s;]+/, '') : source, changes };
}
