import { fullAncestor } from 'acorn-walk';

const MAX_ALIAS_DEPTH = 16;
const MAX_ARRAY_EFFECTS = 256;
const LOOPS = new Set(['ForStatement', 'ForInStatement', 'ForOfStatement', 'WhileStatement', 'DoWhileStatement']);
const PATTERNS = new Set(['ArrayPattern', 'ObjectPattern', 'AssignmentPattern', 'RestElement', 'Property']);

function position(node, ancestors) {
  const loops = [];
  for (let index = ancestors.length - 2; index >= 0; index--) {
    const parent = ancestors[index];
    if (parent.type.endsWith('FunctionExpression') || parent.type === 'FunctionDeclaration' || parent.type === 'PropertyDefinition') {
      return { owner: parent, loops, end: node.end };
    }
    if (LOOPS.has(parent.type)) loops.push(parent);
  }
  return { owner: undefined, loops, end: node.end };
}

function memberEffect(ancestors, index = ancestors.length - 2) {
  if (ancestors[index - 1]?.type === 'ChainExpression') index--;
  const member = ancestors[index];
  const parent = ancestors[index - 1];
  if ((parent?.type === 'CallExpression' || parent?.type === 'NewExpression' ||
      parent?.type === 'TaggedTemplateExpression') && (parent.callee ?? parent.tag) === member) return parent;
  if (parent?.type === 'UpdateExpression' || (parent?.type === 'UnaryExpression' && parent.operator === 'delete')) return parent;
  while (PATTERNS.has(ancestors[index - 1]?.type)) {
    const pattern = ancestors[index - 1];
    if (pattern.type === 'AssignmentPattern' && pattern.right === ancestors[index]) return undefined;
    if (pattern.type === 'Property' && ancestors[index - 2]?.type !== 'ObjectPattern') return undefined;
    index--;
  }
  const assignment = ancestors[index - 1];
  if (['AssignmentExpression', 'ForInStatement', 'ForOfStatement'].includes(assignment?.type) &&
      assignment.left === ancestors[index]) return assignment;
  return undefined;
}

/** Prove the slots of a literal array at one observation, including through lexical aliases. */
export function collectArgumentArrays(ast, { definition, initialValues, applyReads, immediateCalls, immediateArguments, isArrayIterator }) {
  const origins = new WeakMap();
  const positions = new WeakMap();
  const effects = new WeakMap();
  const iteratorEffects = [];

  const originOf = (node, depth = 0) => {
    if (!node || depth >= MAX_ALIAS_DEPTH) return undefined;
    if (origins.has(node)) return origins.get(node);
    let origin;
    if (node.type === 'ArrayExpression') origin = node;
    else if (node.type === 'Identifier') origin = originOf(definition(node), depth + 1);
    // Cache only proven identities, so a depth limit in one chain cannot hide a shorter alias.
    if (origin) origins.set(node, origin);
    return origin;
  };

  // An uncertain rebinding can still leave an initializer alias pointing at the original array.
  const affectedOrigins = (node, found = new Set(), seen = new Set()) => {
    if (!node || seen.has(node) || seen.size >= MAX_ALIAS_DEPTH) return found;
    seen.add(node);
    const origin = originOf(node);
    if (origin) found.add(origin);
    else if (node.type === 'Identifier') {
      for (const value of initialValues(node)) affectedOrigins(value, found, seen);
    }
    return found;
  };

  fullAncestor(ast, (node, _state, ancestors) => {
    if (node.type === 'CallExpression' || node.type === 'SpreadElement' ||
        node.type === 'MemberExpression' || node.type === 'NewExpression') positions.set(node, position(node, ancestors));
    if (node.type === 'MemberExpression' && isArrayIterator(node)) {
      const effect = memberEffect(ancestors, ancestors.length - 1);
      if (effect && iteratorEffects.length <= MAX_ARRAY_EFFECTS) {
        iteratorEffects.push(position(effect, ancestors.slice(0, ancestors.indexOf(effect) + 1)));
      }
    }
    if (node.type !== 'Identifier' && node.type !== 'ArrayExpression') return;
    const parent = ancestors.at(-2);
    if (parent?.params?.includes(node)) return;
    if (applyReads.has(node) || immediateArguments.has(node) || parent?.type === 'SpreadElement') return;
    if (parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier' &&
        ancestors.at(-4)?.type !== 'ExportNamedDeclaration') return;
    if (node.type === 'Identifier' && ((parent?.type === 'AssignmentExpression' && parent.left === node) ||
        parent?.type === 'UpdateExpression')) return;
    const member = parent?.type === 'MemberExpression' && parent.object === node;
    const effect = member ? memberEffect(ancestors) : parent;
    if (!effect) return;
    const affected = affectedOrigins(node);
    if (!affected.size) return;
    const site = position(effect, ancestors.slice(0, ancestors.indexOf(effect) + 1));
    for (const origin of affected) {
      if (!effects.has(origin)) effects.set(origin, []);
      const list = effects.get(origin);
      if (list.length <= MAX_ARRAY_EFFECTS) list.push(site);
    }
  });

  const enclosingCall = (site) => positions.get(immediateCalls.get(site.owner));
  const mayPrecede = (effect, read) => {
    // Inline invocations can be compared with observations in the caller as well as in their own body.
    for (let write = effect, depth = 0; write && depth < MAX_ALIAS_DEPTH; write = enclosingCall(write), depth++) {
      for (let site = read, level = 0; site && level < MAX_ALIAS_DEPTH; site = enclosingCall(site), level++) {
        if (site.owner === write.owner) {
          return write.end <= site.end || site.loops.some((loop) => write.loops.includes(loop));
        }
      }
    }
    return true;
  };

  return (node, read) => {
    const origin = originOf(node);
    if (!origin) return undefined;
    const changes = effects.get(origin);
    const site = positions.get(read);
    if (read.type === 'SpreadElement' && iteratorEffects.length &&
        (!site || iteratorEffects.length > MAX_ARRAY_EFFECTS || iteratorEffects.some((effect) => mayPrecede(effect, site)))) return undefined;
    if (!changes) return origin;
    return site && changes.length <= MAX_ARRAY_EFFECTS && !changes.some((effect) => mayPrecede(effect, site))
      ? origin : undefined;
  };
}
