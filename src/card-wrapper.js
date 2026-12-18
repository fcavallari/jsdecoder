import { full } from 'acorn-walk';

// Three distinct card fields sent together via a command wrapper. This is a capture signal;
// the wrapper's destination and whether it actually transmits are not assumed.
export function cardDataToWrapper(ast, evaluator, property) {
  const hits = [];
  full(ast, node => {
    if (node.type !== 'CallExpression' || evaluator.string(node.arguments[0]) !== 'send' ||
        node.arguments[1]?.type !== 'ObjectExpression') return;
    if (!['Identifier', 'CallExpression', 'AssignmentExpression'].includes(node.callee.type)) return;
    const fields = new Map();
    for (const entry of node.arguments[1].properties) {
      if (entry.type !== 'Property' || entry.kind !== 'init' || (entry.computed && evaluator.string(entry.key) === undefined)) return;
      const key = entry.computed ? evaluator.string(entry.key) : entry.key.name ?? entry.key.value;
      fields.set(key, entry.value);
    }
    const values = ['card_number', 'card_expiry', 'card_cvc'].map(key => fields.get(key));
    const receivers = new Set();
    for (const value of values) {
      if (value?.type !== 'CallExpression' || value.arguments.length !== 0 || property(value.callee) !== 'getValue' ||
          value.callee.object.type !== 'Identifier') return;
      receivers.add(value.callee.object.name);
    }
    if (receivers.size === 3) hits.push(node);
  });
  return hits;
}
