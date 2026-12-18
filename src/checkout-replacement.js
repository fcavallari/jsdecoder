import { ancestor, full } from 'acorn-walk';
import { bindingKeys } from './scope.js';

// Recognizes the nested Stripe widget replacement and field-capture flow used by PageDoc-style wrappers.
export function checkoutReplacement(ast, evaluator, property, captures) {
  const key = bindingKeys(ast);
  const id = node => node?.type === 'Identifier' ? key(node) : undefined;
  const field = (pattern, keyName) => {
    if (pattern?.type !== 'ObjectPattern') return;
    const prop = pattern.properties.find(p => p.type === 'Property' && !p.computed && (p.key.name ?? p.key.value) === keyName);
    return prop?.value;
  };
  const result = (fn, keyName) => field(field(fn.params?.[0], 'result'), keyName);
  const functionArg = node => node?.type === 'CallExpression' && property(node.callee) === 'then' &&
    ['FunctionExpression', 'ArrowFunctionExpression'].includes(node.arguments[0]?.type) ? node.arguments[0] : undefined;
  const mapFor = node => {
    if (node?.type !== 'Identifier') return;
    const def = evaluator.definitionOf(node);
    if (def?.type !== 'ObjectExpression') return;
    const names = new Set();
    for (const item of def.properties) {
      if (item.type !== 'Property' || item.computed || item.kind !== 'init') return;
      const name = item.key.name ?? item.key.value;
      if (names.has(name)) return;
      names.add(name);
    }
    return def;
  };
  const mapValue = (map, name) => {
    const p = map?.properties.find(x => x.type === 'Property' && !x.computed && (x.key.name ?? x.key.value) === name);
    return evaluator.string(p?.value);
  };
  const changed = new Map();
  full(ast, node => {
    if (node.type !== 'AssignmentExpression' && node.type !== 'UpdateExpression') return;
    let target = node.left ?? node.argument;
    while (target?.type === 'MemberExpression') target = target.object;
    const name = id(target);
    if (name) changed.set(name, Math.min(changed.get(name) ?? Infinity, node.start));
  });
  const stable = (node, until) => id(node) && (changed.get(id(node)) ?? Infinity) > until;
  const hits = [];
  const selected = new Set(captures);
  ancestor(ast, {
    CallExpression(node, _state, parents) {
      if (!selected.has(node)) return;
      const fields = node.arguments[1].properties;
      const find = name => [...fields].reverse().find(p => p.type === 'Property' && (p.computed ? evaluator.string(p.key) : p.key.name ?? p.key.value) === name)?.value?.callee?.object;
      const wanted = [find('card_number'), find('card_expiry'), find('card_cvc')].map(id);
      if (wanted.some(x => !x) || ['card_number', 'card_expiry', 'card_cvc'].some(name => !stable(find(name), node.start))) return;
      const funcs = parents.filter(n => ['FunctionExpression', 'ArrowFunctionExpression'].includes(n.type));
      for (let innerIndex = funcs.length - 1; innerIndex >= 0; innerIndex--) {
        const inner = funcs[innerIndex];
        if (!['iNumber', 'iExpiry', 'iCvc'].every((name, i) => id(result(inner, name)) === wanted[i])) continue;
        const innerThen = parents.find(n => functionArg(n) === inner);
        const previousThen = innerThen?.callee.object;
        const mapCallback = functionArg(previousThen);
        const waitFields = mapCallback?.body;
        if (property(waitFields?.callee) !== 'waitElements' || mapCallback.params.length !== 1 ||
            !id(mapCallback.params[0]) || id(waitFields.callee.object) !== id(mapCallback.params[0])) continue;
        const selectorsMap = mapFor(waitFields.arguments[0]);
        if (!['iNumber', 'iExpiry', 'iCvc'].every(name => typeof mapValue(selectorsMap, name) === 'string')) continue;
        const writer = previousThen.callee.object;
        if (writer?.type !== 'CallExpression' || property(writer.callee) !== 'writeHTML') continue;
        for (let outerIndex = innerIndex - 1; outerIndex >= 0; outerIndex--) {
          const outer = funcs[outerIndex], iframe = id(result(outer, 'iframe'));
          if (!iframe || !stable(result(outer, 'iframe'), node.start)) continue;
          const then = parents.find(n => functionArg(n) === outer);
          const wait = then?.callee.object;
          if (property(wait?.callee) !== 'waitElements') continue;
          if (!stable(wait.arguments[0], node.start) || !stable(waitFields.arguments[0], node.start)) continue;
          const selectors = mapFor(wait.arguments[0]);
          if (!/iframe.*(?:js\\.stripe\\.com|stripe)/i.test(mapValue(selectors, 'iframe') ?? '')) continue;
          const wrappers = new Set(), documents = new Set();
          ancestor(outer.body, { CallExpression(child, _state, path) {
            if (child.type !== 'CallExpression') return;
            if (property(child.callee) === 'replaceBy' && id(child.callee.object) === iframe) {
              const decl = [...path].reverse().find(n => n.type === 'VariableDeclarator');
              if (decl && stable(decl.id, node.start) && (decl.init === child ||
                  (decl.init?.type === 'CallExpression' && property(decl.init.callee) === 'addStyles' && decl.init.callee.object === child))) wrappers.add(id(decl.id));
            }

          } });
          full(outer.body, child => {
            if (child.type !== 'VariableDeclarator' || child.init?.type !== 'NewExpression' || !stable(child.id, node.start)) return;
            const arg = child.init.arguments[0];
            if (arg?.type === 'CallExpression' && property(arg.callee) === 'document' && wrappers.has(id(arg.callee.object))) documents.add(id(child.id));
          });
          if (documents.has(id(writer.callee.object))) { hits.push(node); return; }
        }
      }
    }
  });
  return hits;
}
