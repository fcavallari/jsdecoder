import { fullAncestor } from 'acorn-walk';
import { isPrimitive, UNKNOWN } from './fold.js';
import { patternIdentifiers } from './scope.js';
import { collectArgumentArrays } from './network-arguments.js';

const FETCH = { kind: 'fetch' };
const BEACON = { kind: 'sendBeacon' };
const GLOBAL = Symbol('browser global');
const NAVIGATOR = Symbol('browser navigator');
const WRAPPERS = new Set(['call', 'apply', 'bind']);
const MAX_ALIAS_DEPTH = 16;
const MAX_BOUND_ARGS = 256;

const isBlock = (node) => node.type === 'Program' || node.type === 'BlockStatement';
const isImmediateFunction = (node) =>
  node.type === 'ArrowFunctionExpression' || (node.type === 'FunctionExpression' && !node.id && !node.generator);
const keyOfProperty = ({ key, computed }, evaluator) =>
  computed ? evaluator.string(key) : key.name ?? key.value;

function orderedWriteBlock(ancestors) {
  for (let index = ancestors.length - 2; index >= 0; index--) {
    const parent = ancestors[index];
    const child = ancestors[index + 1];
    if (isBlock(parent)) return parent;
    if (parent.type === 'AssignmentExpression' && parent.right === child && ['&&=', '||=', '??='].includes(parent.operator)) break;
    if (!['VariableDeclaration', 'VariableDeclarator', 'ExpressionStatement', 'SequenceExpression',
      'AssignmentExpression', 'UnaryExpression'].includes(parent.type)) break;
  }
  return undefined;
}

function knownPrefix(args) {
  const spread = args.findIndex((arg) => arg?.type === 'SpreadElement');
  return spread < 0 ? args : args.slice(0, spread);
}
const hasSpread = ({ arguments: args }) => args.some((arg) => arg.type === 'SpreadElement');

/** Resolve only native invocations whose function and receiver can be traced. */
export function collectNetworkCalls(ast, evaluator, { property, expandLiteralSpreads }, bindingOf) {
  const keyOf = (node) => node?.type === 'Identifier' ? bindingOf(node) : undefined;
  const sites = new WeakMap();
  const localWrites = new Map();
  const parameters = new Map();
  const localFunctions = new Set();
  const memberWrites = [];
  const possibleArgumentEscapes = [];
  const immediateCalls = new WeakMap();
  const immediateArguments = new WeakSet();
  const calls = [];
  const constructors = [];
  const requests = new WeakMap();
  const optionsReads = new WeakSet();
  const slotWrites = new Map();
  const wrapperWrites = new Map();
  const prototypeWrites = new Map();
  const blockIndexes = new WeakMap();
  let hasArrays = false;
  let tracksArrayArguments = false;
  let arrayAt = (node) => node?.type === 'ArrayExpression' ? node : undefined;
  const expandArguments = (args) => expandLiteralSpreads(args, (spread) => arrayAt(spread.argument, spread));
  const remember = (map, key, item) => {
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(item);
  };

  fullAncestor(ast, (node, _state, ancestors) => {
    if (node.type === 'ArrayExpression') hasArrays = true;
    if (node.type === 'Identifier' || node.type === 'MemberExpression') sites.set(node, ancestors.findLast(isBlock));
    if (node.type === 'FunctionDeclaration' && node.id) localFunctions.add(keyOf(node.id));
    if (node.type === 'CallExpression') {
      calls.push(node);
      const target = node.callee;
      if (isImmediateFunction(target)) {
        if (!target.async) immediateCalls.set(target, node);
        const args = knownPrefix(expandLiteralSpreads(node.arguments));
        target.params.forEach((param, index) => {
          if (param.type === 'Identifier') {
            const value = args[index];
            parameters.set(keyOf(param), { value, block: target.body });
            if (value) immediateArguments.add(value);
          }
        });
      }
    }
    if (node.type === 'VariableDeclarator' && node.init) {
      const block = orderedWriteBlock(ancestors);
      if (node.id.type === 'ObjectPattern') {
        for (const entry of node.id.properties) {
          if (entry.type === 'Property' && entry.value.type === 'Identifier') {
            remember(localWrites, keyOf(entry.value), {
              end: node.end, block, value: node.init, member: keyOfProperty(entry, evaluator), declaration: true,
            });
          } else {
            for (const id of patternIdentifiers(entry.value ?? entry.argument)) {
              remember(localWrites, keyOf(id), { end: node.end, block });
            }
          }
        }
      } else {
        for (const id of patternIdentifiers(node.id)) {
          remember(localWrites, keyOf(id), {
            end: node.end, block, value: node.id === id ? node.init : undefined, initial: true,
          });
        }
      }
    }
    const target = node.type === 'AssignmentExpression' ? node.left
      : node.type === 'UpdateExpression' || (node.type === 'UnaryExpression' && node.operator === 'delete') ? node.argument
        : (node.type === 'ForInStatement' || node.type === 'ForOfStatement') ? node.left : undefined;
    if (node.type === 'ReturnStatement') possibleArgumentEscapes.push(node.argument);
    if (node.type === 'NewExpression') {
      if (evaluator.isRequestConstructor(node.callee)) constructors.push(node);
      for (const argument of node.arguments) possibleArgumentEscapes.push(argument);
    }
    if (!target) return;
    const write = {
      end: node.end, block: orderedWriteBlock(ancestors),
      value: node.operator === '=' && ['Identifier', 'MemberExpression'].includes(target.type) ? node.right : undefined,
    };
    if (target.type === 'MemberExpression') {
      possibleArgumentEscapes.push(target.object, write.value);
      const method = property(target);
      if (method === 'fetch' || method === 'sendBeacon' || WRAPPERS.has(method)) {
        memberWrites.push({ ...write, method, receiver: target.object });
      }
    } else {
      const pattern = target.type === 'VariableDeclaration' ? target.declarations[0]?.id : target;
      for (const id of patternIdentifiers(pattern)) {
        if (!bindingOf.isBound(id) && id.name === 'fetch') remember(slotWrites, FETCH, write);
        else remember(localWrites, keyOf(id), write);
      }
    }
  });

  // A known ordered write takes effect after its right-hand expression has been read.
  const blockWrites = (writes, block) => {
    if (!writes || !block) return undefined;
    if (!blockIndexes.has(writes)) {
      const blocks = new Map();
      for (const write of writes) if (write.block) remember(blocks, write.block, write);
      for (const list of blocks.values()) list.sort((a, b) => a.end - b.end);
      blockIndexes.set(writes, blocks);
    }
    return blockIndexes.get(writes).get(block);
  };
  const lastWrite = (writes, node, complete = false) => {
    if (!writes) return undefined;
    const block = sites.get(node);
    const list = blockWrites(writes, block);
    if (!list || (complete && list.length !== writes.length)) return undefined;
    let low = 0, high = list.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (list[middle].end <= node.start) low = middle + 1;
      else high = middle;
    }
    return list[low - 1];
  };
  const stableParameter = (key) => parameters.has(key) && !localWrites.has(key) && !localFunctions.has(key);
  const localValue = (node) => {
    const key = keyOf(node);
    const writes = localWrites.get(key);
    const parameter = parameters.get(key);
    if (parameter && !localFunctions.has(key)) {
      if (!writes) return parameter;
      if (sites.get(node) === parameter.block && blockWrites(writes, parameter.block)?.length === writes.length) {
        return lastWrite(writes, node) ?? parameter;
      }
      return undefined;
    }
    if (parameter) return undefined;
    if (writes?.length === 1 && writes[0].declaration) {
      const declaration = writes[0];
      const { member, block, end } = declaration;
      const knownInAnotherBlock = sites.get(node) !== block && ['fetch', 'navigator'].includes(member) &&
        evaluator.isBrowserGlobal(node, member);
      return member !== undefined && (node.start >= end || knownInAnotherBlock) ? declaration : undefined;
    }
    if (writes?.length > 1) return lastWrite(writes, node, true);
    const value = evaluator.definitionAt(node);
    return value ? { value } : undefined;
  };
  const realmOf = (node, depth = 0) => {
    if (!node || depth >= MAX_ALIAS_DEPTH) return undefined;
    if (node.type === 'ChainExpression') return realmOf(node.expression, depth + 1);
    if (node.type === 'Identifier' && bindingOf.isBound(node)) {
      const local = localValue(node);
      if (local?.member === 'navigator' && realmOf(local.value, depth + 1) === GLOBAL) return NAVIGATOR;
      return local?.member === undefined ? realmOf(local?.value, depth + 1) : undefined;
    }
    if (evaluator.isGlobalObject(node)) return GLOBAL;
    if (node.type === 'MemberExpression') {
      return property(node) === 'navigator' && realmOf(node.object, depth + 1) === GLOBAL ? NAVIGATOR : undefined;
    }
    if (node.type === 'Identifier' && node.name === 'navigator' && !bindingOf.isBound(node)) return NAVIGATOR;
    return undefined;
  };
  for (const write of memberWrites) {
    if (write.method === 'fetch' && realmOf(write.receiver) === GLOBAL) remember(slotWrites, FETCH, write);
    if (write.method === 'sendBeacon' && realmOf(write.receiver) === NAVIGATOR) remember(slotWrites, BEACON, write);
  }

  const slotValue = (intrinsic, read, depth, ignoreWrapperWrites) => {
    const write = lastWrite(slotWrites.get(intrinsic), read);
    return write ? callable(write.value, depth + 1, ignoreWrapperWrites) : intrinsic;
  };
  const wrapperAvailable = (target, method, read) =>
    !lastWrite(prototypeWrites.get(method), read) && !lastWrite(wrapperWrites.get(target)?.get(method), read);

  function callable(node, depth = 0, ignoreWrapperWrites = false) {
    if (!node || depth >= MAX_ALIAS_DEPTH) return undefined;
    if (node.type === 'ChainExpression') return callable(node.expression, depth + 1, ignoreWrapperWrites);
    if (node.type === 'SequenceExpression') return callable(node.expressions.at(-1), depth + 1, ignoreWrapperWrites);
    if (node.type === 'ConditionalExpression') {
      const test = evaluator.value(node.test);
      return test === UNKNOWN ? undefined : callable(test ? node.consequent : node.alternate, depth + 1, ignoreWrapperWrites);
    }
    if (node.type === 'LogicalExpression') {
      const left = callable(node.left, depth + 1, ignoreWrapperWrites);
      const value = left ?? evaluator.value(node.left);
      if (!left && !isPrimitive(value)) return undefined;
      const usesRight = node.operator === '??' ? value == null : node.operator === '&&' ? Boolean(value) : !value;
      return usesRight ? callable(node.right, depth + 1, ignoreWrapperWrites) : left;
    }
    if (node.type === 'Identifier') {
      if (node.name === 'fetch' && !bindingOf.isBound(node)) return slotValue(FETCH, node, depth, ignoreWrapperWrites);
      const local = localValue(node);
      if (!local?.value) return undefined;
      if (local.member === 'fetch' && realmOf(local.value) === GLOBAL) return slotValue(FETCH, local.value, depth, ignoreWrapperWrites);
      if (local.member === 'sendBeacon' && realmOf(local.value) === NAVIGATOR) return slotValue(BEACON, local.value, depth, ignoreWrapperWrites);
      return local.member === undefined ? callable(local.value, depth + 1, ignoreWrapperWrites) : undefined;
    }
    if (node.type === 'MemberExpression') {
      const method = property(node);
      if (method === 'fetch' && realmOf(node.object) === GLOBAL) return slotValue(FETCH, node, depth, ignoreWrapperWrites);
      if (method === 'sendBeacon' && realmOf(node.object) === NAVIGATOR) return slotValue(BEACON, node, depth, ignoreWrapperWrites);
    }
    if (node.type !== 'CallExpression' || property(node.callee) !== 'bind') return undefined;
    const target = callable(node.callee.object, depth + 1, ignoreWrapperWrites);
    if (!target || (!ignoreWrapperWrites && !wrapperAvailable(target.identity ?? target, 'bind', node.callee))) return undefined;
    const expanded = expandArguments(node.arguments);
    const receiver = expanded[0];
    // An opaque spread can fill the receiver position and also prepend arguments.
    const args = receiver?.type === 'SpreadElement' ? expanded : expanded.slice(1);
    return {
      kind: target.kind, identity: node,
      receiver: target.identity ? target.receiver : receiver,
      args: [...(target.args ?? []), ...args].slice(0, MAX_BOUND_ARGS),
    };
  }

  for (const write of memberWrites) {
    if (!WRAPPERS.has(write.method)) continue;
    const { receiver, method } = write;
    if (property(receiver) === 'prototype' && evaluator.isBrowserGlobal(receiver.object, 'Function')) {
      remember(prototypeWrites, method, write);
    } else {
      const target = callable(receiver, 0, true);
      if (!target) continue;
      const identity = target.identity ?? target;
      if (!wrapperWrites.has(identity)) wrapperWrites.set(identity, new Map());
      remember(wrapperWrites.get(identity), method, write);
    }
  }

  if (hasArrays) {
    // A verified native apply reads the argument array without passing the array itself to its target.
    const applyReads = new WeakSet();
    tracksArrayArguments = constructors.some(hasSpread);
    for (const call of calls) {
      const method = property(call.callee);
      if (method !== 'apply' && !hasSpread(call)) continue;
      const wrapped = WRAPPERS.has(method);
      const target = callable(wrapped ? call.callee.object : call.callee);
      if (!target || (wrapped && !wrapperAvailable(target.identity ?? target, method, call.callee))) continue;
      tracksArrayArguments = true;
      if (method === 'apply') {
        const array = knownPrefix(expandLiteralSpreads(call.arguments))[1];
        if (array) applyReads.add(array);
      }
    }
    if (tracksArrayArguments) arrayAt = collectArgumentArrays(ast, {
      definition: (node) => {
        const local = localValue(node);
        return local?.member === undefined ? local?.value : undefined;
      },
      initialValues: function* (node) {
        const key = keyOf(node);
        yield parameters.get(key)?.value;
        for (const write of localWrites.get(key) ?? []) if (write.initial && write.value) yield write.value;
      },
      applyReads, immediateCalls, immediateArguments,
      isArrayIterator: (node) => node.computed && property(node.object) === 'prototype' &&
        evaluator.isBrowserGlobal(node.object.object, 'Array') && property(node.property) === 'iterator' &&
        evaluator.isBrowserGlobal(node.property.object, 'Symbol'),
    });
  }

  for (const node of constructors) {
    const args = expandArguments(node.arguments).slice(0, 2);
    const prefix = knownPrefix(args);
    requests.set(node, { args: prefix, opaqueOptions: prefix.length !== args.length });
    if (prefix[1]) optionsReads.add(prefix[1]);
  }

  const invocations = new WeakMap();
  for (const call of calls) {
    const method = property(call.callee);
    const wrapped = method === 'call' || method === 'apply';
    const target = callable(wrapped ? call.callee.object : call.callee);
    if (!target || (wrapped && !wrapperAvailable(target.identity ?? target, method, call.callee))) continue;
    let args = expandArguments(call.arguments);
    let receiver = call.callee.object;
    if (wrapped && args[0]?.type !== 'SpreadElement') [receiver, ...args] = args;
    else if (wrapped) receiver = undefined;
    if (target.identity) receiver = target.receiver;
    if (target.kind === 'sendBeacon' && realmOf(receiver) !== NAVIGATOR) continue;
    invocations.set(call, { kind: target.kind, args, boundArgs: target.args ?? [], applied: method === 'apply' });
  }

  const mutableParameters = new Set();
  const markParameterEscape = (node, depth = 0) => {
    if (!node || depth >= MAX_ALIAS_DEPTH) return;
    if (node.type === 'Identifier') {
      const key = keyOf(node);
      if (parameters.has(key)) mutableParameters.add(key);
      markParameterEscape(localValue(node)?.value, depth + 1);
    } else if (node.type === 'MemberExpression' || node.type === 'ChainExpression' || node.type === 'SpreadElement') {
      markParameterEscape(node.object ?? node.expression ?? node.argument, depth + 1);
    }
  };
  if (parameters.size) {
    for (const node of possibleArgumentEscapes) markParameterEscape(node);
    for (const call of calls) {
      if (invocations.has(call) || isImmediateFunction(call.callee)) continue;
      if (property(call.callee) === 'bind' && callable(call)) continue;
      for (const argument of call.arguments) markParameterEscape(argument);
    }
  }
  const argumentValue = (node, depth = 0) => {
    const binding = keyOf(node);
    return depth < MAX_ALIAS_DEPTH && stableParameter(binding) && !mutableParameters.has(binding)
      ? argumentValue(parameters.get(binding).value, depth + 1) : node;
  };
  const arrayPrefixes = new WeakMap();
  const argumentElement = (node) => {
    if (!tracksArrayArguments || node.type !== 'MemberExpression' || !node.computed) return undefined;
    const array = arrayAt(node.object, node);
    if (!array) return undefined;
    const value = evaluator.value(node.property);
    if (typeof value !== 'number' && typeof value !== 'string') return undefined;
    const key = String(value);
    if (!/^(0|[1-9]\d*)$/.test(key) || Number(key) >= MAX_BOUND_ARGS) return undefined;
    if (!arrayPrefixes.has(array)) arrayPrefixes.set(array, knownPrefix(expandArguments(array.elements)));
    return arrayPrefixes.get(array)[Number(key)];
  };
  for (const call of calls) {
    const invocation = invocations.get(call);
    if (!invocation) continue;
    const { kind, boundArgs, applied } = invocation;
    let { args } = invocation;
    let opaqueApply = false;
    if (applied) {
      const source = args[0];
      const array = arrayAt(source, call);
      if (array) args = expandArguments(array.elements);
      else {
        opaqueApply = Boolean(source) && evaluator.value(source) != null;
        args = [];
      }
    }
    const supplied = [...boundArgs, ...args].slice(0, 2);
    const effectiveArgs = knownPrefix(supplied).map((arg) => argumentValue(arg));
    const opaqueOptions = effectiveArgs.length < 2 && (opaqueApply || effectiveArgs.length !== supplied.length);
    invocations.set(call, { kind, args: effectiveArgs, opaqueOptions });
    if (kind === 'fetch' && effectiveArgs[1]) optionsReads.add(effectiveArgs[1]);
  }
  return { invocations, optionsReads, requests, argumentElement };
}
