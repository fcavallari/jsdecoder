// A bounded, flow-insensitive trace from WebRTC data-channel messages to code execution.
// Binding keys distinguish minified names reused in separate functions.
import { full } from 'acorn-walk';
import { bindingKeys } from './scope.js';

export function collectRtcExecution(ast, evaluator, helpers, sinkOf) {
  const { property, isNew } = helpers;
  const nodes = [];
  full(ast, (node) => nodes.push(node));
  if (!nodes.some((node) => isNew(node, 'RTCPeerConnection'))) return [];
  const key = bindingKeys(ast);
  const id = (node) => node?.type === 'Identifier' ? key(node) : undefined;
  const peers = new Set(), channels = new Set(), events = new Set(), tainted = new Set();
  const add = (set, value) => { if (!value || set.has(value)) return false; set.add(value); return true; };
  const peer = (node) => isNew(node, 'RTCPeerConnection') || peers.has(id(node));
  const channel = (node) => channels.has(id(node)) || (node?.type === 'CallExpression' &&
    property(node.callee) === 'createDataChannel' && peer(node.callee.object));
  const fn = (node) => ['FunctionExpression', 'ArrowFunctionExpression', 'FunctionDeclaration'].includes(node?.type)
    ? node : evaluator.functionNode(node);

  // Restrict propagation through calls to data transformations and containers. An arbitrary call
  // receiving remote data does not necessarily return that data.
  const transforms = new Set(['join', 'slice', 'substring', 'substr', 'concat', 'toString', 'decode', 'stream', 'pipeThrough', 'text', 'arrayBuffer']);
  function carries(node, depth = 0) {
    if (!node || depth > 80) return false;
    if (node.type === 'Identifier') return tainted.has(id(node));
    if (node.type === 'MemberExpression') {
      if (property(node) === 'data' && events.has(id(node.object))) return true;
      return carries(node.object, depth + 1);
    }
    if (node.type === 'CallExpression') {
      const method = property(node.callee);
      return transforms.has(method) && (carries(node.callee.object, depth + 1) || node.arguments.some((arg) => carries(arg, depth + 1)));
    }
    if (node.type === 'NewExpression') {
      const constructor = node.callee.type === 'Identifier' ? node.callee.name : property(node.callee);
      return ['Blob', 'Response', 'TextDecoder', 'Uint8Array', 'ArrayBuffer'].includes(constructor) &&
        node.arguments.some((arg) => carries(arg, depth + 1));
    }
    if (['FunctionExpression', 'ArrowFunctionExpression', 'FunctionDeclaration'].includes(node.type)) return false;
    return Object.entries(node).some(([field, child]) => !['type', 'loc', 'start', 'end', 'range'].includes(field) &&
      (Array.isArray(child) ? child.some((item) => item?.type && carries(item, depth + 1)) : child?.type && carries(child, depth + 1)));
  }

  // Iterate because the message handler, buffer consumer and execution helper may appear in any order.
  for (let pass = 0; pass < 24; pass++) {
    let changed = false;
    for (const node of nodes) {
      if (node.type === 'VariableDeclarator' && node.init) {
        if (peer(node.init)) changed = add(peers, id(node.id)) || changed;
        if (channel(node.init)) changed = add(channels, id(node.id)) || changed;
        if (carries(node.init)) changed = add(tainted, id(node.id)) || changed;
      }
      if (node.type === 'AssignmentExpression') {
        if (channel(node.right)) changed = add(channels, id(node.left)) || changed;
        if (peer(node.right)) changed = add(peers, id(node.left)) || changed;
        if (carries(node.right)) changed = add(tainted, id(node.left)) || changed;
        if (property(node.left) === 'onmessage' && channel(node.left.object)) changed = add(events, id(fn(node.right)?.params[0])) || changed;
      }
      if (node.type !== 'CallExpression') continue;
      const method = property(node.callee);
      if (method === 'addEventListener' && channel(node.callee.object) && evaluator.string(node.arguments[0]) === 'message') {
        changed = add(events, id(fn(node.arguments[1])?.params[0])) || changed;
      }
      if (['push', 'unshift'].includes(method) && node.arguments.some((arg) => carries(arg))) changed = add(tainted, id(node.callee.object)) || changed;
      if (method === 'then' && carries(node.callee.object)) changed = add(tainted, id(fn(node.arguments[0])?.params[0])) || changed;
      const target = fn(node.callee);
      if (target) node.arguments.forEach((argument, index) => {
        if (carries(argument)) changed = add(tainted, id(target.params[index])) || changed;
      });
    }
    if (!changed) break;
  }
  return nodes.filter((node) => {
    const sink = sinkOf(node);
    if (!sink) return false;
    const argument = sink.via === 'Function' ? node.arguments.at(-1) : node.arguments[0];
    return carries(argument);
  });
}
