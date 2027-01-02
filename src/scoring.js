// Contextual scoring preserves findings. A metrics pattern is evidence for review, not provider trust.
import { fullAncestor, ancestor } from 'acorn-walk';
import { parseProgram } from './parse.js';
import { bindingKeys } from './scope.js';
import { RULES } from './rules.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const GENERIC = new Set(['opaque-code', 'obfuscation', 'network-request', 'sensitive-browser-data', 'script-injection']);
const ALLOWED_LIMITS = new Set(['opaque_code', 'limited_confidence', 'unresolved_dom_script', 'external_scripts_not_analyzed']);
const SECRET = /(?:creditcard|card[_-]?(?:number|num|holder|expiry|expiration|cvc|cvv|csc)|cc[_-]?(?:number|num|cvc|cvv|csc)|cvv|cvc|security[_-]?code|password|authorization|access[_-]?token|auth[_-]?token)/i;
const DANGEROUS_CALLS = new Set(['eval', 'Function', 'WebSocket', 'RTCPeerConnection', 'XMLHttpRequest', 'Worker', 'SharedWorker', 'sendBeacon']);
const GLOBALS = new Set(['window', 'globalThis', 'self', 'top', 'parent', 'frames']);
const key = node => node?.type === 'Identifier' ? node.name : node?.type === 'Literal' ? node.value : undefined;
const member = node => node?.type === 'MemberExpression'
  ? node.computed ? node.property.type === 'Literal' ? node.property.value : undefined : key(node.property) : undefined;
const ownCall = node => node?.type === 'CallExpression' && node.callee.type === 'MemberExpression' && node.callee.object.type === 'ThisExpression' ? member(node.callee) : undefined;
const property = (node, name) => node?.type === 'ObjectExpression'
  ? node.properties.find(prop => prop.type === 'Property' && !prop.computed && key(prop.key) === name)?.value : undefined;

function ownNodes(fn) {
  const out = [], pending = [fn.body];
  while (pending.length) {
    const node = pending.pop();
    if (!node?.type || /^(?:Function|ArrowFunction|Class)/.test(node.type)) continue;
    out.push(node);
    for (const [field, value] of Object.entries(node)) {
      if (['loc', 'start', 'end', 'range'].includes(field)) continue;
      if (Array.isArray(value)) { for (const child of value) if (child?.type) pending.push(child); }
      else if (value?.type) pending.push(value);
    }
  }
  return out;
}

function httpsBase(text) {
  if (typeof text !== 'string' || text !== text.trim() || !/^https:\/\/[^/?#]+\//.test(text)) return false;
  try { const url = new URL(text); return url.protocol === 'https:' && !url.username && !url.password; } catch { return false; }
}

function prefix(node) {
  while (node?.type === 'BinaryExpression' && node.operator === '+') node = node.left;
  return node?.type === 'Literal' ? node.value : undefined;
}

/** Recognize a class-local pipeline: metadata envelope -> JSON POST -> literal HTTPS endpoint base. */
function metricsPipeline(code) {
  const ast = parseProgram(code, false), bindings = bindingKeys(ast);
  const all = [], classes = [], owners = new Map(), parentsOf = new Map();
  ancestor(ast, {
    ClassBody(node) { classes.push(node); },
    CallExpression(node, _state, parents) { owners.set(node, [...parents].reverse().find(parent => parent.type === 'ClassBody')); },
  });
  fullAncestor(ast, (node, _state, parents) => { all.push(node); parentsOf.set(node, parents.at(-2)); });
  const recognizedRequests = new Set(), postCalls = new Set(), postNames = new Set(), methodNames = new Set(), endpoints = new Set();
  const methodsByClass = new Map();
  let pipelines = 0;
  for (const body of classes) {
    const methods = new Map();
    const seen = new Set();
    let ambiguous = false;
    for (const method of body.body) {
      const name = key(method.key);
      if (typeof name !== 'string' || seen.has(name) || method.type !== 'MethodDefinition' ||
          (method.computed && method.key.type !== 'Literal')) { ambiguous = true; break; }
      seen.add(name);
      if (method.kind === 'constructor') continue;
      if (method.kind !== 'method' || method.static || method.value.async || method.value.generator) { ambiguous = true; break; }
      methods.set(name, method.value);
    }
    if (ambiguous) continue;
    methodsByClass.set(body, methods);
    const builders = new Set(), bases = new Map(), posts = new Map();
    for (const [name, fn] of methods) {
      const nodes = ownNodes(fn), returns = nodes.filter(node => node.type === 'ReturnStatement');
      if (returns.length === 1) {
        const value = returns[0].argument;
        if (value?.type === 'ObjectExpression' && value.properties.every(prop => prop.type === 'Property' && !prop.computed && !prop.method && prop.kind === 'init') &&
            new Set(value.properties.map(prop => key(prop.key))).size === value.properties.length && property(value, 'value') && property(value, 'message') &&
            property(value, 'platform')?.type === 'ObjectExpression' && property(value, 'details')?.type === 'ObjectExpression') builders.add(name);
        if (fn.body.body.length === 1 && value?.type === 'Literal' && httpsBase(value.value)) bases.set(name, value.value);
      }
      for (const call of nodes) {
        if (call.type !== 'CallExpression' || call.callee.type !== 'Identifier' || call.callee.name !== 'fetch' || bindings.isBound(call.callee)) continue;
        const options = call.arguments[1], json = property(options, 'body');
        const data = json?.arguments?.[0];
        if (property(options, 'method')?.value !== 'POST' || member(json?.callee) !== 'stringify' ||
            json.callee.object.type !== 'Identifier' || json.callee.object.name !== 'JSON' || bindings.isBound(json.callee.object) ||
            data?.type !== 'Identifier') continue;
        const index = fn.params.findIndex(param => param.type === 'Identifier' && bindings(param) === bindings(data));
        if (index >= 0) {
          const entry = posts.get(name) ?? {index, requests: []};
          if (entry.index === index) { entry.requests.push(call); posts.set(name, entry); }
        }
      }
    }
    for (const call of all) {
      if (call.type !== 'CallExpression' || owners.get(call) !== body) continue;
      const post = posts.get(ownCall(call));
      if (!post || !builders.has(ownCall(call.arguments[post.index]))) continue;
      let address = call.arguments[0];
      while (address?.type === 'BinaryExpression' && address.operator === '+') address = address.left;
      const endpoint = bases.get(ownCall(address));
      if (!endpoint) continue;
      postCalls.add(call);
      postNames.add(ownCall(call));
      for (const request of post.requests) recognizedRequests.add(request);
      for (const name of [ownCall(call), ownCall(call.arguments[post.index]), ownCall(address)]) methodNames.add(name);
      endpoints.add(endpoint);
      pipelines++;
    }
  }
  if (!pipelines) return undefined;
  // A generic metrics wrapper must not make arbitrary form reads look benign. Only resolve value reads
  // from bounded selectors for installments/payment-method metadata, following stable local definitions.
  const definitions = new Map(), mutated = new Set(), memberWrites = new Map();
  for (const node of all) {
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier') {
      const id = bindings(node.id);
      if (definitions.has(id)) mutated.add(id); else definitions.set(id, node.init);
      if (node.init?.type === 'Identifier') mutated.add(bindings(node.init));
    }
    if (node.type === 'AssignmentExpression' || node.type === 'UpdateExpression') {
      let target = node.left ?? node.argument;
      const field = target.type === 'MemberExpression' ? member(target) : undefined;
      const direct = target.type === 'Identifier';
      while (target?.type === 'MemberExpression') target = target.object;
      if (target?.type === 'Identifier') {
        const id = bindings(target);
        if (direct) mutated.add(id);
        else { if (!memberWrites.has(id)) memberWrites.set(id, []); memberWrites.get(id).push(field); }
      }
    }
    if (node.type === 'CallExpression' && node.callee.type === 'MemberExpression' &&
        ['push', 'pop', 'shift', 'unshift', 'splice', 'reverse', 'sort', 'fill'].includes(member(node.callee)) && node.callee.object.type === 'Identifier') mutated.add(bindings(node.callee.object));
  }
  const definition = node => {
    if (node?.type !== 'Identifier' || mutated.has(bindings(node))) return undefined;
    const init = definitions.get(bindings(node)), writes = memberWrites.get(bindings(node));
    // Setting an installment element's value does not rebind that element. Array edits and other
    // property writes can invalidate selector provenance, so they remain ineligible.
    return writes && (init?.type === 'ArrayExpression' || writes.some(field => field !== 'value')) ? undefined : init;
  };
  const metadataName = text => typeof text === 'string' && /installments|payment[_-]?method|checkout[_-]?type/i.test(text) && !SECRET.test(text);
  const safeSelector = (node, depth = 0) => {
    if (!node || depth > 16) return false;
    if (node.type === 'Literal') return metadataName(node.value);
    if (node.type === 'Identifier') return safeSelector(definition(node), depth + 1);
    if (node.type !== 'CallExpression' || member(node.callee) !== 'join' || ![',', ', '].includes(node.arguments[0]?.value)) return false;
    const map = node.callee.object;
    if (map.type !== 'CallExpression' || member(map.callee) !== 'map') return false;
    const fn = map.arguments[0];
    if (!fn || fn.async || fn.generator || fn.params?.length !== 1 || fn.params[0].type !== 'Identifier') return false;
    let expr = fn.body.type === 'BlockStatement' && fn.body.body.length === 1 && fn.body.body[0].type === 'ReturnStatement' ? fn.body.body[0].argument : fn.body;
    const parts = [];
    const flatten = value => { if (value?.type === 'BinaryExpression' && value.operator === '+') { flatten(value.left); flatten(value.right); } else parts.push(value); };
    flatten(expr);
    if (parts.length !== 3 || !/^input\[name=["']$/.test(parts[0]?.value) || !/^["']\]:checked$/.test(parts[2]?.value) ||
        parts[1]?.type !== 'Identifier' || bindings(parts[1]) !== bindings(fn.params[0])) return false;
    let array = map.callee.object;
    for (let step = 0; array?.type === 'Identifier' && step < 16; step++) array = definition(array);
    return array?.type === 'ArrayExpression' && array.elements.length > 0 && array.elements.every(item => item?.type === 'Literal' && metadataName(item.value));
  };
  const safeElement = (node, depth = 0) => {
    if (!node || depth > 16) return false;
    if (node.type === 'ChainExpression') return safeElement(node.expression, depth + 1);
    if (node.type === 'Identifier') return safeElement(definition(node), depth + 1);
    if (node.type === 'Literal') return node.value === null;
    if (node.type === 'ConditionalExpression') return safeElement(node.consequent, depth + 1) && safeElement(node.alternate, depth + 1);
    if (node.type === 'ArrayExpression') return node.elements.length === 1 && node.elements[0]?.type === 'SpreadElement' && safeElement(node.elements[0].argument, depth + 1);
    if (node.type === 'MemberExpression') return node.computed && safeElement(node.object, depth + 1);
    if (node.type !== 'CallExpression') return false;
    if (['querySelector', 'querySelectorAll', 'getElementById'].includes(member(node.callee))) return safeSelector(node.arguments[0]);
    if (['find', 'filter', 'item'].includes(member(node.callee))) return safeElement(node.callee.object, depth + 1);
    const name = ownCall(node), fn = methodsByClass.get(owners.get(node))?.get(name);
    if (!fn) return false;
    const returns = ownNodes(fn).filter(item => item.type === 'ReturnStatement');
    const safe = returns.length > 0 && returns.every(item => safeElement(item.argument, depth + 1));
    if (safe) methodNames.add(name);
    return safe;
  };
  const globalAliases = new Set();
  const globalReceiver = node => node?.type === 'Identifier' &&
    ((!bindings.isBound(node) && GLOBALS.has(node.name)) || globalAliases.has(bindings(node)));
  for (let pass = 0; pass < 16; pass++) {
    let added = false;
    for (const node of all) if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && globalReceiver(node.init) &&
        !globalAliases.has(bindings(node.id))) { globalAliases.add(bindings(node.id)); added = true; }
    if (!added) break;
  }
  const urlBindings = new Set();
  for (const node of all) if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' &&
      node.init?.type === 'NewExpression' && node.init.callee.type === 'Identifier' && node.init.callee.name === 'URL' &&
      !bindings.isBound(node.init.callee)) urlBindings.add(bindings(node.id));
  const rejectingFields = new WeakSet(), rejectingKeys = new WeakSet();
  for (const node of all) {
    if (node.type !== 'MemberExpression' || !['username', 'password'].includes(member(node)) ||
        node.object.type !== 'Identifier' || !urlBindings.has(bindings(node.object))) continue;
    let test = node, parent = parentsOf.get(test);
    while (parent?.type === 'LogicalExpression' && parent.operator === '||') { test = parent; parent = parentsOf.get(test); }
    if (parent?.type !== 'IfStatement' || parent.test !== test) continue;
    const branch = parent.consequent.type === 'BlockStatement' && parent.consequent.body.length === 1
      ? parent.consequent.body[0] : parent.consequent;
    if (branch.type === 'ReturnStatement' && branch.argument?.type === 'Literal' && branch.argument.value === null) {
      rejectingFields.add(node);
      rejectingKeys.add(node.property);
    }
  }
  for (const node of all) {
    if (node.type === 'Identifier' && bindings.isBound(node) && SECRET.test(node.name)) return undefined;
    if (node.type === 'Literal' && typeof node.value === 'string' && SECRET.test(node.value) && !rejectingKeys.has(node)) return undefined;
    if (node.type === 'Property' && SECRET.test(String(key(node.key)))) return undefined;
    if (node.type === 'MemberExpression' && (member(node) === 'cookie' || (SECRET.test(String(member(node))) && !rejectingFields.has(node)))) return undefined;
    if (node.type === 'MemberExpression' && member(node) === 'value' && !safeElement(node.object)) return undefined;
    if (node.type === 'AssignmentExpression' && node.left.type === 'MemberExpression') {
      if (node.left.object.type === 'ThisExpression' && node.left.computed && member(node.left) === undefined) return undefined;
      if (/^on(?:keydown|keypress|keyup|beforeinput|input)$/.test(member(node.left))) return undefined;
      if (['fetch', 'stringify', 'JSON'].includes(member(node.left))) return undefined;
      if (member(node.left) === 'src' && !httpsBase(prefix(node.right))) return undefined;
    }
    if (!['CallExpression', 'NewExpression'].includes(node.type)) continue;
    if (node.callee.type === 'MemberExpression' && node.callee.computed && node.callee.property.type !== 'Literal' &&
        (globalReceiver(node.callee.object) || node.callee.object.type === 'ThisExpression')) return undefined;
    const callee = node.callee.type === 'Identifier' ? node.callee.name : member(node.callee);
    if (DANGEROUS_CALLS.has(callee) || (callee === 'constructor' && node.callee.type === 'MemberExpression')) return undefined;
    if (callee === 'fetch' && !recognizedRequests.has(node)) return undefined;
    if (postNames.has(callee) && !postCalls.has(node)) return undefined;
    if (callee === 'addEventListener' && /^(?:keydown|keypress|keyup|beforeinput|input)$/.test(node.arguments[0]?.value)) return undefined;
    if (callee === 'getItem') {
      const name = node.arguments[0]?.value;
      if (typeof name !== 'string' || SECRET.test(name) || /^(?:token|secret|credential)$/i.test(name)) return undefined;
    }
  }
  // Field provenance can discover helper methods while checking value reads. Check overrides after
  // collecting all such helpers, including assignments textually before a later read.
  for (const node of all) {
    if (node.type === 'AssignmentExpression' && node.left.type === 'MemberExpression' && methodNames.has(member(node.left))) return undefined;
    if (node.type === 'CallExpression' && member(node.callee) === 'defineProperty' && methodNames.has(node.arguments[1]?.value)) return undefined;
  }
  return {pipelines, endpointBases: [...endpoints]};
}

function riskOf(findings, score, parsed) {
  const worst = SEVERITIES.find(severity => findings.some(item => item.severity === severity));
  return worst === 'critical' ? 'critical' : worst === 'high' || score >= 60 ? 'high'
    : worst === 'medium' || score >= 30 ? 'medium' : score > 0 ? 'low' : parsed ? 'none' : 'unknown';
}

export function scoreReport(report, parsed, context) {
  for (const finding of report.findings) if (finding.originalSeverity) {
    finding.severity = finding.originalSeverity;
    delete finding.originalSeverity;
  }
  delete report.scoring;
  const basePoints = report.findings.reduce((sum, finding) => sum + RULES[finding.id].points, 0);
  const baseScore = Math.min(100, basePoints), baseRisk = riskOf(report.findings, baseScore, parsed);
  let evidence;
  if (context?.code && parsed && report.input.scripts === 1 && !report.deobfuscated.layers.length &&
      report.findings.every(finding => GENERIC.has(finding.id)) &&
      report.findings.some(finding => finding.id === 'network-request') &&
      report.coverage.reasons.every(reason => ALLOWED_LIMITS.has(reason))) {
    try { evidence = metricsPipeline(context.code); } catch { /* Preserve ordinary scoring on uncertainty. */ }
  }
  if (evidence) report.scoring = {
    profile: 'telemetry-review', baseScore, baseRisk,
    reason: 'A JSON metrics pipeline was recognized. Generic script loading is rated medium and opacity adds no risk points. Findings and analysis limits remain; provider authenticity is not established.',
    evidence,
  };
  report.scoreBreakdown = report.findings.map(finding => {
    const base = RULES[finding.id].points;
    if (evidence && finding.id === 'script-injection' && finding.severity === 'high') {
      finding.originalSeverity = finding.severity;
      finding.severity = 'medium';
    }
    return evidence && finding.id === 'opaque-code'
      ? {id: finding.id, points: 0, basePoints: base, reason: 'Opacity is retained as an analysis-confidence limitation for this metrics pattern.'}
      : {id: finding.id, points: base};
  });
  report.score = Math.min(100, report.scoreBreakdown.reduce((sum, item) => sum + item.points, 0));
  report.risk = riskOf(report.findings, report.score, parsed);
}
