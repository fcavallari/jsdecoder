// Opt-in dynamic analysis. The sample is run by QuickJS, a JavaScript interpreter compiled to WebAssembly,
// inside a pretend browser (guest.js). The guest has its own heap and no bindings to this process or page:
// the two functions it can call take strings and return strings. What it records is treated as data and
// given to the static analyzer; nothing the guest produces is ever evaluated on the host.
//
// The interpreter polls its deadline only between interpreted steps, so one long native operation can
// overrun it. Callers who need a hard bound run this in a worker they can terminate (the CLI and the
// page both do).
import { parse } from 'acorn';
import { ancestor } from 'acorn-walk';
import { newQuickJSWASMModuleFromVariant } from 'quickjs-emscripten-core';
import variant from '#quickjs-variant';
import { analyze } from './analyze.js';
import { extractScripts } from './html.js';
import { storedScripts, unescapeStored } from './unwrap.js';
import { readPhp, startsLikePhp, phpScripts } from './php.js';
import { validateSource, checkReferrer, checkVariables, DEFAULT_REFERRER } from './validate.js';
import { GUEST_ENVIRONMENT } from './guest.js';
import { stackGauge } from './stack-depth.js';

const DEFAULTS = { timeoutMs: 2000, memoryBytes: 64 * 1024 * 1024, stackBytes: 160 * 1024 };
// QuickJS's own limit counts about eight bytes per allocation in this build, so it bounds the number of
// objects rather than their size. The real bound is on the growth of the WebAssembly memory, see below.
const ALLOCATION_LIMIT = 48 * 1024 * 1024;
const MAX_EVENTS = 500;
const MAX_FIELD = 64 * 1024;
const MAX_RECORDED = 2 * 1024 * 1024;
const MAX_INSTRUMENTED = 8 * 1024 * 1024;
const DRAIN_ROUNDS = 30;
const UNRECORDED = 'an action was taken that could not be recorded';
const OUT_OF_STACK = 'the sample ran out of stack, or came close, and an action taken then may not have been recorded';
const FUNCTIONS = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);
const FIELDS = ['url', 'method', 'body', 'code', 'html'];
const KINDS = new Set(['eval', 'Function', 'timer', 'fetch', 'xhr', 'beacon', 'websocket', 'websocket-send', 'worker',
  'image', 'script', 'frame', 'markup', 'document.write', 'redirect', 'clipboard-write']);

/**
 * Rewrites mentions of eval so the guest can record what is evaluated without changing what it means.
 * A direct call keeps its callee, so it still sees local variables: eval(x) becomes eval(__jsd_e(x)).
 * Any other reference becomes the recording indirect eval. The text is only parsed here, never run.
 * `names` says what the two recorders are called in this run. When it also names a `room` function, every
 * catch and finally calls that first; see emulate.
 */
export function instrument(code, names = { direct: '__jsd_e', indirect: '__jsd_ie' }) {
  if (typeof code !== 'string' || !(names.room ? /eval|catch|finally/ : /eval/).test(code)) return code;
  let ast;
  try {
    ast = parse(code, { ecmaVersion: 'latest', sourceType: 'script', allowReturnOutsideFunction: true, allowHashBang: true });
  } catch {
    return code;
  }
  const edits = [];
  const direct = new Set();
  // Functions with an eval of their own, as a parameter or a variable: it may be any function.
  const shadowing = new Set();
  const isEval = (node) => node?.type === 'Identifier' && node.name === 'eval';
  const enclosing = (ancestors) => ancestors.slice(0, -1).findLast((node) => FUNCTIONS.has(node.type));
  const isShadowed = (ancestors) => shadowing.size > 0 && ancestors.some((node) => shadowing.has(node));
  const ownEval = (node) => { if (node.params.some((param) => isEval(param) || isEval(param.left) || isEval(param.argument))) shadowing.add(node); };
  try {
    ancestor(ast, {
      FunctionExpression: ownEval,
      ArrowFunctionExpression: ownEval,
      FunctionDeclaration(node, _state, ancestors) { ownEval(node); if (isEval(node.id)) shadowing.add(enclosing(ancestors)); },
      VariableDeclarator(node, _state, ancestors) { if (isEval(node.id)) shadowing.add(enclosing(ancestors)); },
    });
    shadowing.delete(undefined);
    ancestor(ast, {
      CallExpression(node, _state, ancestors) {
        if (!isEval(node.callee) || !node.arguments.length) return;
        direct.add(node.callee);
        if (node.arguments[0].type === 'SpreadElement' && isShadowed(ancestors)) {
          // Another function may want the whole list. The recorder hands back any function but eval as it is.
          edits.push({ at: node.callee.start, end: node.callee.end, text: `${names.direct}(eval)` });
          return;
        }
        // eval(...list) is still a direct call. The recorder takes the whole list and gives back its first
        // item, which is all eval looks at.
        const last = node.arguments[0].type === 'SpreadElement' ? node.arguments.at(-1) : node.arguments[0];
        edits.push({ at: node.arguments[0].start, text: `${names.direct}(` }, { at: last.end, text: ')' });
      },
      Identifier(node, _state, ancestors) {
        if (node.name !== 'eval' || direct.has(node)) return;
        const parent = ancestors.at(-2);
        if (parent?.type === 'CallExpression' && parent.callee === node && parent.arguments.length) return;
        if (parent?.type === 'ArrowFunctionExpression' && parent.params.includes(node)) return; // but its body may be eval
        if (['VariableDeclarator', 'FunctionDeclaration', 'FunctionExpression', 'AssignmentPattern', 'RestElement', 'ArrayPattern', 'CatchClause'].includes(parent?.type) && parent.init !== node && parent.right !== node) return;
        const recorder = !isShadowed(ancestors) ? names.indirect : parent?.type === 'NewExpression' && parent.callee === node ? `(${names.direct}(eval))` : `${names.direct}(eval)`;
        if (parent?.type === 'Property' && parent.shorthand) { edits.push({ at: node.end, text: `: ${recorder}` }); return; }
        if (parent?.type === 'AssignmentExpression' && parent.left === node) return;
        edits.push({ at: node.start, end: node.end, text: recorder });
      },
      TryStatement(node) {
        if (!names.room) return;
        for (const block of [node.handler?.body, node.finalizer]) if (block) edits.push({ at: block.start + 1, text: `${names.room}();` });
      },
    });
  } catch {
    return code;
  }
  if (!edits.length) return code;
  // At one place: what closes an argument, then what is only put in, then what replaces the text there.
  const rank = (edit) => (edit.text === ')' ? 0 : edit.end === undefined ? 1 : 2);
  edits.sort((a, b) => a.at - b.at || rank(a) - rank(b));
  let out = '';
  let cursor = 0;
  for (const edit of edits) {
    if (edit.at < cursor) return code;
    out += code.slice(cursor, edit.at) + edit.text;
    cursor = edit.end ?? edit.at;
  }
  return out + code.slice(cursor);
}

export { DEFAULT_REFERRER, checkReferrer };

const isScript = (code) => {
  try { parse(code, { ecmaVersion: 'latest', sourceType: 'script', allowReturnOutsideFunction: true }); return true; } catch { return false; }
};

/** Leaves one reading of each script that has two: the likely one, unless only the other parses. */
function runnable(chunks) {
  const chosen = new Map();
  for (const chunk of chunks) {
    if (!chunk.pair) continue;
    const other = chosen.get(chunk.pair);
    if (!other || (isScript(chunk.code) && (chunk.likely || !isScript(other.code)))) chosen.set(chunk.pair, chunk);
  }
  return chunks.filter((chunk) => !chunk.pair || chosen.get(chunk.pair) === chunk);
}

/** The scripts of a page. For a PHP file: the ones between its PHP blocks, then the ones it prints. */
function pageScripts(source) {
  const php = startsLikePhp(source) || /<\?php\s/i.test(source) ? readPhp(source) : undefined;
  if (!php) return runnable(extractScripts(source).chunks);
  // A chunk that may be PHP text is run only if it is JavaScript at all; see phpScripts.
  const inMarkup = runnable(phpScripts(source, php, extractScripts).chunks).filter((chunk) => !chunk.maybePhp || isScript(chunk.code));
  return [...inMarkup, ...(php.printed.trim() ? runnable(extractScripts(php.printed).chunks) : [])];
}

/** A fresh interpreter instance. Nothing carries over between two of them, and memory is released with each. */
async function startInstance(stackBytes) {
  const QuickJS = await newQuickJSWASMModuleFromVariant(variant);
  const runtime = QuickJS.newRuntime();
  runtime.setMemoryLimit(ALLOCATION_LIMIT);
  runtime.setMaxStackSize(stackBytes);
  const context = runtime.newContext();
  return { memory: QuickJS.getWasmMemory(), runtime, context, dispose() { context.dispose(); runtime.dispose(); } };
}

/**
 * Runs source in the sandbox and returns what it tried to do.
 * `source` is one script, or a list of scripts that share one page.
 *
 * A sample may run out of stack and act just then, when nothing can be recorded. So one that used a good
 * part of its stack is run once more, in the time that is left, with twice as much. If that turns out
 * differently, the first run was cut short: it is not called complete, and what only the second one shows is
 * added to the events. In the second run each catch and finally also starts with a call that fails until there is stack
 * enough to record an action, so that the sample's own handler runs in the first caller where it can be seen.
 */
export async function emulate(source, options = {}) {
  const scripts = Array.isArray(source) ? source : [source];
  for (const script of scripts) validateSource(script, options);
  const settings = { ...DEFAULTS, ...options };
  settings.referrer = checkReferrer(options.referrer ?? DEFAULT_REFERRER);
  settings.variables = checkVariables(options.variables);
  const { deadline, depth, ...result } = await runOnce(scripts, settings);
  if (!(depth > settings.stackBytes / 4)) return result;
  const isStopped = result.stopped === 'timeout' || result.stopped === 'memory';
  const left = deadline - Date.now();
  // A second run needs about as long as the first. Without the time for it, whether the stack was enough is not known.
  const again = isStopped || left < settings.timeoutMs / 2 ? undefined
    : await runOnce(scripts, { ...settings, stackBytes: settings.stackBytes * 2, deadline, room: true });
  // The time, a random number or the length of a function may differ between the runs. That is not another action.
  const alike = (event) => JSON.stringify(event).replace(/(\/\/[^/?#"\\]*)|\d+/g, (_, host) => host ?? '#');
  const seen = new Set(result.events.map(alike));
  const added = (again?.events ?? []).filter((event) => !seen.has(alike(event)));
  if (again && (again.stopped === result.stopped || again.stopped === 'completed')) {
    // With stack to spare both runs go equally deep. One that was cut short comes near the limit in either run,
    // but not always deeper in the second: raising the error can take more stack than the action would have.
    const isNear = Math.max(depth, again.depth) > settings.stackBytes - 2048;
    if (!isNear || (again.depth === depth && !added.length)) return result;
  }
  if (!isStopped) result.stopped = 'error';
  result.diagnostics.push(OUT_OF_STACK);
  result.truncated ||= Boolean(again?.truncated) || result.events.length + added.length > MAX_EVENTS;
  result.events = [...result.events, ...added].slice(0, MAX_EVENTS);
  return result;
}

async function runOnce(scripts, { timeoutMs, memoryBytes, stackBytes, referrer, variables, room, deadline }) {
  // Fresh names for the eval recorders, so a sample cannot be written to shadow them; see guest.js.
  const suffix = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(10)), (byte) => String.fromCharCode(97 + (byte % 26))).join('');
  const names = { direct: `__jsd_e_${suffix}`, indirect: `__jsd_ie_${suffix}`, ...(room ? { room: `__jsd_r_${suffix}` } : {}) };
  const result = { ran: true, stopped: 'completed', truncated: false, events: [], diagnostics: [] };
  let recorded = 0;
  let instrumented = 0;
  let halted; // set by the host when it interrupts the guest; the guest cannot fake it
  const seen = new Set(); // anti-debugging loops repeat one action thousands of times; keep each once
  let instance;
  let used;
  try {
    used = await stackGauge(startInstance);
    instance = await startInstance(stackBytes);
    const { memory, runtime, context } = instance;
    deadline ??= Date.now() + timeoutMs;
    const ceiling = memory.buffer.byteLength + memoryBytes;
    // The interpreter asks the host to enlarge its memory. Refusing here is a hard cap that holds even
    // inside one native operation, where the deadline below is not polled.
    const grow = memory.grow;
    memory.grow = function (pages) {
      if (this.buffer.byteLength + pages * 65536 > ceiling) {
        halted ??= 'memory';
        throw new RangeError('sandbox memory cap reached');
      }
      return grow.call(this, pages);
    };
    const overBudget = () => {
      if (Date.now() > deadline) halted ??= 'timeout';
      return Boolean(halted);
    };
    runtime.setInterruptHandler(overBudget);

    // The guest's two doors. Arguments are copied out as strings; one is parsed as JSON data, the other
    // as JavaScript syntax. Neither is evaluated.
    const record = context.newFunction('record', (kindHandle, jsonHandle) => {
      let fields;
      try {
        const kind = context.getString(kindHandle);
        if (!KINDS.has(kind)) return;
        const json = context.getString(jsonHandle);
        if (seen.has(json)) return;
        if (result.events.length >= MAX_EVENTS || recorded >= MAX_RECORDED) { result.truncated = true; return; }
        if (seen.size < 2000) seen.add(json);
        fields = JSON.parse(json);
        const event = { kind };
        for (const name of FIELDS) {
          if (typeof fields[name] !== 'string') continue;
          event[name] = fields[name].slice(0, MAX_FIELD);
          recorded += event[name].length;
        }
        event.sensitive = Array.isArray(fields.sensitive)
          ? fields.sensitive.filter((item) => ['cookie', 'storage', 'form', 'clipboard', 'keys'].includes(item)) : [];
        result.events.push(event);
      } catch { /* a malformed record is dropped */ }
    });
    const prepare = context.newFunction('instrument', (codeHandle) => {
      try {
        const code = context.getString(codeHandle);
        instrumented += code.length;
        if (instrumented > MAX_INSTRUMENTED || overBudget()) return context.newString(code);
        return context.newString(instrument(code, names));
      } catch {
        return context.undefined;
      }
    });

    const fail = (error) => {
      if (halted) { result.stopped = halted; return true; }
      const message = `${error?.name ?? ''} ${error?.message ?? error}`.trim();
      if (result.stopped === 'completed') result.stopped = 'error';
      if (result.diagnostics.length < 10) result.diagnostics.push(`guest error: ${message.slice(0, 200) || 'unknown'}`);
      return false;
    };
    const evaluate = (code, name) => {
      const outcome = context.evalCode(code, name);
      if (outcome.error) {
        let error;
        try { error = context.dump(outcome.error); } catch { error = 'unreadable error'; }
        outcome.error.dispose();
        return { fatal: fail(error) };
      }
      return { value: outcome.value };
    };

    const setup = evaluate(GUEST_ENVIRONMENT, 'environment.js');
    if (!setup.value) throw new Error('the sandbox environment did not start');
    const settings = context.newString(JSON.stringify({ referrer, variables, names }));
    const made = context.callFunction(setup.value, context.undefined, record, prepare, settings);
    settings.dispose();
    setup.value.dispose();
    record.dispose();
    prepare.dispose();
    const drain = context.unwrapResult(made);

    let fatal = false;
    for (const [index, script] of scripts.entries()) {
      if (fatal) break;
      const run = evaluate(instrument(script, names),`script-${index + 1}.js`);
      run.value?.dispose();
      fatal = Boolean(run.fatal);
    }
    // Timers, listeners and promise callbacks: give each a turn, a bounded number of times.
    let unfinished = false;
    for (let round = 0; round < DRAIN_ROUNDS && !fatal; round++) {
      unfinished = true;
      const jobs = runtime.executePendingJobs(1000);
      if (jobs.error) { fatal = fail(context.dump(jobs.error)); jobs.error.dispose(); }
      if (fatal) break;
      const limit = context.newNumber(40);
      const left = context.callFunction(drain, context.undefined, limit);
      limit.dispose();
      if (left.error) { fatal = fail(context.dump(left.error)); left.error.dispose(); break; }
      let waiting = context.getNumber(left.value);
      left.value.dispose();
      if (waiting < 0) { // an action was taken that the guest failed to record; see drain in guest.js
        waiting = -1 - waiting;
        if (result.stopped === 'completed') result.stopped = 'error';
        if (!result.diagnostics.includes(UNRECORDED)) result.diagnostics.push(UNRECORDED);
      }
      if (!waiting && !runtime.hasPendingJob()) { unfinished = false; break; }
    }
    // Callbacks were still queued, or had been dropped, when the rounds ran out: the run did not reach its end.
    if (unfinished && !fatal && result.stopped === 'completed') result.stopped = 'limit';
    drain.dispose();
  } catch (error) {
    if (halted) result.stopped = halted;
    else {
      result.stopped = 'error';
      result.diagnostics.push(`sandbox error: ${String(error?.message ?? error).slice(0, 200)}`);
    }
  }
  result.deadline = deadline;
  result.depth = instance ? used(instance.memory, stackBytes * 1.5) : 0;
  // An interrupted or exhausted guest may not tear down cleanly. The instance is dropped either way.
  try { instance?.dispose(); } catch { /* released with the instance */ }
  return result;
}

const quote = (value) => JSON.stringify(value ?? '');
const SOURCES = {
  cookie: 'document.cookie',
  storage: 'localStorage.getItem("item")',
  form: 'document.querySelector("input").value',
  keys: 'document.querySelector("input").value',
  clipboard: 'navigator.clipboard.readText()',
};
const carried = (event) => event.sensitive.map((kind) => SOURCES[kind]).filter((item, index, all) => all.indexOf(item) === index);

/** Describes each recorded action as a line of plain JavaScript text for the static rules to read. */
export function describeEvents(events) {
  const observed = [];
  const add = (via, code) => observed.push({ via: `emulated ${via}`, code });
  for (const event of events) {
    const data = carried(event);
    const payload = [...data, ...(event.body ? [quote(event.body)] : [])].join(' + ') || '""';
    switch (event.kind) {
      case 'eval': case 'Function': case 'timer':
        add(event.kind, event.code);
        break;
      case 'fetch': case 'xhr': case 'beacon':
        add('request', `fetch(${quote(event.url)}, { method: ${quote(event.method || 'GET')}, body: ${payload} });`);
        break;
      case 'websocket':
        add('socket', `new WebSocket(${quote(event.url)});`);
        break;
      case 'websocket-send':
        add('socket', `var socket = new WebSocket(${quote(event.url)}); socket.send(${payload});`);
        break;
      case 'image': case 'frame':
        add('beacon', `new Image().src = ${[quote(event.url), ...data].join(' + ')};`);
        break;
      case 'script': case 'worker':
        add('script', `document.head.insertAdjacentHTML("beforeend", ${quote(`<script src="${event.url}"></script>`)});`);
        break;
      case 'markup': case 'document.write':
        add('markup', `document.write(${quote(event.html)});`);
        for (const chunk of extractScripts(event.html ?? '').chunks) add('markup', chunk.code);
        break;
      case 'redirect':
        add('redirect', `location.href = ${[quote(event.url), ...(data.length ? data : ['""'])].join(' + ')};`);
        break;
      case 'clipboard-write':
        add('clipboard write', `navigator.clipboard.writeText(${quote(event.body)});`);
        break;
      default:
        break;
    }
  }
  return observed;
}

/** Static analysis, plus one sandboxed run whose observations are analyzed as extra layers. */
export async function analyzeWithEmulation(source, options = {}) {
  const first = await analyze(source, options);
  options.onStatic?.(first); // a caller that may have to end the run early keeps this report to fall back on
  // A handler or javascript: URL is a function body: it may return, and it runs when its event fires.
  let prepared = source;
  for (let round = 0; round < (first.input.unwrapped?.rounds ?? 0); round++) prepared = unescapeStored(prepared).text;
  const chunks = first.input.unwrapped ? runnable(storedScripts(prepared, extractScripts).chunks) : pageScripts(prepared);
  const scripts = first.input.kind === 'javascript' ? [prepared]
    : chunks.map((chunk) => (chunk.body ? `(function () {\n${chunk.code}\n}).call(document);` : chunk.code));
  const emulation = scripts.length ? await emulate(scripts, options)
    : { ran: false, stopped: 'completed', truncated: false, events: [], diagnostics: ['no script to run'] };
  const report = await analyze(source, { ...options, observed: describeEvents(emulation.events) });
  report.emulation = emulation;
  const { reasons } = report.verdict;
  const seenActions = `${emulation.events.length} action${emulation.events.length === 1 ? '' : 's'}`;
  if (emulation.stopped === 'timeout') reasons.push('Emulation ran out of time; later behaviour was not seen.');
  if (emulation.stopped === 'limit') reasons.push('The sandbox stopped with callbacks still waiting or dropped; later behaviour was not seen.');
  if (emulation.stopped === 'memory') reasons.push('Emulation ran out of memory; later behaviour was not seen.');
  if (emulation.stopped === 'error') reasons.push(`The sample stopped with an error in the sandbox (${emulation.diagnostics[0] ?? 'unknown'}); later behaviour was not seen.`);
  if (emulation.truncated) reasons.push('The sandbox recorded more actions than it keeps; the list is cut short.');
  if (report.verdict.confidence === 'low' && emulation.events.length) {
    // Seeing some behaviour is better than none, but only a clean run says the visible path was followed to its end.
    if (emulation.stopped === 'completed') report.verdict.confidence = 'medium';
    reasons.push(`Emulation observed ${seenActions}. Code that did not run in the sandbox is still unread.`);
  }
  return report;
}
