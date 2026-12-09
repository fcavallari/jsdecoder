// Opt-in dynamic analysis. The sample is run by QuickJS, a JavaScript interpreter compiled to WebAssembly,
// inside a pretend browser (guest.js). The guest has its own heap and no bindings to this process or page:
// the single function it can call hands back two strings. What it records is treated as data and given to
// the static analyzer; nothing the guest produces is ever evaluated on the host.
import { newQuickJSWASMModuleFromVariant } from 'quickjs-emscripten-core';
import variant from '#quickjs-variant';
import { analyze } from './analyze.js';
import { extractScripts } from './html.js';
import { validateSource } from './validate.js';
import { GUEST_ENVIRONMENT } from './guest.js';

const DEFAULTS = { timeoutMs: 2000, memoryBytes: 48 * 1024 * 1024, stackBytes: 160 * 1024 };
const MAX_EVENTS = 500;
const MAX_FIELD = 64 * 1024;
const MAX_RECORDED = 2 * 1024 * 1024;
const DRAIN_ROUNDS = 30;
const FIELDS = ['url', 'method', 'body', 'code', 'html'];
const KINDS = new Set(['eval', 'Function', 'timer', 'fetch', 'xhr', 'beacon', 'websocket', 'websocket-send', 'worker',
  'image', 'script', 'frame', 'markup', 'document.write', 'redirect', 'clipboard-write']);

let engine;

/**
 * Runs source in the sandbox and returns what it tried to do.
 * `source` is one script, or a list of scripts that share one page.
 */
export async function emulate(source, options = {}) {
  const scripts = Array.isArray(source) ? source : [source];
  for (const script of scripts) validateSource(script, options);
  const { timeoutMs, memoryBytes, stackBytes } = { ...DEFAULTS, ...options };
  const result = { ran: true, stopped: 'completed', truncated: false, events: [], diagnostics: [] };
  let recorded = 0;
  const seen = new Set(); // anti-debugging loops repeat one action thousands of times; keep each once
  let runtime;
  let context;
  try {
    engine ??= newQuickJSWASMModuleFromVariant(variant);
    const QuickJS = await engine;
    const deadline = Date.now() + timeoutMs;
    runtime = QuickJS.newRuntime();
    runtime.setMemoryLimit(memoryBytes);
    runtime.setMaxStackSize(stackBytes);
    runtime.setInterruptHandler(() => Date.now() > deadline);
    context = runtime.newContext();

    // The guest's only door. Both arguments are copied out as strings and parsed as JSON data.
    const record = context.newFunction('record', (kindHandle, jsonHandle) => {
      let fields;
      try {
        const kind = context.getString(kindHandle);
        if (!KINDS.has(kind)) return;
        const json = context.getString(jsonHandle);
        if (seen.has(json)) return;
        if (result.events.length >= MAX_EVENTS || recorded >= MAX_RECORDED) { result.truncated = true; return; }
        if (seen.size < 5000) seen.add(json);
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

    const stop = (error) => {
      const message = `${error?.name ?? ''} ${error?.message ?? error}`;
      if (/interrupted/i.test(message)) result.stopped = 'timeout';
      else if (/out of memory/i.test(message)) result.stopped = 'memory';
      else { if (result.stopped === 'completed') result.stopped = 'error'; result.diagnostics.push(`guest error: ${message.trim().slice(0, 200)}`); }
      return result.stopped === 'timeout' || result.stopped === 'memory';
    };
    const evaluate = (code, name) => {
      const outcome = context.evalCode(code, name);
      if (outcome.error) {
        let error;
        try { error = context.dump(outcome.error); } catch { error = 'unreadable error'; }
        outcome.error.dispose();
        return { fatal: stop(error) };
      }
      return { value: outcome.value };
    };

    const setup = evaluate(GUEST_ENVIRONMENT, 'environment.js');
    if (!setup.value) throw new Error('the sandbox environment did not start');
    const made = context.callFunction(setup.value, context.undefined, record);
    setup.value.dispose();
    record.dispose();
    const drain = context.unwrapResult(made);

    let fatal = false;
    for (const [index, script] of scripts.entries()) {
      if (fatal) break;
      const run = evaluate(script, `script-${index + 1}.js`);
      run.value?.dispose();
      fatal = Boolean(run.fatal);
    }
    // Timers, listeners and promise callbacks: give each a turn, a bounded number of times.
    for (let round = 0; round < DRAIN_ROUNDS && !fatal; round++) {
      const jobs = runtime.executePendingJobs(1000);
      if (jobs.error) { fatal = stop(context.dump(jobs.error)); jobs.error.dispose(); }
      if (fatal) break;
      const limit = context.newNumber(40);
      const left = context.callFunction(drain, context.undefined, limit);
      limit.dispose();
      if (left.error) { fatal = stop(context.dump(left.error)); left.error.dispose(); break; }
      const waiting = context.getNumber(left.value);
      left.value.dispose();
      if (!waiting && !runtime.hasPendingJob()) break;
    }
    if (result.stopped === 'error' && result.events.length) result.stopped = 'completed';
    drain.dispose();
  } catch (error) {
    const message = String(error?.message ?? error);
    if (/interrupted/i.test(message)) result.stopped = 'timeout';
    else if (/memory/i.test(message)) result.stopped = 'memory';
    else { result.stopped = 'error'; result.diagnostics.push(`sandbox error: ${message.slice(0, 200)}`); }
    engine = undefined; // the interpreter itself failed; never reuse its memory
  } finally {
    // After a guest ran out of memory the engine may refuse to tear down cleanly; start fresh next time.
    try { context?.dispose(); runtime?.dispose(); } catch { engine = undefined; }
  }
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
      default:
        break;
    }
  }
  return observed;
}

/** Static analysis, plus one sandboxed run whose observations are analyzed as extra layers. */
export async function analyzeWithEmulation(source, options = {}) {
  const first = analyze(source, options);
  const scripts = first.input.kind === 'javascript' ? [source] : extractScripts(source).chunks.map((chunk) => chunk.code);
  const emulation = scripts.length ? await emulate(scripts, options)
    : { ran: false, stopped: 'completed', truncated: false, events: [], diagnostics: ['no script to run'] };
  const report = analyze(source, { ...options, observed: describeEvents(emulation.events) });
  report.emulation = emulation;
  if (emulation.stopped === 'timeout') report.verdict.reasons.push('Emulation ran out of time; later behaviour was not seen.');
  if (emulation.stopped === 'memory') report.verdict.reasons.push('Emulation ran out of memory; later behaviour was not seen.');
  if (report.verdict.confidence === 'low' && emulation.events.length) {
    report.verdict.confidence = 'medium';
    report.verdict.reasons.push(`Emulation observed ${emulation.events.length} action${emulation.events.length === 1 ? '' : 's'}. Code that did not run in the sandbox is still unread.`);
  }
  return report;
}
