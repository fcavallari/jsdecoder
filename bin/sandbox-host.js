// The CLI's side of a sandboxed run. The sample runs inside a WebAssembly interpreter in a worker
// thread. The interpreter stops itself at its deadline; if it ever fails to, the thread is terminated
// from here and the static report is returned instead.
import { Worker } from 'node:worker_threads';
import { analyze } from '../src/index.js';

export const EMULATION_MS = 2000;
const KILL_MARGIN_MS = 4000; // time allowed for the interpreter to load and report after its own deadline

/**
 * Resolves with the report of a sandboxed analysis, or with the static report when the sandbox failed
 * or had to be ended. `host` exists for the tests, which swap in a worker that never answers.
 */
export function analyzeInSandbox(source, options, timeoutMs = EMULATION_MS, host = {}) {
  const { workerUrl = new URL('./emulate-worker.js', import.meta.url), killMarginMs = KILL_MARGIN_MS } = host;
  return new Promise((resolve, reject) => {
    const worker = new Worker(workerUrl, {
      workerData: { source, options: { ...options, timeoutMs } },
      resourceLimits: { maxOldGenerationSizeMb: 512 },
    });
    // The worker hands over its static report before it starts the sandbox, so a run that has to be
    // ended does not repeat that work here, where nothing could end it.
    let staticReport;
    const fallback = async (stopped, detail) => {
      try {
        const report = staticReport ?? await analyze(source, options);
        report.emulation = { ran: false, stopped, truncated: false, events: [], diagnostics: [detail] };
        report.verdict.reasons.push('Emulation did not finish, so only static findings are shown.');
        resolve(report);
      } catch (error) {
        reject(error);
      }
    };
    const timer = setTimeout(() => { worker.terminate(); fallback('killed', 'the sandbox stopped responding and was terminated'); }, timeoutMs + killMarginMs);
    worker.on('message', (message) => {
      if (message.static) { staticReport = message.static; return; }
      clearTimeout(timer);
      worker.terminate();
      if (message.report) resolve(message.report);
      else if (message.error.range) reject(new RangeError(message.error.message));
      else fallback('error', message.error.message);
    });
    worker.once('error', (error) => { clearTimeout(timer); fallback('error', String(error?.message ?? error)); });
  });
}
