// The page's two pieces of work that finish later: a sandbox run in a worker, and a format. Both must
// give way when the text they started from is no longer the text in the box. Nothing here touches the
// DOM, so the tests drive it with a stand-in worker.

const SANDBOX_ANSWER_MS = 12000;

/**
 * Starts a sandbox run for `text` and returns the function that cancels it. `onEnd(message, state)` is
 * called exactly once, when the run is over for any reason; `onReport` only when a report arrived for
 * text that is still current. The worker is always terminated.
 */
export function startSandboxRun({ createWorker, text, options = {}, currentText, onReport, onEnd, timeoutMs = SANDBOX_ANSWER_MS }) {
  const worker = createWorker();
  let done = false;
  const end = (message, state) => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    worker.terminate();
    onEnd(message, state);
  };
  const cancel = () => end('The source changed, so the sandbox run was stopped.');
  const timer = setTimeout(() => end('The sandbox did not answer and was stopped. Static findings are shown.', 'error'), timeoutMs);
  worker.onmessage = (event) => {
    if (done) return;
    if (currentText() !== text) { cancel(); return; }
    if (event.data.report) { end(); onReport(event.data.report); }
    else end(`The sandbox failed: ${event.data.error}. Static findings are shown.`, 'error');
  };
  worker.onerror = () => end('The sandbox could not start. Static findings are shown.', 'error');
  worker.postMessage({ source: text, options });
  return cancel;
}

/** Formats the current text and applies the result, unless the text changed while the formatter worked. */
export async function formatUnlessChanged({ currentText, format, apply }) {
  const before = currentText();
  const formatted = await format(before);
  if (currentText() !== before) return false;
  apply(formatted);
  return true;
}

/** What the referrer field asks for: nothing typed keeps the default, "none" is a visit from nowhere. */
export function referrerOption(typed) {
  const value = typed.trim();
  if (!value) return {};
  return { referrer: /^none$/i.test(value) ? '' : value };
}
