// The page's worker tasks must give way when the text or report they started from is no longer
// the one on screen. Nothing here touches the DOM, so the tests drive them with stand-in workers.

const ANALYSIS_ANSWER_MS = 30000;
const SANDBOX_ANSWER_MS = 12000;

/** Analyze in one worker. Cancellation terminates it and resolves the result to null. */
export function startAnalysisRun({ createWorker, text, timeoutMs = ANALYSIS_ANSWER_MS }) {
  let finish;
  const result = new Promise((resolve, reject) => {
    let worker;
    let timer;
    let done = false;
    finish = (error, report = null) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      worker?.terminate();
      if (error) reject(error);
      else resolve(report);
    };

    try {
      worker = createWorker();
      worker.onmessage = ({ data }) => {
        if (data?.report) finish(null, data.report);
        else finish(new Error(data?.error || 'The analysis worker returned no report.'));
      };
      worker.onerror = () => finish(new Error('The analysis worker could not finish.'));
      worker.onmessageerror = () => finish(new Error('The analysis report could not be read.'));
      timer = setTimeout(() => finish(new Error('The analysis did not answer and was stopped.')), timeoutMs);
      worker.postMessage({ source: text });
    } catch (error) {
      finish(error);
    }
  });
  return { result, cancel: () => finish() };
}

/** Stop an in-flight run when any of the environment inputs changes. */
export function watchSandboxSettings({ rows, addButton, referrer, cancel }) {
  const changed = () => cancel('Sandbox settings changed, so the sandbox run was stopped.');
  rows.addEventListener('input', changed);
  rows.addEventListener('click', (event) => { if (event.target.closest('button')) changed(); });
  addButton.addEventListener('click', changed);
  referrer.addEventListener('input', changed);
}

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
  const cancel = (message = 'The source changed, so the sandbox run was stopped.') => end(message);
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

const FORMAT_MS = 4000;

/**
 * Formats a report's readable code in a worker and returns the function that cancels it. `onPiece({ index,
 * code })` is called for each piece as it arrives (index -1 is the main code, 0..n-1 the layers), and
 * `onEnd(stopped)` exactly once, with false when every piece came back, or 'timeout', 'error' or
 * 'cancelled'. The worker is always terminated, and nothing it sends after the end is applied.
 */
export function startFormatRun({ createWorker, deobfuscated, inputKind, options, onPiece, onEnd, timeoutMs = FORMAT_MS }) {
  const worker = createWorker();
  let done = false;
  const end = (stopped) => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    worker.terminate();
    onEnd(stopped);
  };
  const timer = setTimeout(() => end('timeout'), timeoutMs);
  worker.onmessage = (event) => {
    if (done) return;
    if (event.data.piece) onPiece(event.data.piece);
    else end(event.data.done ? false : 'error');
  };
  worker.onerror = () => end('error');
  worker.postMessage({ deobfuscated, inputKind, ...(options && {options}) });
  return () => end('cancelled');
}

// One editor owns at most one formatting worker. Cancellation also silences late failures.
export function editorFormatter({ createWorker, currentText, apply, onError }) {
  let cancel;
  function start() {
    cancel?.();
    const text = currentText();
    let result = text;
    cancel = startFormatRun({
      createWorker,
      inputKind: 'source',
      deobfuscated: { code: text, layers: [] },
      onPiece: ({ code }) => { result = code; },
      onEnd(stopped) {
        cancel = undefined;
        if (stopped === 'cancelled' || text !== currentText()) return;
        if (stopped) onError();
        else apply(result);
      },
    });
  }
  return { start, cancel: () => cancel?.() };
}

/** A cleanup never changes the editor: only a finished preview is handed back for review. */
export function editorCleaner({createWorker, currentText, onPreview, onError}) {
  let cancel;
  const start = () => {
    cancel?.();
    const original = currentText();
    let cleanup;
    cancel = startFormatRun({
      createWorker, inputKind: 'clean-source', deobfuscated: {code: original, layers: []},
      onPiece: piece => { cleanup = piece.cleanup; },
      onEnd(stopped) {
        cancel = undefined;
        if (stopped === 'cancelled' || currentText() !== original) return;
        if (stopped || !cleanup) onError('The cleanup could not finish; the original source was kept.');
        else onPreview({...cleanup, original});
      },
    });
  };
  return {start, cancel: () => cancel?.()};
}

/** What the referrer field asks for: nothing typed keeps the default, "none" is a visit from nowhere. */
export function referrerOption(typed) {
  const value = typed.trim();
  if (!value) return {};
  return { referrer: /^none$/i.test(value) ? '' : value };
}
