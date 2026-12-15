// The CLI's side of formatting the readable code. Prettier can take far longer than the analysis on
// crafted nesting, and run out of memory, so it runs in a worker thread with a memory cap and is ended
// at a deadline. Pieces come back one at a time; whatever is not back by then stays as it was.
import { Worker } from 'node:worker_threads';

// A 1.4 MB minified file takes about 3.4 s to format and check on a fast machine, most of it in the two
// parses that confirm the result means the same; this leaves room for that on a loaded or slower one.
// Crafted nesting is usually ended sooner, by the memory cap.
export const FORMAT_MS = 8000;

/**
 * Resolves with `{ deobfuscated, stopped }`: `deobfuscated` carries every piece the worker formatted in
 * time, and `stopped` is false when all of them were, or 'timeout' or 'error'. It never rejects.
 * `workerUrl` exists for the tests, which swap in a worker that never answers.
 */
export function formatInWorker(deobfuscated, inputKind, { timeoutMs = FORMAT_MS, workerUrl = new URL('./format-worker.js', import.meta.url) } = {}) {
  let { code } = deobfuscated;
  const layers = deobfuscated.layers.map((layer) => ({ ...layer }));
  return new Promise((resolve) => {
    let settled = false;
    let timer;
    let worker;
    const finish = (stopped) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker?.terminate();
      resolve({ deobfuscated: { ...deobfuscated, code, layers }, stopped });
    };
    try {
      worker = new Worker(workerUrl, { workerData: { deobfuscated, inputKind }, resourceLimits: { maxOldGenerationSizeMb: 512 } });
    } catch {
      finish('error');
      return;
    }
    timer = setTimeout(() => finish('timeout'), timeoutMs);
    worker.on('message', (message) => {
      if (settled) return;
      if (message.piece) {
        const { index, code: formatted } = message.piece;
        if (index === -1) {
          code = formatted;
          if (message.piece.scripts) deobfuscated = { ...deobfuscated, scripts: message.piece.scripts };
        } else if (layers[index]) layers[index].code = formatted;
      } else finish(message.done ? false : 'error');
    });
    // An error event covers running out of memory; an exit before the last piece is a failure too.
    worker.on('error', () => finish('error'));
    worker.on('exit', () => finish('error'));
  });
}
