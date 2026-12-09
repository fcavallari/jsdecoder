// Runs the sandboxed analysis off the main thread, so the CLI can end it from outside if the
// interpreter itself ever stops responding.
import { parentPort, workerData } from 'node:worker_threads';
import { analyzeWithEmulation } from '../src/emulate.js';

try {
  parentPort.postMessage({ report: await analyzeWithEmulation(workerData.source, workerData.options) });
} catch (error) {
  parentPort.postMessage({ error: { message: String(error?.message ?? error), range: error instanceof RangeError } });
}
