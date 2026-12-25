// Formats the readable code off the main thread, so the CLI can end it at its deadline. Each piece is
// handed back as soon as it is done, so the pieces finished in time are kept.
import { parentPort, workerData } from 'node:worker_threads';
import { formatWorkerRequest } from '../src/source.js';

try {
  await formatWorkerRequest(workerData, (piece) => parentPort.postMessage({ piece }));
  parentPort.postMessage({ done: true });
} catch (error) {
  parentPort.postMessage({ error: String(error?.message ?? error) });
}
