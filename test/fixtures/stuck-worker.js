// A stand-in for bin/emulate-worker.js that hands over a static report and then never answers, the way
// an interpreter stuck inside one native operation would. Nothing from a sample runs here.
import { parentPort, workerData } from 'node:worker_threads';

if (workerData.options.handOver !== false) parentPort.postMessage({ static: { marker: 'from the worker', verdict: { reasons: [] } } });
for (;;) { /* never yields, so only terminate() ends it */ }
