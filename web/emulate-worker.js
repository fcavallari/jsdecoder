// Runs the sandboxed analysis in a worker, so the page can end it from outside and stays responsive.
// The sample itself never runs in this worker's JavaScript engine: it runs in the QuickJS interpreter
// that this worker hosts, which has no access to the worker's globals.
import { analyzeWithEmulation } from '../src/emulate.js';

self.onmessage = async (event) => {
  try {
    self.postMessage({ report: await analyzeWithEmulation(event.data.source, event.data.options ?? {}) });
  } catch (error) {
    self.postMessage({ error: String(error?.message ?? error) });
  }
};
