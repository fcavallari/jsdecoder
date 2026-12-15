// Formats a report's readable code in a worker, so the page stays responsive and can end it at its
// deadline. Each piece is handed back as soon as it is done. The code is only parsed and printed, never run.
import { formatWorkerRequest } from '../src/source.js';

self.onmessage = async (event) => {
  try {
    await formatWorkerRequest(event.data, (piece) => self.postMessage({ piece }));
    self.postMessage({ done: true });
  } catch (error) {
    self.postMessage({ error: String(error?.message ?? error) });
  }
};
