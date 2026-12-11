// Formats a report's readable code in a worker, so the page stays responsive and can end it at its
// deadline. Each piece is handed back as soon as it is done. The code is only parsed and printed, never run.
import { formatEach } from '../src/readable.js';

self.onmessage = async (event) => {
  try {
    await formatEach(event.data.deobfuscated, event.data.inputKind, (piece) => self.postMessage({ piece }));
    self.postMessage({ done: true });
  } catch (error) {
    self.postMessage({ error: String(error?.message ?? error) });
  }
};
