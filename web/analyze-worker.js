import { analyze } from '../src/analyze.js';

self.onmessage = async ({ data }) => {
  try {
    self.postMessage({ report: await analyze(data.source) });
  } catch (error) {
    self.postMessage({ error: String(error?.message ?? error) });
  }
};
