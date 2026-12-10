import { utf8ByteLength } from './bytes.js';

const DEFAULT_MAX_SOURCE_BYTES = 2 * 1024 * 1024;

/** The page a sandboxed visit claims to come from, unless the caller names another. */
export const DEFAULT_REFERRER = 'https://www.google.com/';

/** A referrer is an http(s) address, or empty for a visit that came from nowhere. Returns it normalised. */
export function checkReferrer(value) {
  if (value === '') return value;
  let url;
  try { url = typeof value === 'string' && value.length <= 2048 ? new URL(value) : undefined; } catch { url = undefined; }
  if (!url || !/^https?:$/.test(url.protocol)) throw new TypeError('The referrer must be an http or https address, or empty for none');
  return url.href;
}

export function validateSource(source, options = {}) {
  if (typeof source !== "string") {
    throw new TypeError("source must be a string");
  }
  const maxSourceBytes = options.maxSourceBytes ?? DEFAULT_MAX_SOURCE_BYTES;
  if (!Number.isSafeInteger(maxSourceBytes) || maxSourceBytes < 0) {
    throw new TypeError("maxSourceBytes must be a non-negative safe integer");
  }
  const sourceBytes = utf8ByteLength(source);
  if (sourceBytes > maxSourceBytes) {
    const limit =
      maxSourceBytes === DEFAULT_MAX_SOURCE_BYTES
        ? "2 MiB"
        : `${maxSourceBytes} bytes`;
    throw new RangeError(`source exceeds the ${limit} limit`);
  }
  return { source, sourceBytes, maxSourceBytes };
}
