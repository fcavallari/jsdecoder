import prettier from "prettier";
import { utf8ByteLength } from './bytes.js';

const DEFAULT_MAX_SOURCE_BYTES = 2 * 1024 * 1024;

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

export async function beautify(source) {
  validateSource(source);
  try {
    return await prettier.format(source, { parser: "babel" });
  } catch {
    return source;
  }
}
