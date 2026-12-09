import prettier from "prettier";

const DEFAULT_MAX_SOURCE_BYTES = 2 * 1024 * 1024;

export function validateSource(source, options = {}) {
  if (typeof source !== "string") {
    throw new TypeError("source must be a string");
  }
  const maxSourceBytes = options.maxSourceBytes ?? DEFAULT_MAX_SOURCE_BYTES;
  if (!Number.isSafeInteger(maxSourceBytes) || maxSourceBytes < 0) {
    throw new TypeError("maxSourceBytes must be a non-negative safe integer");
  }
  const sourceBytes = Buffer.byteLength(source, "utf8");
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
  if (typeof source !== "string") {
    throw new TypeError("source must be a string");
  }
  try {
    return await prettier.format(source, { parser: "babel" });
  } catch {
    return source;
  }
}
