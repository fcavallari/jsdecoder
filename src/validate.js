import { utf8ByteLength } from './bytes.js';

const DEFAULT_MAX_SOURCE_BYTES = 2 * 1024 * 1024;

/** The page a sandboxed visit claims to come from, unless the caller names another. */
export const DEFAULT_REFERRER = 'https://www.google.com/';

/** Values supplied for names in the emulated browser. Values are always strings. */
export function checkVariables(entries = []) {
  if (!Array.isArray(entries) || entries.length > 100) throw new TypeError('Variables must be a list of at most 100 name/value pairs');
  const seen = new Set();
  return entries.map((entry) => {
    if (!entry || typeof entry.name !== 'string' || typeof entry.value !== 'string' || entry.value.length > 8192 ||
        !/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,8}$/.test(entry.name) ||
        entry.name.split('.').some((part) => ['__proto__', 'prototype', 'constructor'].includes(part))) throw new TypeError('Invalid variable name or value');
    const name = entry.name.replace(/^(?:window|self|globalThis)\./, '');
    const parts = name.split('.');
    if (['location', 'document', 'navigator'].includes(parts[0]) && parts.length !== 2) throw new TypeError('Browser variables must name a direct property');
    if (['window', 'self', 'globalThis'].includes(parts[0])) throw new TypeError('Invalid global variable');
    if (seen.has(name)) throw new TypeError(`Duplicate variable: ${name}`);
    for (const existing of seen) {
      if (name.startsWith(existing + '.') || existing.startsWith(name + '.')) throw new TypeError(`Conflicting variables: ${existing} and ${name}`);
    }
    seen.add(name);
    return { name, value: entry.value };
  });
}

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
