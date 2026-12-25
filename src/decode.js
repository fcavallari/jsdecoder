import { validateSource } from './validate.js';
import { decodeBase64, decodeHex } from './bytes.js';

const MAX_LITERAL_BYTES = 256 * 1024;
const MAX_TOTAL_BYTES = 1024 * 1024;
const MAX_ITEMS = 1024;
const MAX_DIAGNOSTICS = 32;
const QUOTED_TEXT_RE = /(['"])([^'"\\\r\n]*)\1/g;
const BASE64_RE =
  /^(?:[A-Za-z0-9+/_-]{4})*(?:[A-Za-z0-9+/_-]{2}(?:==)?|[A-Za-z0-9+/_-]{3}=?)?$/;
const decoder = new TextDecoder("utf-8", { fatal: true });

function isPrintable(text) {
  return !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/u.test(text);
}

export function decodeStaticStrings(source, options = {}) {
  validateSource(source, options);
  const decodedStrings = [];
  const diagnostics = [];
  let totalBytes = 0;
  const skipped = new Map();
  const diagnostic = (message) => {
    const match = /^(Skipped (?:invalid Base64 literal|(?:Base64|base64url) literal)) at offset (\d+)(: decoded value is not (?:valid UTF-8|printable text))?$/.exec(message);
    if (match) {
      const key = match[1] + (match[3] ?? '');
      const entry = skipped.get(key) ?? { count: 0, first: message };
      entry.count++;
      skipped.set(key, entry);
    } else if (diagnostics.length < MAX_DIAGNOSTICS) diagnostics.push(message);
  };

  for (const match of source.matchAll(QUOTED_TEXT_RE)) {
    const value = match[2];
    // Consume short literals too so their closing quotes cannot start the next match.
    if (value.length < 4) continue;
    const start = match.index + 1;
    const end = start + value.length;
    let tentative = false;
    let encoding;
    let base64 = false;
    let decodedLength;
    if (value.length >= 8 && value.length % 2 === 0 && /^[\da-f]+$/i.test(value)) {
      encoding = 'hex';
      decodedLength = value.length / 2;
    } else if (/^(?:%[\da-f]{2}){2,}$/i.test(value)) {
      encoding = 'percent';
      decodedLength = value.length / 3;
    } else {
      // Short alphabetic tokens are usually identifiers, even when valid Base64.
      if (!/^[A-Za-z0-9+/_=-]+$/.test(value)) continue;
      if (value.length < 128) {
        if (!/[A-Z]/.test(value) || !/[a-z]/.test(value)) continue;
        tentative = !/[0-9+/_=-]/.test(value);
        if (tentative && value.length % 4) continue;
      }
      const url = /[-_]/.test(value);
      if (url && /[+/]/.test(value)) continue;
      encoding = url ? 'base64url' : 'base64';
      base64 = true;
      if (!BASE64_RE.test(value)) {
        diagnostic(`Skipped invalid Base64 literal at offset ${start}`);
        continue;
      }
      const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
      decodedLength = Math.floor(value.length / 4 * 3) - padding;
    }
    if (decodedStrings.length >= MAX_ITEMS) {
      diagnostic('Decoded string count limit reached');
      break;
    }
    const label = base64 ? 'Base64' : encoding;
    if (decodedLength > MAX_LITERAL_BYTES) {
      diagnostic(
        `${label} literal at offset ${start} exceeds the 256 KiB decoded limit`,
      );
      continue;
    }
    if (totalBytes + decodedLength > MAX_TOTAL_BYTES) {
      diagnostic(
        `Skipped ${label} literal at offset ${start}: 1 MiB aggregate decoded limit reached`,
      );
      continue;
    }
    let decodedBytes;
    if (base64) {
      const text = encoding === 'base64url' ? value.replaceAll('-', '+').replaceAll('_', '/') : value;
      decodedBytes = decodeBase64(text.padEnd(Math.ceil(text.length / 4) * 4, '='));
    } else {
      decodedBytes = decodeHex(value, encoding === 'percent');
    }
    let decoded;
    try {
      decoded = decoder.decode(decodedBytes);
    } catch {
      if (tentative) continue;
      diagnostic(
        `Skipped ${label} literal at offset ${start}: decoded value is not valid UTF-8`,
      );
      continue;
    }
    if (tentative && !/[(){};=]/.test(decoded)) continue;
    if (!isPrintable(decoded)) {
      if (tentative) continue;
      diagnostic(
        `Skipped ${label} literal at offset ${start}: decoded value is not printable text`,
      );
      continue;
    }
    totalBytes += decodedBytes.length;
    decodedStrings.push({
      value,
      decoded,
      encoding,
      location: { start, end },
    });
  }

  for (const entry of skipped.values()) {
    if (diagnostics.length >= MAX_DIAGNOSTICS) break;
    diagnostics.push(entry.count > 1 ? `${entry.first} (${entry.count} similar literals)` : entry.first);
  }
  return { decodedStrings, diagnostics };
}
