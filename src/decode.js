import { validateSource } from './validate.js';
import { decodeBase64 } from './bytes.js';

const MAX_LITERAL_BYTES = 256 * 1024;
const MAX_TOTAL_BYTES = 1024 * 1024;
const MAX_ITEMS = 1024;
const MAX_DIAGNOSTICS = 32;
const QUOTED_TEXT_RE = /(['"])([^'"\\\r\n]{8,})\1/g;
const BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const decoder = new TextDecoder("utf-8", { fatal: true });

function isPrintable(text) {
  return !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/u.test(text);
}

export function decodeStaticStrings(source, options = {}) {
  validateSource(source, options);
  const decodedStrings = [];
  const diagnostics = [];
  let totalBytes = 0;
  const diagnostic = (message) => {
    if (diagnostics.length < MAX_DIAGNOSTICS) diagnostics.push(message);
  };

  for (const match of source.matchAll(QUOTED_TEXT_RE)) {
    const value = match[2];
    if (!/^[A-Za-z0-9+/=]+$/.test(value) ||
        !(value.length >= 128 ||
          (/[A-Z]/.test(value) && /[a-z]/.test(value) && /[0-9+/=]/.test(value)))) continue;
    if (decodedStrings.length >= MAX_ITEMS) {
      diagnostic('Decoded string count limit reached');
      break;
    }
    const start = match.index + 1;
    const end = start + value.length;
    if (!BASE64_RE.test(value) || value.length % 4 !== 0) {
      diagnostic(`Skipped invalid Base64 literal at offset ${start}`);
      continue;
    }
    const padding = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0;
    const decodedLength = (value.length / 4) * 3 - padding;
    if (decodedLength > MAX_LITERAL_BYTES) {
      diagnostic(
        `Base64 literal at offset ${start} exceeds the 256 KiB decoded limit`,
      );
      continue;
    }
    if (totalBytes + decodedLength > MAX_TOTAL_BYTES) {
      diagnostic(
        `Skipped Base64 literal at offset ${start}: 1 MiB aggregate decoded limit reached`,
      );
      continue;
    }
    const decodedBytes = decodeBase64(value);
    let decoded;
    try {
      decoded = decoder.decode(decodedBytes);
    } catch {
      diagnostic(
        `Skipped Base64 literal at offset ${start}: decoded value is not valid UTF-8`,
      );
      continue;
    }
    if (!isPrintable(decoded)) {
      diagnostic(
        `Skipped Base64 literal at offset ${start}: decoded value is not printable text`,
      );
      continue;
    }
    totalBytes += decodedBytes.length;
    decodedStrings.push({
      value,
      decoded,
      encoding: "base64",
      location: { start, end },
    });
  }

  return { decodedStrings, diagnostics };
}
