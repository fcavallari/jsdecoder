const MAX_LITERAL_BYTES = 256 * 1024;
const MAX_TOTAL_BYTES = 1024 * 1024;
const QUOTED_TEXT_RE = /(['"])([^'"\\\r\n]{8,})\1/g;
const BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const decoder = new TextDecoder("utf-8", { fatal: true });

function isPrintable(text) {
  return !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/u.test(text);
}

export function decodeStaticStrings(source) {
  if (typeof source !== "string") {
    throw new TypeError("source must be a string");
  }
  const decodedStrings = [];
  const diagnostics = [];
  let totalBytes = 0;

  for (const match of source.matchAll(QUOTED_TEXT_RE)) {
    const value = match[2];
    if (!/[A-Za-z0-9+/=_!-]{8,}/.test(value)) continue;
    const start = match.index + 1;
    const end = start + value.length;
    if (Buffer.byteLength(value, "utf8") > (MAX_LITERAL_BYTES * 4) / 3 + 4) {
      diagnostics.push(
        `Base64 literal at offset ${start} exceeds the 256 KiB decoded limit`,
      );
      continue;
    }
    if (!BASE64_RE.test(value) || value.length % 4 !== 0) {
      diagnostics.push(`Skipped invalid Base64 literal at offset ${start}`);
      continue;
    }
    const decodedBytes = Buffer.from(value, "base64");
    if (decodedBytes.length > MAX_LITERAL_BYTES) {
      diagnostics.push(
        `Base64 literal at offset ${start} exceeds the 256 KiB decoded limit`,
      );
      continue;
    }
    if (totalBytes + decodedBytes.length > MAX_TOTAL_BYTES) {
      diagnostics.push(
        `Skipped Base64 literal at offset ${start}: 1 MiB aggregate decoded limit reached`,
      );
      continue;
    }
    let decoded;
    try {
      decoded = decoder.decode(decodedBytes);
    } catch {
      diagnostics.push(
        `Skipped Base64 literal at offset ${start}: decoded value is not valid UTF-8`,
      );
      continue;
    }
    if (!isPrintable(decoded)) {
      diagnostics.push(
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
