// Locations refer to UTF-16 source offsets, as Acorn and textarea selections do. Columns are zero-based.
const COPY_PUNCTUATION = '.<>()[\]{}*_!+-=,;:?&|#~';
const LINE_BREAK = /\r\n|[\r\n\u2028\u2029]/g;

export function sourceLocation(source, start, end = Math.min(source.length, start + 1)) {
  start = Math.max(0, Math.min(source.length, start));
  let line = 1, lineStart = 0;
  for (const match of source.matchAll(LINE_BREAK)) {
    if (match.index + match[0].length > start) break;
    line++;
    lineStart = match.index + match[0].length;
  }
  return {line, column: start - lineStart, start, end: Math.max(start, Math.min(source.length, end))};
}

export function copyEscapeOffset(code, error) {
  if (!/unicode escape sequence|unexpected character/i.test(error.message)) return undefined;
  const slash = code[error.pos - 1] === '\\' ? error.pos - 1 : code[error.pos] === '\\' ? error.pos : -1;
  if (slash < 0) return undefined;
  const next = code[slash + 1];
  return next === undefined || /[\r\n\u2028\u2029]/.test(next) || COPY_PUNCTUATION.includes(next) ? slash : undefined;
}

export function codeFrame(source, offset) {
  let start = offset, end = offset;
  while (start > 0 && offset - start < 80 && !/[\r\n\u2028\u2029]/.test(source[start - 1])) start--;
  while (end < source.length && end - offset < 80 && !/[\r\n\u2028\u2029]/.test(source[end])) end++;
  const clipped = start > 0 && !/[\r\n\u2028\u2029]/.test(source[start - 1]);
  return {text: (clipped ? '…' : '') + source.slice(start, end), caret: offset - start + Number(clipped)};
}

export function syntaxDiagnostic(code, error) {
  const copyOffset = copyEscapeOffset(code, error);
  const offset = copyOffset ?? Math.max(0, Math.min(code.length, error.pos ?? 0));
  const diagnostic = {
    message: String(error.message).replace(/\s*\(\d+:\d+\)$/, ''),
    location: sourceLocation(code, offset),
    frame: codeFrame(code, offset),
  };
  if (copyOffset !== undefined) {
    diagnostic.kind = 'copy-escape';
    diagnostic.hint = 'Possible copy/paste escape outside a literal. Preview Clean copy escapes; structural syntax errors are not repaired.';
  }
  return diagnostic;
}

export function frameText(frame) {
  return `${frame.text}\n${frame.text.slice(0, frame.caret).replace(/[^\t]/g, ' ')}^`;
}
