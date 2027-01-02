import { tokenizer } from 'acorn';
import { parseProgram } from './parse.js';
import { extractScripts, startsLikeHtml } from './html.js';
import { validateSource } from './validate.js';
import { copyEscapeOffset, sourceLocation, syntaxDiagnostic, codeFrame } from './syntax-diagnostics.js';

const MAX_EDITS = 256;
const MAX_SCANNED = 8 * 1024 * 1024;
const MAX_ERRORS = 32;

// Valid JavaScript is never treated as markup, even when its strings contain <script>.
function chunksOf(source) {
  try {
    parseProgram(source, false);
    return {valid: true, chunks: [{code: source, base: 0, end: source.length, exact: true}]};
  } catch (error) {
    if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
  }
  if (startsLikeHtml(source) || /^\s*\\<script\b/i.test(source)) {
    const input = extractScripts(source);
    if (input.chunks.length || input.tags) return {html: true, chunks: input.chunks};
  }
  return {chunks: [{code: source, base: 0, end: source.length, exact: true}]};
}

// All edits delete one backslash. Offset at a deletion maps to the surviving character after it.
export function originalCopyOffset(edits, offset) {
  let original = offset;
  for (const edit of edits) {
    if (edit.start > original) break;
    original++;
  }
  return original;
}

function applyEdits(source, edits) {
  const pieces = [];
  let cursor = 0;
  for (const edit of edits) {
    pieces.push(source.slice(cursor, edit.start));
    cursor = edit.end;
  }
  pieces.push(source.slice(cursor));
  return pieces.join('');
}

/** Explicit, bounded copy-escape cleanup. Keeps literals as tokenized, and never invents syntax. */
export function cleanCopyEscapes(source, options = {}) {
  validateSource(source, options);
  const input = chunksOf(source);
  const lowerSource = input.html ? source.toLowerCase() : undefined;
  const edits = [];
  let scanned = 0, limited = false;
  const add = (start, kind) => {
    if (edits.some(edit => edit.start === start)) return;
    if (edits.length >= MAX_EDITS) { limited = true; return; }
    edits.push({start, end: start + 1, before: '\\', after: '', kind, location: sourceLocation(source, start)});
  };
  if (!input.valid) for (const chunk of input.chunks) {
    // Entity-decoded handlers and other approximate extractions cannot be edited at exact source offsets.
    if (!chunk.exact) continue;
    const localEdits = [];
    let code = chunk.code;
    for (;;) {
      if (edits.length >= MAX_EDITS || scanned + code.length > MAX_SCANNED) { limited = true; break; }
      scanned += code.length;
      try {
        // The lexer, unlike a punctuation replacement regex, preserves quoted strings, regexes,
        // comments and template text, including when later code has a missing bracket or brace.
        const lexer = tokenizer(code, {ecmaVersion: 'latest', allowHashBang: true});
        while (lexer.getToken().type.label !== 'eof') { /* read data only */ }
        break;
      } catch (error) {
        if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
        const offset = copyEscapeOffset(code, error);
        if (offset === undefined) break;
        const original = originalCopyOffset(localEdits, offset);
        add(chunk.base + original, /[\r\n\u2028\u2029]/.test(code[offset + 1] ?? '\n') ? 'line-marker' : 'punctuation');
        localEdits.push({start: original});
        localEdits.sort((a, b) => a.start - b.start);
        code = code.slice(0, offset) + code.slice(offset + 1);
      }
    }
    if (input.html) {
      const open = lowerSource.lastIndexOf('<script', chunk.base);
      if (open > 0 && source[open - 1] === '\\') add(open - 1, 'html-wrapper');
      if (/^<\/script\s*>/i.test(source.slice(chunk.end, chunk.end + 32))) {
        const closeEnd = source.indexOf('>', chunk.end) + 1;
        if (source[closeEnd] === '\\' && /^(?:[\r\n\u2028\u2029]|$)/.test(source.slice(closeEnd + 1, closeEnd + 2))) add(closeEnd, 'line-marker');
      }
    }
  }
  edits.sort((a, b) => a.start - b.start);
  const code = applyEdits(source, edits);
  const syntaxErrors = [];
  let errorsTruncated = false;
  for (const chunk of chunksOf(code).chunks) {
    try { parseProgram(chunk.code, Boolean(chunk.body)); }
    catch (error) {
      if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
      if (syntaxErrors.length >= MAX_ERRORS) { errorsTruncated = true; continue; }
      const diagnostic = syntaxDiagnostic(chunk.code, error);
      if (chunk.exact) {
        diagnostic.location = sourceLocation(code, chunk.base + diagnostic.location.start);
        diagnostic.frame = codeFrame(code, diagnostic.location.start);
        diagnostic.originalLocation = sourceLocation(source, originalCopyOffset(edits, diagnostic.location.start));
      } else diagnostic.approximate = true;
      syntaxErrors.push(diagnostic);
    }
  }
  return {code, changed: edits.length > 0, edits, parsed: !syntaxErrors.length && !errorsTruncated,
    syntaxErrors, ...(limited && {limited: true}), ...(errorsTruncated && {syntaxErrorsTruncated: true})};
}
