import { validateSource } from './validate.js';
import { formatEach, formatPiece } from './readable.js';
import { extractScripts, startsLikeHtml } from './html.js';
import { parseProgram } from './parse.js';
import { cleanCopyEscapes } from './copy-cleanup.js';

export { validateSource };

export async function beautify(source) {
  validateSource(source);
  if (!startsLikeHtml(source)) return formatPiece(source, false, false);
  // A classic script can start with an HTML comment. Treat valid JS as one piece.
  try {
    parseProgram(source, false);
    return formatPiece(source, false, false);
  } catch {
    if (/<\?|<(?:textarea|title|style|xmp|iframe|noembed|plaintext)\b/i.test(source)) return source;
  }
  let output = '';
  let cursor = 0;
  for (const { exact, label, base, end, code } of extractScripts(source).chunks) {
    if (!exact || label !== '<script>' || !/^<\/script\s*>/i.test(source.slice(end, end + 32))) continue;
    const formatted = await formatPiece(code, false);
    // A changed spelling must never introduce an HTML script boundary.
    if (formatted === code || /<\/?script|<!--/i.test(formatted)) continue;
    output += source.slice(cursor, base) + formatted;
    cursor = end;
  }
  return output + source.slice(cursor);
}

/** Both worker hosts use index -1 for the main source and nonnegative indices for layers. */
export async function formatWorkerRequest({ deobfuscated, inputKind, options }, onPiece) {
  if (inputKind === 'clean-source') {
    const cleanup = cleanCopyEscapes(deobfuscated.code);
    onPiece({index: -1, code: cleanup.code, cleanup});
  } else if (inputKind === 'source') {
    onPiece({ index: -1, code: await beautify(deobfuscated.code) });
  } else {
    await formatEach(deobfuscated, inputKind, onPiece, options);
  }
}
