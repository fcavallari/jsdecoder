// Injected JavaScript is often found inside a PHP file: between the PHP blocks as plain markup, or
// printed by them with echo. PHP is not run or interpreted here. Its blocks are only walked far enough
// to know where they end and which quoted strings they print.

const OPEN = /<\?(?:php(?=[\s]|$)|=|(?=\s))/gi;
const PRINTS = /^(?:echo|print)$/i;
const DOUBLE_ESCAPES = { n: '\n', t: '\t', r: '\r', v: '\v', e: '\x1b', f: '\f', '\\': '\\', $: '$', '"': '"' };

const unescapeSingle = (text) => text.replace(/\\([\\'])/g, '$1');
const unescapeDouble = (text) => text.replace(/\\(?:([0-7]{1,3})|x([0-9a-fA-F]{1,2})|u\{([0-9a-fA-F]{1,6})\}|([^]))/g, (match, octal, hex, point, other) => {
  if (octal !== undefined) return String.fromCharCode(parseInt(octal, 8) & 0xff);
  if (hex !== undefined) return String.fromCharCode(parseInt(hex, 16));
  if (point !== undefined) { const code = parseInt(point, 16); return code <= 0x10ffff ? String.fromCodePoint(code) : match; }
  return DOUBLE_ESCAPES[other] ?? match;
});
const blank = (text) => text.replace(/[^\n\r]/g, ' ');

/**
 * The scripts in the markup of a PHP file, given what readPhp made of it. Two readings are joined, so
 * that neither can be used to hide a script from the other:
 *   with the PHP blocks blanked out, which finds the scripts between them even when PHP text in a
 *   block holds a stray quote or angle bracket that would swallow them;
 *   of the text as it stands, which is what a browser handed the file would see, so a "<?php" planted
 *   in a page cannot blank out the script that follows it.
 * A script found only by the second reading lies in or across PHP text. It is marked maybePhp: it is
 * analysed if it parses as JavaScript and passed over, not reported as broken, if it does not.
 */
export function phpScripts(source, php, extract) {
  const clean = extract(php.markup);
  const plain = extract(source);
  const known = new Set(clean.chunks.map((chunk) => `${chunk.base}:${chunk.end}`));
  // One that overlaps a script of the first reading is that script with PHP text around it, and is left out.
  const overlaps = (chunk) => clean.chunks.some((other) => chunk.base < other.end && other.base < chunk.end);
  const extra = plain.chunks.filter((chunk) => !known.has(`${chunk.base}:${chunk.end}`) && !overlaps(chunk)).map((chunk) => ({ ...chunk, maybePhp: true }));
  return {
    chunks: [...clean.chunks, ...extra].sort((a, b) => a.base - b.base),
    externalScripts: [...new Set([...clean.externalScripts, ...plain.externalScripts])],
    externalScriptReferences: [...(clean.externalScriptReferences ?? []), ...(plain.externalScriptReferences ?? [])],
    elements: clean.elements,
    ambiguous: clean.ambiguous,
  };
}

/** True for text that should be read as a PHP file: it opens with a PHP tag. */
export function startsLikePhp(source) {
  return /^(?:﻿)?(?:#![^\n]*\n)?\s*<\?(?:php\b|=|\s)/i.test(source);
}

/**
 * Splits a PHP file into what a JavaScript reader can use:
 *   markup  the source with every PHP block blanked out, the same length, so offsets and lines still match;
 *   printed the quoted text the blocks print with echo or print, plus any quoted text that holds a script tag.
 * Returns undefined when the text has no PHP block.
 */
export function readPhp(source) {
  OPEN.lastIndex = 0;
  if (!OPEN.test(source)) return undefined;
  let markup = '';
  const printed = [];
  let at = 0;
  OPEN.lastIndex = 0;
  for (let open = OPEN.exec(source); open; open = OPEN.exec(source)) {
    markup += source.slice(at, open.index);
    let cursor = open.index + open[0].length;
    let printing = open[0].endsWith('=');
    let run = ''; // what one echo statement prints, pieces joined as PHP would join them
    const flush = () => { if (run) printed.push(run); run = ''; };
    const keep = (value) => {
      if (printing) run += value;
      else if (/<\/?script\b|javascript:/i.test(value)) printed.push(value);
    };
    let closed = false;
    while (cursor < source.length) {
      const char = source[cursor];
      if (char === '?' && source[cursor + 1] === '>') { cursor += 2; closed = true; break; }
      if (char === "'" || char === '"') {
        let end = cursor + 1;
        while (end < source.length && source[end] !== char) end += source[end] === '\\' ? 2 : 1;
        const body = source.slice(cursor + 1, Math.min(end, source.length));
        keep(char === "'" ? unescapeSingle(body) : unescapeDouble(body));
        cursor = end + 1;
      } else if (char === '#' || (char === '/' && source[cursor + 1] === '/')) {
        // A line comment ends at the line end, or at the closing tag, which still closes the block.
        while (cursor < source.length && source[cursor] !== '\n' && !(source[cursor] === '?' && source[cursor + 1] === '>')) cursor++;
      } else if (char === '/' && source[cursor + 1] === '*') {
        const end = source.indexOf('*/', cursor + 2);
        cursor = end < 0 ? source.length : end + 2;
      } else if (char === '<' && source.startsWith('<<<', cursor)) {
        const label = /^<<<[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1[ \t]*\r?\n/.exec(source.slice(cursor, cursor + 200));
        if (!label) { cursor += 3; continue; }
        const from = cursor + label[0].length;
        const close = new RegExp(`^[ \\t]*${label[2]}\\b`, 'm');
        const found = close.exec(source.slice(from));
        const end = found ? from + found.index : source.length;
        const body = source.slice(from, end).replace(/\r?\n$/, '');
        keep(label[1] === "'" ? body : unescapeDouble(body));
        cursor = found ? end + found[0].length : source.length;
      } else if (/[A-Za-z_]/.test(char)) {
        let end = cursor + 1;
        while (end < source.length && /[A-Za-z0-9_]/.test(source[end])) end++;
        if (PRINTS.test(source.slice(cursor, end)) && source[cursor - 1] !== '$' && source[cursor - 1] !== '>') { flush(); printing = true; }
        cursor = end;
      } else {
        if (char === ';') { flush(); printing = false; }
        cursor++;
      }
    }
    flush();
    markup += blank(source.slice(open.index, cursor));
    at = cursor;
    OPEN.lastIndex = cursor;
    if (!closed) break;
  }
  markup += source.slice(at);
  // Consecutive echo statements build one page, so what they print is read as one text.
  return { markup, printed: printed.join('\n') };
}
