// Script copied out of a database dump is stored text, not script: MySQL writes quotes, backslashes and
// line breaks as backslash escapes (\" \' \\ \r \n), JSON adds \/ and \uXXXX, and WordPress keeps widget and
// option content inside PHP serialize() output. Such text is unescaped here, the way the database would read
// it back, and kept only when that lets more of it be read as script than before. PHP's serialize framing
// is not parsed: it lies outside the script tags and is passed over like any other text in a page.

const ESCAPE = /\\(?:u([0-9a-fA-F]{4})|(["'\\/nrt0Z]))/g;
const SIMPLE = { '"': '"', "'": "'", '\\': '\\', '/': '/', n: '\n', r: '\r', t: '\t', 0: '\0', Z: '\x1a' };
// What stored text shows that a script does not: an escaped quote or a line break written out.
const ESCAPED = /\\["'nr]/;
const SERIALIZED = /(?:^|[;{}])s:\d+:"|(?:^|[;{}])a:\d+:\{/;
const SCRIPT_OPEN = /<script[\s>/]/i;
const SCRIPT_CLOSE = /<\/script[\s>/]/i;
const MAX_ROUNDS = 3;

/**
 * Undoes one level of backslash escapes in a single pass, so that a doubled backslash stays one backslash.
 * Any other backslash is kept as it is. `map[i]` is the offset in `text` that output character i came from,
 * and the last entry maps the end of the output to the end of the text.
 */
export function unescapeStored(text) {
  const map = new Int32Array(text.length + 1);
  let out = '';
  let at = 0;
  let size = 0;
  for (const match of text.matchAll(ESCAPE)) {
    for (let index = at; index < match.index; index++) map[size++] = index;
    out += text.slice(at, match.index);
    out += match[1] !== undefined ? String.fromCharCode(parseInt(match[1], 16)) : SIMPLE[match[2]];
    map[size++] = match.index;
    at = match.index + match[0].length;
  }
  for (let index = at; index <= text.length; index++) map[size++] = index;
  out += text.slice(at);
  return { text: out, map: map.subarray(0, out.length + 1) };
}

/**
 * The scripts in stored text. A dump is often cut in the middle of a value, so text before a closing
 * script tag that no opening tag precedes is the end of a script whose start was cut off, and a script
 * still open where the text ends is one whose end was cut off.
 */
export function storedScripts(text, extract) {
  const close = SCRIPT_CLOSE.exec(text);
  const open = SCRIPT_OPEN.exec(text);
  const head = close && (!open || close.index < open.index) && text.slice(0, close.index).trim() ? close.index : 0;
  // The head is blanked, keeping offsets, so that markup written in its strings is not read as tags.
  const page = extract(head ? ' '.repeat(head) + text.slice(head) : text);
  const chunks = head ? [{ code: text.slice(0, head), base: 0, end: head, exact: true, label: '<script> cut off at the start' }, ...page.chunks] : page.chunks;
  const last = [...text.matchAll(/<(\/?)script[\s>/]/gi)].at(-1);
  return { ...page, chunks, cutAtStart: head > 0, cutAtEnd: Boolean(last && !last[1]) };
}

/**
 * Unwraps text stored the way a database keeps it, or returns undefined when it is not that or unwrapping
 * would read no more of it. Only for text that does not parse as a script: one that does is read as it is,
 * whatever escapes its strings hold. `parses(code, body)` says whether code parses; `extract` is extractScripts.
 * Returns `{ text, map, rounds, serialized, input }`: `map` takes an offset in `text` to one in the source,
 * and `input` is the page reading of `text`, or undefined when `text` parses as a script.
 */
export function unwrapStored(source, { parses, extract, looksLikeHtml }) {
  // The scripts a reading of the text could parse.
  const readable = (text, stored) => {
    if (stored && parses(text, false)) return { codes: [text] };
    if (!looksLikeHtml(text) && !(stored && SCRIPT_CLOSE.test(text))) return { codes: [] };
    const input = stored ? storedScripts(text, extract) : extract(text);
    return { codes: input.chunks.filter((chunk) => parses(chunk.code, Boolean(chunk.body))).map((chunk) => chunk.code), input };
  };
  // A reading replaces the best one so far only if it parses more scripts and keeps every script that one
  // parsed, unescaped as the text was. Otherwise unescaping could split a script that read well, say one
  // that writes out "<\/script>", into several that do not, or undo escapes inside a script's own strings.
  let best = readable(source, false);
  let kept = best.codes;
  let current = { text: source, map: undefined };
  let found;
  for (let round = 1; round <= MAX_ROUNDS && ESCAPED.test(current.text); round++) {
    // Do not reinterpret a script that already parsed: its escapes belong to the script itself.
    if (kept.some((code) => unescapeStored(code).text !== code)) break;
    const next = unescapeStored(current.text);
    const map = current.map ? next.map.map((offset) => current.map[offset]) : next.map;
    current = { text: next.text, map };
    kept = kept.map((code) => unescapeStored(code).text);
    const reading = readable(current.text, true);
    const codes = new Set(reading.codes);
    if (reading.codes.length <= best.codes.length || !kept.every((code) => codes.has(code))) continue;
    best = reading;
    kept = reading.codes;
    found = { text: current.text, map, rounds: round, input: reading.input };
  }
  if (!found) return undefined;
  return { ...found, serialized: SERIALIZED.test(found.text) };
}
