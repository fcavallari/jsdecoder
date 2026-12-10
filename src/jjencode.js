// JJEncode writes a script using only symbols: it builds a table of digits and letters on one variable,
// then spells the payload as a sum of table entries and quoted punctuation, and runs the result through
// the Function constructor. The table is the same in every output, so the payload is read here by
// looking each term up in it. Nothing is evaluated.

const MAX_PAYLOAD = 1024 * 1024;
// What every JJEncode output starts with, written for the variable $ and without spaces.
const HEADER = '$=~[];$={___:++$,$$$$:(![]+"")[$],__$:++$,$_$_:(![]+"")[$],_$_:++$,$_$$:({}+"")[$],$$_$:($[$]+"")[$],_$$:++$,$$$_:(!""+"")[$],$__:++$,$_$:++$,$$__:({}+"")[$],$$_:++$,$$$:++$,$___:++$,$__$:++$};' +
  '$.$_=($.$_=$+"")[$.$_$]+($._$=$.$_[$.__$])+($.$$=($.$+"")[$.__$])+((!$)+"")[$._$$]+($.__=$.$_[$.$$_])+($.$=(!""+"")[$.__$])+($._=(!""+"")[$._$_])+$.$_[$.$_$]+$.__+$._$+$.$;' +
  '$.$$=$.$+(!""+"")[$._$$]+$.__+$._+$.$+$.$$;$.$=($.___)[$.$_][$.$_];';
const TABLE = {
  ___: '0', __$: '1', _$_: '2', _$$: '3', $__: '4', $_$: '5', $$_: '6', $$$: '7', $___: '8', $__$: '9',
  $_$_: 'a', $_$$: 'b', $$__: 'c', $$_$: 'd', $$$_: 'e', $$$$: 'f',
  _$: 'o', __: 't', _: 'u', $_: 'constructor', $$: 'return',
};
// (![]+"")[n] and its relatives: a character picked out of the text of a built-in value.
const WORDS = [
  [/^\(!\[\]\+""\)$/, 'false'], [/^\(!""\+""\)$/, 'true'], [/^\(\{\}\+""\)$/, '[object Object]'],
  [/^\(\(!V\)\+""\)$/, 'false'], [/^\(V\[V\]\+""\)$/, 'undefined'],
];
const SIMPLE_ESCAPES = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', 0: '\0' };

/** The terms of a sum, split at the plus signs that are not inside a string or a bracket. */
function terms(text) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (char === '"') {
      index++;
      while (index < text.length && text[index] !== '"') index += text[index] === '\\' ? 2 : 1;
      if (index >= text.length) return undefined;
    } else if (char === '(' || char === '[') depth++;
    else if (char === ')' || char === ']') depth--;
    else if (char === '+' && depth === 0) { out.push(text.slice(start, index)); start = index + 1; }
  }
  out.push(text.slice(start));
  return out;
}

/** What a JavaScript string literal with this text between its quotes would hold. */
function unescape(body) {
  return body.replace(/\\(?:([0-3]?[0-7]{1,2})|x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|([^]))/g, (_match, octal, hex, unit, point, other) => {
    if (octal !== undefined && !(octal === '0')) return String.fromCharCode(parseInt(octal, 8));
    if (hex !== undefined) return String.fromCharCode(parseInt(hex, 16));
    if (unit !== undefined) return String.fromCharCode(parseInt(unit, 16));
    if (point !== undefined) { const code = parseInt(point, 16); return code <= 0x10ffff ? String.fromCodePoint(code) : ''; }
    const char = other ?? '0';
    return char === '\n' ? '' : SIMPLE_ESCAPES[char] ?? char;
  });
}

/** The script a JJEncode blob runs, or undefined when the text is not one this reads. */
export function decodeJJEncode(source) {
  if (typeof source !== 'string' || source.length > 4 * MAX_PAYLOAD) return undefined;
  // The blob may sit inside other code, such as an event handler; it is read from where it starts.
  const dense = source.replace(/\s+/g, '');
  // Found by its fixed part, then the name before it is read backwards, so long words cost nothing.
  const mark = dense.indexOf('=~[];');
  let from = mark;
  while (from > 0 && mark - from < 64 && /[\w$]/.test(dense[from - 1])) from--;
  if (mark < 0 || from === mark) return undefined;
  const text = dense.slice(from);
  const variable = dense.slice(from, mark);
  // The terms are looked up in the standard table, so the blob must build exactly that table. One
  // changed entry would make every lookup here spell a text the blob does not run.
  const header = HEADER.replace(/(?<![\w$.])\$(?![\w$:])/g, () => variable);
  if (!text.startsWith(header)) return undefined;
  const v = variable.replace(/\$/g, '\\$');
  // V.$(V.$(V.$$+"\""+ payload +"\"")())();
  const call = new RegExp(`${v}\\.\\$\\(${v}\\.\\$\\(${v}\\.\\$\\$\\+"\\\\""\\+`).exec(text);
  // Nothing may come between the table and the call that uses it: a statement there could change an entry.
  if (!call || call.index !== header.length) return undefined;
  const begin = call.index + call[0].length;
  const end = text.indexOf('+"\\"")())()', begin);
  if (end < 0) return undefined;
  const parts = terms(text.slice(begin, end));
  if (!parts) return undefined;

  const entry = new RegExp(`^${v}\\.([_$]+)$`);
  const picked = new RegExp(`^(.+)\\[${v}\\.([_$]+)\\]$`);
  let body = '';
  for (const part of parts) {
    let value;
    const named = entry.exec(part);
    const pick = picked.exec(part);
    if (part.startsWith('"') && part.endsWith('"') && part.length >= 2) {
      // The quoted pieces are themselves string literals: "\\" is one backslash of the payload's own text.
      value = unescape(part.slice(1, -1));
    } else if (named) {
      value = TABLE[named[1]];
    } else if (pick) {
      const index = Number(TABLE[pick[2]]);
      const word = WORDS.find(([shape]) => new RegExp(shape.source.replace(/V/g, v)).test(pick[1]))?.[1];
      value = word && Number.isInteger(index) ? word[index] : undefined;
    }
    if (value === undefined) return undefined;
    body += value;
    if (body.length > MAX_PAYLOAD) return undefined;
  }
  // What was assembled is the inside of: return "…" — so its escapes are read once more.
  return unescape(body);
}
