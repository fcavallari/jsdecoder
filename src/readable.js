import { format } from 'prettier/standalone';
import * as babel from 'prettier/plugins/babel';
import * as estree from 'prettier/plugins/estree';
import { parseProgram, parseScript } from './parse.js';

// endOfLine 'auto': each piece keeps its own line endings, so CRLF input stays CRLF.
const OPTIONS = { parser: 'babel', plugins: [babel, estree], printWidth: 100, endOfLine: 'auto' };

// What may differ between two spellings of one program: positions, and a literal's raw text.
const IGNORED = new Set(['start', 'end', 'loc', 'range']);
// Lists of statements, where prettier drops a stray `;` (an empty statement that does nothing).
const STATEMENT_LISTS = { Program: 'body', BlockStatement: 'body', StaticBlock: 'body', SwitchCase: 'consequent' };
// Nodes whose plain key prettier may unquote: `{'a': 1}` is printed `{ a: 1 }`, `'1'` as `1`.
const KEYED = new Set(['Property', 'MethodDefinition', 'PropertyDefinition']);

const keyName = (key) => (key.type === 'Identifier' ? key.name : key.type === 'Literal' ? String(key.value) : key);

// The parts of one node, or of a plain object inside one, that carry meaning.
function view(node) {
  // `a && (b && c)` and `(a && b) && c` evaluate the same operands in the same order, and prettier
  // regroups such chains; so a chain of one logical operator is compared as its list of operands.
  if (node.type === 'LogicalExpression') {
    const operands = [];
    const pending = [node];
    while (pending.length) {
      const item = pending.pop();
      if (item.type === 'LogicalExpression' && item.operator === node.operator) pending.push(item.right, item.left);
      else operands.push(item);
    }
    return { type: node.type, operator: node.operator, operands };
  }
  const parts = {};
  for (const key of Object.keys(node)) if (!IGNORED.has(key)) parts[key] = node[key];
  if (node.type === 'Literal') {
    delete parts.raw;
    // A regex is compared by its source and its set of flags, which prettier sorts, not the RegExp
    // object; a bigint by its value.
    if (node.regex) {
      parts.value = undefined;
      parts.regex = { pattern: node.regex.pattern, flags: [...node.regex.flags].sort().join('') };
    }
    delete parts.bigint;
  }
  const list = STATEMENT_LISTS[node.type];
  if (list && Array.isArray(node[list])) parts[list] = node[list].filter((statement) => statement.type !== 'EmptyStatement');
  if (KEYED.has(node.type) && !node.computed && node.key) parts.key = keyName(node.key);
  return parts;
}

/** Whether two trees from parseProgram describe the same program. Walks both at once and stops at the first difference. */
export function sameProgram(first, second) {
  const pending = [[first, second]];
  while (pending.length) {
    const [a, b] = pending.pop();
    if (a === b) continue;
    if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
    if (Array.isArray(a) !== Array.isArray(b)) return false;
    if (Array.isArray(a)) {
      if (a.length !== b.length) return false;
      for (let index = 0; index < a.length; index++) pending.push([a[index], b[index]]);
      continue;
    }
    const left = view(a);
    const right = view(b);
    const keys = Object.keys(left);
    if (keys.length !== Object.keys(right).length) return false;
    for (const key of keys) {
      if (!Object.hasOwn(right, key)) return false;
      pending.push([left[key], right[key]]);
    }
  }
  return true;
}

// Whether code that parsed as a module also parses as a classic script; the script tree, or null.
function asScript(code, layer) {
  try {
    return parseScript(code, layer);
  } catch (error) {
    if (error instanceof SyntaxError) return null;
    throw error;
  }
}

// Formats one piece. The result is kept only when the analyzer's own parser reads it as the same program
// it read in the original, and, when the original is also a valid classic script, only when it reads as
// the same script too: the analyzer reads module first, but a page or an eval layer runs as a script, and
// the two can differ (`await(x)` is a call in a script; `<!--` starts a comment only in a script).
// Otherwise, or if anything fails, the original text is returned.
async function formatPiece(code, layer) {
  if (!code.trim()) return code;
  try {
    const formatted = (await format(code, OPTIONS)).trimEnd();
    if (formatted === code) return code;
    const original = parseProgram(code, layer);
    if (!sameProgram(original, parseProgram(formatted, layer))) return code;
    // A tree read as a script was compared as one above (sourceType is part of the comparison).
    if (original.sourceType === 'script') return formatted;
    const script = asScript(code, layer);
    if (!script) return formatted;
    return sameProgram(script, parseScript(formatted, layer)) ? formatted : code;
  } catch {
    return code;
  }
}

/**
 * Formats `deobfuscated` ({ code, changed, layers }) one piece at a time: the main code first, then each
 * layer in order. `onPiece({ index, code })` is called as each piece is done; index -1 is the main code
 * and 0..n-1 are the layers. The main code is formatted only when `inputKind` is 'javascript' or
 * 'javascript-url'; an HTML page's code is left as analyze built it, and no main piece is handed back.
 * Returns a new object; a piece that does not parse, or would not mean the same, keeps its original text.
 */
export async function formatEach(deobfuscated, inputKind, onPiece = () => {}) {
  let { code } = deobfuscated;
  if (inputKind === 'javascript' || inputKind === 'javascript-url') {
    code = await formatPiece(code, false);
    onPiece({ index: -1, code });
  }
  const layers = [];
  for (const [index, layer] of deobfuscated.layers.entries()) {
    layers.push({ ...layer, code: await formatPiece(layer.code, true) });
    onPiece({ index, code: layers[index].code });
  }
  return { ...deobfuscated, code, layers };
}

/**
 * Formats `deobfuscated` for people to read; see formatEach. `inputKind` is the report's `input.kind`.
 * This runs in-process: for untrusted input, run it in a worker that can be ended, as the CLI does.
 */
export function formatReadable(deobfuscated, inputKind) {
  return formatEach(deobfuscated, inputKind);
}
