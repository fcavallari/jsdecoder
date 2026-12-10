import { format } from 'prettier/standalone';
import * as babel from 'prettier/plugins/babel';
import * as estree from 'prettier/plugins/estree';

// endOfLine 'auto': each piece keeps its own line endings (so CRLF input stays CRLF), while the section headers and separators analyze writes are LF.
const OPTIONS = { parser: 'babel', plugins: [babel, estree], printWidth: 100, endOfLine: 'auto' };

// An HTML page's code is a set of scripts, each introduced by a header line.
const SECTION_BREAK = /\n\n(?=\/\/ [^\n]*, line \d+(?:\n|$))/;
const SECTION_HEADER = /^(\/\/ [^\n]*, line \d+)(?:\n([\s\S]*))?$/;

async function formatPiece(code) {
  if (!code.trim()) return code;
  try {
    return (await format(code, OPTIONS)).trimEnd();
  } catch {
    return code;
  }
}

async function formatSection(section) {
  const header = SECTION_HEADER.exec(section);
  if (!header) return formatPiece(section);
  const [, line, body = ''] = header;
  return body.trim() ? `${line}\n${await formatPiece(body)}` : line;
}

async function formatCode(code) {
  return (await Promise.all(code.split(SECTION_BREAK).map(formatSection))).join('\n\n');
}

/**
 * Format `deobfuscated` ({ code, changed, layers }) for people to read.
 * Returns a new object; a piece that does not parse keeps its original text.
 */
export async function formatReadable(deobfuscated) {
  const [code, layers] = await Promise.all([
    formatCode(deobfuscated.code),
    Promise.all(deobfuscated.layers.map(async (layer) => ({ ...layer, code: await formatPiece(layer.code) }))),
  ]);
  return { ...deobfuscated, code, layers };
}
