// Finds the JavaScript inside what was pasted: a plain script, an HTML document or fragment, or a
// javascript: URL. HTML is scanned as text; it is never handed to a DOM parser.

const ENTITIES = { quot: '"', amp: '&', lt: '<', gt: '>', apos: "'", nbsp: ' ' };
const SCRIPT_TYPES = /^(|module|text\/javascript|application\/javascript|text\/ecmascript|application\/ecmascript|text\/jscript)$/i;
const HTML_START = /^\s*(<!doctype|<!--|<[a-z][a-z0-9-]*[\s>/])/i;

function decodeEntities(text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);?/gi, (match, body) => {
    if (body[0] === '#') {
      const code = body[1].toLowerCase() === 'x' ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
    }
    return ENTITIES[body.toLowerCase()] ?? match;
  });
}

function attribute(tag, attributeName) {
  const match = new RegExp(`\\s${attributeName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
  return match ? decodeEntities(match[1] ?? match[2] ?? match[3]) : undefined;
}

export function looksLikeHtml(text) {
  return HTML_START.test(text) || /<script[\s>]/i.test(text);
}

/**
 * Splits pasted text into the scripts it contains.
 * Each chunk has `code`, the offset `base` where that code starts in the pasted text, and `exact`, which is
 * false when the code had to be decoded (entities, percent escapes) and offsets inside it no longer line up.
 */
export function extractScripts(text) {
  const url = /^\s*javascript:/i.exec(text);
  if (url) {
    const raw = text.slice(url[0].length);
    let code = raw;
    try { code = decodeURIComponent(raw); } catch { /* keep the raw text */ }
    return { kind: 'javascript-url', chunks: [{ code, base: url[0].length, end: text.length, exact: code === raw, label: 'javascript: URL' }], externalScripts: [] };
  }

  const chunks = [];
  const externalScripts = [];
  // Script bodies are blanked out before attributes are scanned, so markup inside a script is not read as tags.
  const maskedParts = [];
  let maskedUpTo = 0;
  const scripts = /<script\b([^>]*)>([\s\S]*?)(?:<\/script\s*>|$)/gi;
  for (let match = scripts.exec(text); match; match = scripts.exec(text)) {
    const attributes = ` ${match[1]}`;
    const src = attribute(attributes, 'src');
    if (src) externalScripts.push(src);
    const base = match.index + match[0].indexOf('>') + 1;
    const body = match[2];
    if (body.trim() && SCRIPT_TYPES.test(attribute(attributes, 'type') ?? '')) {
      chunks.push({ code: body, base, end: base + body.length, exact: true, label: '<script>' });
    }
    maskedParts.push(text.slice(maskedUpTo, base), ' '.repeat(body.length));
    maskedUpTo = base + body.length;
    if (match[0].length === 0) scripts.lastIndex++;
  }
  maskedParts.push(text.slice(maskedUpTo));
  const masked = maskedParts.join('');

  const tags = /<[a-z][^<>]*>/gi;
  for (let tag = tags.exec(masked); tag; tag = tags.exec(masked)) {
    const attributes = /\s([a-z][a-z0-9-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
    for (let match = attributes.exec(tag[0]); match; match = attributes.exec(tag[0])) {
      const raw = match[2] ?? match[3] ?? match[4] ?? '';
      const quote = match[2] !== undefined || match[3] !== undefined ? 1 : 0;
      const base = tag.index + match.index + match[0].length - raw.length - quote;
      const decoded = decodeEntities(raw);
      const attributeName = match[1].toLowerCase();
      if (/^on[a-z]+$/.test(attributeName) && decoded.trim()) {
        chunks.push({ code: decoded, base, end: base + raw.length, exact: decoded === raw, label: `${attributeName} handler` });
      } else if (/^\s*javascript:/i.test(decoded)) {
        const skip = /^\s*javascript:/i.exec(decoded)[0].length;
        chunks.push({ code: decoded.slice(skip), base: base + skip, end: base + raw.length, exact: decoded === raw, label: `javascript: URL in ${attributeName}` });
      }
    }
  }

  chunks.sort((a, b) => a.base - b.base);
  return { kind: 'html', chunks, externalScripts };
}
