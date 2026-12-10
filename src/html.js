// Finds the JavaScript inside what was pasted: a plain script, an HTML document or fragment, or a
// javascript: URL. HTML is scanned as text; it is never handed to a DOM parser.

const ENTITIES = new Map(Object.entries({ quot: '"', amp: '&', lt: '<', gt: '>', apos: "'", nbsp: ' ' }));
// Every type a browser runs as JavaScript: the HTML standard's JavaScript MIME types, plus module.
const SCRIPT_TYPES = /^(|module|(?:text|application)\/(?:x-)?(?:java|ecma)script|text\/javascript1\.[0-5]|text\/jscript|text\/livescript)$/i;
const REMOTE = /^(?:https?:)?\/\/[^/\s]/i;
const MAX_ELEMENTS = 200;
const HTML_START =/^\s*(<!doctype|<!--|<[a-z][a-z0-9-]*[\s>/])/i;

/** True for text that opens the way a document does, which JavaScript can only do with an HTML comment. */
export function startsLikeHtml(text) {
  return HTML_START.test(text);
}

function decodeEntities(text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);?/gi, (match, body) => {
    if (body[0] === '#') {
      const code = body[1].toLowerCase() === 'x' ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
    }
    return ENTITIES.get(body.toLowerCase()) ?? match;
  });
}

export function looksLikeHtml(text) {
  return HTML_START.test(text) || /<script[\s>]/i.test(text);
}

/**
 * Splits pasted text into the scripts it contains.
 * Each chunk has `code`, the offset `base` where that code starts in the pasted text, and `exact`, which is
 * false when the code had to be decoded (entities, percent escapes) and offsets inside it no longer line up.
 */
export function extractScripts(text, depth = 0) {
  const url = /^\s*javascript:/i.exec(text);
  if (url) {
    const raw = text.slice(url[0].length);
    let code = raw;
    try { code = decodeURIComponent(raw); } catch { /* keep the raw text */ }
    return { kind: 'javascript-url', chunks: [{ code, base: url[0].length, end: text.length, exact: code === raw, label: 'javascript: URL' }], externalScripts: [] };
  }

  const chunks = [];
  const externalScripts = [];
  // Markup that acts without any script: a meta refresh to another site, a remote frame kept out of sight.
  const elements = [];
  let tags = 0;
  // Inside <noscript>, which browsers running scripts skip: tag managers park a hidden frame there. It
  // does not nest: the first closing tag ends it, however many were opened.
  let noscript = false;
  // Slices are lowercased one at a time: lowercasing the whole text can change its length and shift every offset.
  const SPACE = /[\s/]/;
  const COMMENT_END = /--!?>/g;
  const SCRIPT_END = /<\/script/gi;
  // One pass over the text, tag by tag, the way a browser's tokenizer reads it: a quoted attribute value
  // may hold < and >, attributes may be separated by /, and a script's body runs to its closing tag.
  // Every position is visited once, so text built to look like thousands of unfinished tags stays cheap.
  let at = 0;
  while (at < text.length) {
    const open = text.indexOf('<', at);
    if (open < 0) break;
    if (text.startsWith('<!--', open)) {
      // <!--> and <!---> are whole comments to a browser, and --!> closes one as --> does.
      const short = /^-?>/.exec(text.slice(open + 4, open + 6));
      if (short) { at = open + 4 + short[0].length; continue; }
      COMMENT_END.lastIndex = open + 4;
      const close = COMMENT_END.exec(text);
      at = close ? close.index + close[0].length : text.length;
      continue;
    }
    if (!/[a-z]/i.test(text[open + 1] ?? '')) {
      if (noscript && /^<\/noscript[\s>/]/i.test(text.slice(open, open + 11))) noscript = false;
      at = open + 1;
      continue;
    }
    let cursor = open + 1;
    while (cursor < text.length && !SPACE.test(text[cursor]) && text[cursor] !== '>') cursor++;
    const tagName = text.slice(open + 1, cursor).toLowerCase();
    const attributes = [];
    while (cursor < text.length && text[cursor] !== '>') {
      if (SPACE.test(text[cursor])) { cursor++; continue; }
      const nameStart = cursor;
      while (cursor < text.length && !SPACE.test(text[cursor]) && text[cursor] !== '=' && text[cursor] !== '>') cursor++;
      const attributeName = text.slice(nameStart, cursor).toLowerCase();
      while (cursor < text.length && /\s/.test(text[cursor])) cursor++;
      if (text[cursor] !== '=') { if (cursor === nameStart) cursor++; continue; }
      cursor++;
      while (cursor < text.length && /\s/.test(text[cursor])) cursor++;
      let valueStart = cursor;
      let valueEnd;
      if (text[cursor] === '"' || text[cursor] === "'") {
        valueStart = cursor + 1;
        const close = text.indexOf(text[cursor], valueStart);
        valueEnd = close < 0 ? text.length : close;
        cursor = close < 0 ? text.length : close + 1;
      } else {
        while (cursor < text.length && !/\s/.test(text[cursor]) && text[cursor] !== '>') cursor++;
        valueEnd = cursor;
      }
      attributes.push({ name: attributeName, raw: text.slice(valueStart, valueEnd), base: valueStart });
    }
    at = Math.min(text.length, cursor + 1);

    for (const { name: attributeName, raw, base } of attributes) {
      const decoded = decodeEntities(raw);
      if (/^on[a-z]+$/.test(attributeName) && decoded.trim()) {
        // A handler is the body of a function, so it may return.
        chunks.push({ code: decoded, base, end: base + raw.length, exact: decoded === raw, label: `${attributeName} handler`, body: true });
      } else if (/^\s*javascript:/i.test(decoded)) {
        const skip = /^\s*javascript:/i.exec(decoded)[0].length;
        chunks.push({ code: decoded.slice(skip), base: base + skip, end: base + raw.length, exact: decoded === raw, label: `javascript: URL in ${attributeName}`, body: true });
      }
    }
    const value = (wanted) => { const found = attributes.find((item) => item.name === wanted); return found ? decodeEntities(found.raw) : undefined; };
    tags++;
    if (tagName === 'noscript') noscript = true;
    // A frame's srcdoc is a page of its own, and its scripts run.
    const inner = tagName === 'iframe' && depth < 3 ? attributes.find((item) => item.name === 'srcdoc') : undefined;
    if (inner?.raw.trim()) {
      const page = extractScripts(decodeEntities(inner.raw), depth + 1);
      for (const chunk of page.chunks) chunks.push({ ...chunk, base: inner.base, end: inner.base + inner.raw.length, exact: false, label: `${chunk.label} in srcdoc` });
      externalScripts.push(...page.externalScripts);
      for (const element of page.elements ?? []) elements.push({ ...element, base: open, end: at });
    }
    if (elements.length < MAX_ELEMENTS) {
      if (tagName === 'meta' && (value('http-equiv') ?? '').trim().toLowerCase() === 'refresh') {
        const target = /^\s*([\d.]*)\s*[;,]?\s*(?:url\s*=\s*)?["']?\s*(.*?)["']?\s*$/i.exec((value('content') ?? '').slice(0, 2048).trim());
        // A data: or javascript: address is a page or code of the sender's own making, which is not read here.
        if (target && (REMOTE.test(target[2]) || /^\s*(?:data|javascript)\s*:/i.test(target[2]))) elements.push({ kind: 'meta-refresh', url: target[2], base: open, end: at });
      }
      if ((tagName === 'iframe' || tagName === 'frame') && !noscript && REMOTE.test((value('src') ?? '').trim())) {
        const tiny = (size) => size !== undefined && /^\s*[01](?:\.0+)?(?:px)?\s*$/i.test(size);
        const style = (value('style') ?? '').toLowerCase().replace(/\s+/g, '');
        const hidden = tiny(value('width')) || tiny(value('height')) || value('hidden') !== undefined || attributes.some((item) => item.name === 'hidden') ||
          /(?:^|;)(?:display:none|visibility:hidden|opacity:0(?:\.0+)?(?:;|$)|(?:width|height):[01](?:px)?(?:;|$|!)|(?:left|top):-\d{3,}px)/.test(style);
        if (hidden) elements.push({ kind: 'hidden-iframe', url: value('src').trim(), base: open, end: at });
      }
    }
    if (tagName !== 'script') continue;
    const src = value('src');
    if (src) externalScripts.push(src);
    SCRIPT_END.lastIndex = at;
    const close = SCRIPT_END.exec(text);
    const end = close ? close.index : text.length;
    const body = text.slice(at, end);
    if (body.trim() && SCRIPT_TYPES.test((value('type') ?? '').trim())) {
      chunks.push({ code: body, base: at, end, exact: true, label: '<script>' });
    }
    at = end;
  }

  chunks.sort((a, b) => a.base - b.base);
  return { kind: 'html', chunks, externalScripts, elements, tags };
}
