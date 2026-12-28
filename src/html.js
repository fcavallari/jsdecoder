// Finds the JavaScript inside what was pasted: a plain script, an HTML document or fragment, or a
// javascript: URL. HTML is scanned as text; it is never handed to a DOM parser.

const ENTITIES = new Map(Object.entries({ quot: '"', amp: '&', lt: '<', gt: '>', apos: "'", nbsp: ' ' }));
// Names for the characters code and addresses are made of. These need their semicolon, as in a browser:
// without it, "?a=1&num=2" is a query string.
const STRICT_ENTITIES = new Map(Object.entries({ Tab: '\t', NewLine: '\n', colon: ':', semi: ';', comma: ',', period: '.', sol: '/', bsol: '\\',
  lpar: '(', rpar: ')', lsqb: '[', lbrack: '[', rsqb: ']', rbrack: ']', lcub: '{', lbrace: '{', rcub: '}', rbrace: '}', equals: '=', plus: '+',
  ast: '*', excl: '!', quest: '?', num: '#', percnt: '%', dollar: '$', lowbar: '_', grave: '`', verbar: '|', vert: '|', commat: '@', Hat: '^' }));
// A browser skips control characters and spaces before a scheme, and tabs and line breaks anywhere in it.
const JAVASCRIPT_URL = new RegExp(`^[\\s\\u0000-\\u0020]*${[...'javascript:'].join('[\\t\\n\\r]*')}`, 'i');
// Elements whose content is text to a browser, up to the first closing tag of the same name.
const TEXT_ELEMENTS = new Set(['title', 'textarea', 'style', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript']);
// Every type a browser runs as JavaScript: the HTML standard's JavaScript MIME types, plus module.
const SCRIPT_TYPES = /^(|module|(?:text|application)\/(?:x-)?(?:java|ecma)script|text\/javascript1\.[0-5]|text\/jscript|text\/livescript)$/i;
const REMOTE = /^(?:https?:)?\/\/[^/\s]/i;
const MAX_ELEMENTS = 200;
const MAX_FRAMES = 3; // how many frames deep srcdoc pages are read
const HTML_START =/^\s*(<!doctype|<!--|<[a-z][a-z0-9-]*[\s>/])/i;
export const allowsFrameScripts = (sandbox) => sandbox === undefined ||
  /(?:^|[\t\n\f\r ])allow-scripts(?:$|[\t\n\f\r ])/i.test(sandbox);

export function isJavaScriptType(type) {
  return SCRIPT_TYPES.test(type.trim());
}

/** True for text that opens the way a document does, which JavaScript can only do with an HTML comment. */
export function startsLikeHtml(text) {
  return HTML_START.test(text);
}

function decodeEntities(text, preserveNbsp = false) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);?/gi, (match, body) => {
    if (body[0] === '#') {
      const code = body[1].toLowerCase() === 'x' ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
    }
    const lower = body.toLowerCase();
    if (preserveNbsp && lower === 'nbsp') return '\u00a0';
    return ENTITIES.get(lower) ?? (match.endsWith(';') ? STRICT_ENTITIES.get(body) : undefined) ?? match;
  });
}

/** Undoes percent escapes. One that is not valid UTF-8 costs only itself, not the rest of the address. */
function percentDecode(text) {
  return text.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try { return decodeURIComponent(run); } catch { /* decoded byte by byte below */ }
    return run.replace(/%(..)/g, (match, hex) => (parseInt(hex, 16) < 0x80 ? String.fromCharCode(parseInt(hex, 16)) : '\ufffd'));
  });
}

/**
 * The code in a script inside an SVG, where the body is markup: comments are dropped, CDATA sections are
 * taken as they are, and character references are decoded everywhere else. `doubtful` is true when it holds
 * something this does not follow, such as an element or a reference by an uncommon name.
 */
function svgCode(body) {
  let code = '';
  let doubtful = false;
  let at = 0;
  const markup = (text) => {
    doubtful ||= /<[a-z!/?]/i.test(text) || [...text.matchAll(/&([a-z][a-z0-9]*);/gi)].some(([, name]) => !ENTITIES.has(name.toLowerCase()) && !STRICT_ENTITIES.has(name));
    code += decodeEntities(text);
  };
  for (const part of body.matchAll(/<!--(?:-?>|[^]*?--!?>)|<!\[CDATA\[([^]*?)\]\]>/g)) {
    markup(body.slice(at, part.index));
    code += part[1] ?? '';
    at = part.index + part[0].length;
  }
  markup(body.slice(at));
  return { code, doubtful };
}

/**
 * Where the script whose body starts at `from` ends for a browser, or undefined if it runs to the end of the
 * text. After "<!--" a nested "<script" makes the next closing tag count for the nested one, until "-->".
 */
function escapedScriptEnd(text, from, limit) {
  const tokens = /<!--|-->|<(\/?)script(?=[\t\n\f\r />])/gi;
  tokens.lastIndex = from;
  let escaped = false;
  let nested = false;
  for (let token = tokens.exec(text); token; token = tokens.exec(text)) {
    if (token.index >= limit) return limit;
    if (token[0] === '<!--') {
      if (!escaped) tokens.lastIndex -= 2; // "<!-->" opens and closes at once
      escaped = true;
    } else if (token[0] === '-->') escaped = nested = false;
    else if (!token[1]) nested = escaped;
    else if (nested) nested = false;
    else return token.index;
  }
  return undefined;
}

/**
 * Returns a search for `pattern` (a global regular expression) from a position on. The last answer is kept
 * while it still holds, so a page that asks thousands of times about one distant match costs one search.
 */
function searcher(text, pattern) {
  let from = -1;
  let found;
  return (position) => {
    if (from < 0 || position < from || (found && position > found.index)) {
      pattern.lastIndex = position;
      found = pattern.exec(text);
      from = position;
    }
    return found;
  };
}

export function looksLikeHtml(text) {
  return HTML_START.test(text) || /<script[\s>]/i.test(text);
}

/**
 * Splits pasted text into the scripts it contains.
 * Each chunk has `code`, the offset `base` where that code starts in the pasted text, and `exact`, which is
 * false when the code had to be decoded (entities, percent escapes) and offsets inside it no longer line up.
 * Chunks with the same `pair` are two readings of one script, and one that does not parse is passed over if
 * the other does. The one to run is the one marked `likely`, or else the first. `ambiguous` is true for a page whose markup can be read more than one way, or
 * is not followed to its end, so that a script may have been missed.
 */
export function extractScripts(text, depth = 0) {
  // Only what was pasted can be an address; a frame's srcdoc (depth 1 and up) is a page however it opens.
  const url = depth === 0 && /^\s*javascript:/i.exec(text);
  if (url) {
    const raw = text.slice(url[0].length);
    const code = percentDecode(raw);
    const chunk = { code, base: url[0].length, end: text.length, exact: code === raw, label: 'javascript: URL' };
    // In a link the line breaks would be dropped; in a bookmarklet copied out over several lines they belong.
    const joined = percentDecode(raw.replace(/[\t\n\r]/g, ''));
    const chunks = joined === code ? [chunk] : [{ ...chunk, pair: 'url' }, { ...chunk, code: joined, exact: false, pair: 'url' }];
    return { kind: 'javascript-url', chunks, externalScripts: [], externalScriptReferences: [] };
  }
  return extractHtmlScripts(text, depth);
}

export function extractGeneratedMarkup(text, mode = 'written') {
  const { externalScripts, externalScriptReferences, chunks, incompleteGeneratedHTML } = extractHtmlScripts(text, 0, mode);
  return {
    externalScripts, externalScriptReferences,
    scripts: chunks.map(({ code, mode }) => ({ code, mode })), incomplete: incompleteGeneratedHTML,
  };
}

function extractHtmlScripts(text, depth, mode = 'page', activeGeneratedMarkup = true) {
  // The content of a <title> or <style> is text, so a comment or quote left open in it ends with it. Inside
  // an SVG the same tags hold markup, and there it does not. Telling which applies takes a full HTML parser,
  // so a page where it matters is read both ways and whatever either reading finds is kept. Without an SVG,
  // MathML or <select>, the first reading is the right one, and the page is not called ambiguous.
  const page = scan(text, depth, true, mode, activeGeneratedMarkup);
  if (!page.clipped || mode === 'fragment') return page;
  const mixed = /<(?:svg|math|select)[\t\n\f\r />]/i.test(text);
  if (mode !== 'page' && !mixed) return page;
  const other = scan(text, depth, false, mode, false);
  const merged = (key, name) => [...new Map([...page[name], ...other[name]].map((item) => [key(item), item])).values()].sort((a, b) => a.base - b.base);
  const referenceKey = ({ specifier, via, start, end, site }) => JSON.stringify([specifier, via, start, end, site]);
  const known = new Set(page.externalScriptReferences.map(referenceKey));
  return {
    kind: 'html',
    // Only the primary reading can establish which generated inline scripts are active.
    chunks: mode === 'page' ? merged((chunk) => `${chunk.base}:${chunk.end}:${chunk.label}:${chunk.code}`, 'chunks') : page.chunks,
    externalScripts: [...new Set([...page.externalScripts, ...other.externalScripts])],
    externalScriptReferences: [
      ...page.externalScriptReferences,
      ...other.externalScriptReferences.filter((ref) => !known.has(referenceKey(ref))).map((ref) => ({ ...ref, approximate: true })),
    ],
    elements: merged((element) => `${element.base}:${element.kind}:${element.url}`, 'elements'),
    tags: Math.max(page.tags, other.tags),
    ambiguous: mixed || page.ambiguous || other.ambiguous,
    incompleteGeneratedHTML: page.incompleteGeneratedHTML || (mode !== 'page' && activeGeneratedMarkup && mixed),
  };
}

/** One reading of a page. With `clip`, nothing opened inside a text element reaches past its closing tag. */
function scan(text, depth, clip, mode, activeGeneratedMarkup) {
  const chunks = [];
  const externalScripts = [];
  const externalScriptReferences = [];
  // Markup that acts without any script: a meta refresh to another site, a remote frame kept out of sight.
  const elements = [];
  let tags = 0;
  // Inside <noscript>, which browsers running scripts skip: tag managers park a hidden frame there. It
  // does not nest: the first closing tag ends it, however many were opened.
  let noscript = false;
  let noscriptLimit = 0; // it ends with the text element it was opened in, if any
  // Slices are lowercased one at a time: lowercasing the whole text can change its length and shift every offset.
  // HTML's own five spaces: a no-break space, say, is part of a name.
  const BLANK = /[\t\n\f\r ]/;
  const SPACE = /[\t\n\f\r /]/;
  const commentEnd = searcher(text, /--!?>/g);
  const tagStart = searcher(text, /</g);
  const tagEnd = searcher(text, />/g);
  const sectionEnd = searcher(text, /\]\]>/g);
  // A closing tag cut off by the end of the text still counts, since what was pasted may be cut there.
  const scriptEnd = searcher(text, /<\/script(?=[\t\n\f\r />]|$)/gi);
  const scriptEscape = searcher(text, /<!--/g);
  let endless = false; // a script was found that never closes
  const foreign = []; // the open <svg> and <math> elements, and each <foreignObject> in them
  let foreignObjects = 0; // how many of those are a <foreignObject>, so that a stray end tag costs no search
  const generated = mode !== 'page';
  const fragment = mode === 'fragment';
  let generatedMarkupContinues = generated && activeGeneratedMarkup;
  let templateDepth = 0;
  let selectDepth = 0;
  let ambiguous = false;
  let incompleteGeneratedHTML = false;
  const quoteEnd = { '"': searcher(text, /"/g), "'": searcher(text, /'/g) };
  // Where the open text elements close, innermost last. Nothing is read past `limit`, the nearest of them.
  const closings = [];
  const closingOf = new Map();
  let limit = text.length;
  let clipped = false; // something did reach past a closing tag, so the two readings differ
  const within = (position) => {
    if (position <= limit) return position;
    if (limit < text.length) clipped = true;
    return limit;
  };
  // One pass over the text, tag by tag, the way a browser's tokenizer reads it: a quoted attribute value
  // may hold < and >, attributes may be separated by /, and a script's body runs to its closing tag.
  // Every position is visited once, so text built to look like thousands of unfinished tags stays cheap.
  let at = 0;
  while (at < text.length) {
    const open = text.indexOf('<', at);
    if (open < 0) break;
    while (closings.length && closings.at(-1) <= open) closings.pop();
    limit = closings.at(-1) ?? text.length;
    if (open >= noscriptLimit) noscript = false;
    if (text.startsWith('<!--', open)) {
      // <!--> and <!---> are whole comments to a browser, and --!> closes one as --> does.
      const short = /^-?>/.exec(text.slice(open + 4, open + 6));
      if (short) { at = open + 4 + short[0].length; continue; }
      const close = commentEnd(open + 4);
      at = within(close ? close.index + close[0].length : text.length);
      continue;
    }
    if (text.startsWith('<![CDATA[', open)) {
      // Text up to "]]>" in an SVG or a feed, a comment up to the first ">" in a page. One reading takes it as
      // the comment; the other looks inside, since a feed keeps its pages there, but not past its end.
      const end = sectionEnd(open)?.index ?? text.length;
      if (tagStart(open + 9)?.index < end) clipped = true;
      if (!clip) {
        if (end < limit) closings.push(end);
        at = open + 9;
        continue;
      }
    }
    const closingTag = text[open + 1] === '/';
    const nameAt = open + (closingTag ? 2 : 1);
    if (!/[a-z]/i.test(text[nameAt] ?? '')) {
      // "<!x", "<?x" and "</ x" are comments that end at the first ">". Any other "<" is just text.
      const bogus = closingTag || text[open + 1] === '!' || text[open + 1] === '?';
      const past = bogus ? within((tagEnd(nameAt)?.index ?? text.length) + 1) : open + 1;
      at = past;
      // "<?" may also be PHP that was never closed, so one reading looks at the tags after it.
      if (text[open + 1] === '?' && tagStart(nameAt)?.index < past) { clipped = true; if (!clip) at = nameAt; }
      continue;
    }
    let cursor = nameAt;
    while (cursor < limit && !SPACE.test(text[cursor]) && text[cursor] !== '>') cursor++;
    const tagName = text.slice(nameAt, cursor).toLowerCase();
    const attributes = [];
    let selfClosing = false; // the "/" is the last thing before ">", and not part of a value
    while (cursor < limit && text[cursor] !== '>') {
      selfClosing = text[cursor] === '/';
      if (SPACE.test(text[cursor])) { cursor++; continue; }
      const nameStart = cursor++; // a name may start with "="
      while (cursor < limit && !SPACE.test(text[cursor]) && text[cursor] !== '=' && text[cursor] !== '>') cursor++;
      const attributeName = text.slice(nameStart, cursor).toLowerCase();
      while (cursor < limit && BLANK.test(text[cursor])) cursor++;
      if (cursor >= limit || text[cursor] !== '=') { attributes.push({ name: attributeName, raw: '', base: cursor }); continue; }
      cursor++;
      while (cursor < limit && BLANK.test(text[cursor])) cursor++;
      let valueStart = cursor;
      let valueEnd;
      if (cursor < limit && (text[cursor] === '"' || text[cursor] === "'")) {
        valueStart = cursor + 1;
        const close = quoteEnd[text[cursor]](valueStart)?.index ?? text.length;
        valueEnd = within(close);
        cursor = within(close + 1);
      } else {
        while (cursor < limit && !BLANK.test(text[cursor]) && text[cursor] !== '>') cursor++;
        valueEnd = cursor;
      }
      attributes.push({ name: attributeName, raw: text.slice(valueStart, valueEnd), base: valueStart });
    }
    at = within(cursor + 1);
    if (tagName === 'svg' || tagName === 'math' || (tagName === 'foreignobject' && foreign.length)) {
      if (!closingTag) { if (!selfClosing) { foreign.push(tagName); if (tagName === 'foreignobject') foreignObjects++; } }
      // An </svg> inside a <foreignObject> closes only an <svg> opened in there.
      else if (tagName === 'foreignobject') { if (foreignObjects) { foreign.length = foreign.lastIndexOf(tagName); foreignObjects--; } }
      else if (foreign.at(-1) === tagName) foreign.pop();
    }
    const completeTag = cursor < limit && !noscript && !closings.length;
    if (generated && completeTag && !foreign.length) {
      if (tagName === 'template') templateDepth = Math.max(0, templateDepth + (closingTag ? -1 : 1));
      if (tagName === 'select' && !templateDepth) selectDepth = Math.max(0, selectDepth + (closingTag ? -1 : 1));
      if (tagName === 'plaintext' && !closingTag && !templateDepth && !selectDepth) {
        if (fragment) break;
        generatedMarkupContinues = false;
      }
    }
    if (closingTag) {
      if (tagName === 'noscript') noscript = false;
      continue;
    }
    // A standalone write must contain the full start tag to supply a reliable src.
    const collectExternal = !generated || (completeTag && (!fragment || (!templateDepth && !selectDepth)));
    const activeGeneratedContext = generatedMarkupContinues &&
      !noscript && !closings.length && !templateDepth;

    if (!generated) {
      for (const { name: attributeName, raw, base } of attributes) {
        const decoded = decodeEntities(raw);
        if (/^on[a-z]+$/.test(attributeName) && decoded.trim()) {
          // A handler is the body of a function, so it may return.
          chunks.push({ code: decoded, base, end: base + raw.length, exact: decoded === raw, label: `${attributeName} handler`, body: true });
        } else if (JAVASCRIPT_URL.test(decoded)) {
          // A browser drops tabs and line breaks from the whole address, then undoes its percent escapes.
          const skip = JAVASCRIPT_URL.exec(decoded)[0].length;
          const code = percentDecode(decoded.slice(skip).replace(/[\t\n\r]/g, ''));
          chunks.push({ code, base: base + Math.min(skip, raw.length), end: base + raw.length, exact: code === raw.slice(skip), label: `javascript: URL in ${attributeName}`, body: true });
        }
      }
    }
    const attribute = (wanted) => attributes.find((item) => item.name === wanted);
    const value = (wanted) => {
      const found = attribute(wanted);
      return found ? decodeEntities(found.raw, fragment) : undefined;
    };
    tags++;
    if (tagName === 'noscript' && !noscript) { noscript = true; noscriptLimit = limit; }
    let textToEnd = false;
    if (clip && TEXT_ELEMENTS.has(tagName)) {
      if (!closingOf.has(tagName)) closingOf.set(tagName, searcher(text, new RegExp(`</${tagName}(?=[\\s>/])`, 'gi')));
      const closing = closingOf.get(tagName)(at)?.index;
      if (closing < limit) closings.push(limit = closing);
      else if (completeTag && !foreign.length) {
        textToEnd = fragment;
        generatedMarkupContinues = false;
      }
    }
    // A frame's srcdoc is a page of its own, and its scripts run.
    const sandbox = fragment && tagName === 'iframe' ? value('sandbox') : undefined;
    const activeFrame = !fragment || (collectExternal && !foreign.length && allowsFrameScripts(sandbox));
    const rawSandbox = generated && tagName === 'iframe' ? attributes.find((item) => item.name === 'sandbox')?.raw : undefined;
    const activeGeneratedFrame = activeGeneratedContext && completeTag && !foreign.length && !selectDepth &&
      allowsFrameScripts(rawSandbox === undefined ? undefined : decodeEntities(rawSandbox, true));
    const inner = tagName === 'iframe' && activeFrame ? attributes.find((item) => item.name === 'srcdoc') : undefined;
    if (inner?.raw.trim() && depth >= MAX_FRAMES) {
      ambiguous = true;
      incompleteGeneratedHTML ||= activeGeneratedFrame;
    } else if (inner?.raw.trim()) {
      const page = extractHtmlScripts(decodeEntities(inner.raw, fragment || activeGeneratedFrame), depth + 1, mode, activeGeneratedFrame);
      for (const chunk of page.chunks) {
        if (generated) chunks.push({ ...chunk, base: inner.base, end: inner.base + inner.raw.length });
        else chunks.push({ ...chunk, base: inner.base, end: inner.base + inner.raw.length, exact: false, label: `${chunk.label} in srcdoc`, ...(chunk.pair && { pair: `${inner.base}/${chunk.pair}` }) });
      }
      if (page.ambiguous) ambiguous = true;
      if (page.incompleteGeneratedHTML) incompleteGeneratedHTML = true;
      if (collectExternal) {
        for (const target of page.externalScripts) externalScripts.push(target);
        for (const { start, end, site, ...reference } of page.externalScriptReferences) {
          externalScriptReferences.push({
            ...reference, start: inner.base, end: inner.base + inner.raw.length, approximate: true,
            site: [start, end, ...(site ?? [])],
          });
        }
      }
      for (const element of page.elements ?? []) elements.push({ ...element, base: open, end: at });
    }
    if (textToEnd) break;
    if (!generated && elements.length < MAX_ELEMENTS) {
      if (tagName === 'meta' && (value('http-equiv') ?? '').trim().toLowerCase() === 'refresh') {
        const target = /^\s*([\d.]*)\s*[;,]?\s*(?:url\s*=\s*)?["']?\s*(.*?)["']?\s*$/i.exec((value('content') ?? '').slice(0, 2048).trim());
        // A data: or javascript: address is a page or code of the sender's own making, which is not read here.
        if (target && (REMOTE.test(target[2]) || /^\s*data\s*:/i.test(target[2]) || JAVASCRIPT_URL.test(target[2]))) elements.push({ kind: 'meta-refresh', url: target[2], base: open, end: at });
      }
      if ((tagName === 'iframe' || tagName === 'frame') && !noscript && REMOTE.test((value('src') ?? '').trim())) {
        const tiny = (size) => size !== undefined && /^\s*[01](?:\.0+)?(?:px)?\s*$/i.test(size);
        const style = (value('style') ?? '').toLowerCase().replace(/\s+/g, '');
        const hidden = tiny(value('width')) || tiny(value('height')) || value('hidden') !== undefined ||
          /(?:^|;)(?:display:none|visibility:hidden|opacity:0(?:\.0+)?(?:;|$)|(?:width|height):[01](?:px)?(?:;|$|!)|(?:left|top):-\d{3,}px)/.test(style);
        if (hidden) elements.push({ kind: 'hidden-iframe', url: value('src').trim(), base: open, end: at });
      }
    }
    if (tagName !== 'script') continue;
    const type = value('type') ?? '';
    const isJavaScript = isJavaScriptType(type);
    const svgSource = foreign.at(-1) === 'svg' ? attribute('href') ?? attribute('xlink:href') : undefined;
    const source = svgSource ?? attribute('src');
    const src = source ? decodeEntities(source.raw, fragment) : undefined;
    const module = type.toLowerCase() === 'module';
    const activeGeneratedScript = activeGeneratedContext && (!fragment || depth > 0) &&
      isJavaScript && (module || type.trim().toLowerCase() !== 'module');
    if (activeGeneratedScript && !completeTag) incompleteGeneratedHTML = true;
    const external = collectExternal && src?.trim() && isJavaScript;
    const recordExternal = () => {
      externalScripts.push(src);
      externalScriptReferences.push({
        specifier: src, via: `script ${source.name}`, start: source.base, end: source.base + source.raw.length,
      });
    };
    if (!fragment && external) recordExternal();
    const foreignSelfClosing = selfClosing && foreign.length;
    if (foreignSelfClosing) {
      // In an SVG this script has no body; elsewhere the slash means nothing. Each reading takes one.
      clipped = true;
      if (!clip || fragment) {
        if (fragment && depth > 0 && external) recordExternal();
        continue;
      }
    }
    const plain = scriptEnd(at)?.index ?? text.length;
    let end = plain;
    if (clip && !endless && scriptEscape(at)?.index < plain) {
      // A browser never runs a script that is still open at the end of the page, nor anything after it. The
      // plain ends are used from there on: looking again for every later script would take quadratic time.
      const escapedEnd = escapedScriptEnd(text, at, limit);
      if (escapedEnd === undefined) endless = true; else end = escapedEnd;
      if (escapedEnd !== plain) clipped = true;
    }
    end = within(end);
    // Direct fragment scripts are inert. A nested srcdoc runs complete external script elements.
    const completeScript = generated && !endless && end < limit && tagEnd(end)?.index < limit;
    if (fragment && depth > 0 && external && completeScript) recordExternal();
    const body = text.slice(at, end);
    if (activeGeneratedScript && !completeScript) incompleteGeneratedHTML = true;
    if (activeGeneratedScript && completeTag && completeScript && src === undefined && body.trim()) {
      if (foreign.length) incompleteGeneratedHTML = true;
      else chunks.push({ code: body, base: at, end, mode: module ? 'module' : 'script' });
    }
    if (!generated && isJavaScript && body.trim()) {
      const svg = foreign.length ? svgCode(body) : undefined;
      if (svg?.doubtful) ambiguous = true;
      const pair = svg && svg.code !== body ? `${at}-${end}` : undefined;
      chunks.push({ code: body, base: at, end, exact: true, label: '<script>', ...(pair && { pair }) });
      if (pair) chunks.push({ code: svg.code, base: at, end, exact: false, label: '<script> in SVG', pair, likely: true });
    }
    at = end;
  }

  chunks.sort((a, b) => a.base - b.base);
  return {
    kind: 'html', chunks, externalScripts,
    externalScriptReferences, elements, tags, clipped, ambiguous, incompleteGeneratedHTML,
  };
}
