import { parseModule, parseProgram, parseScript } from './parse.js';
import { createReport, addFinding, analysisCoverage } from './report.js';
import { validateSource } from './validate.js';
import { extractIndicators } from './indicators.js';
import { decodeStaticStrings } from './decode.js';
import { collectFindings, RULES } from './rules.js';
import { createEvaluator } from './fold.js';
import { rewrite } from './deobfuscate.js';
import { extractScripts, extractGeneratedMarkup, looksLikeHtml, startsLikeHtml } from './html.js';
import { decodeJJEncode } from './jjencode.js';
import { unflatten } from './unflatten.js';
import { readPhp, startsLikePhp, phpScripts } from './php.js';
import { unwrapStored } from './unwrap.js';
import { decryptEmbeddedStrings } from './decrypt.js';
import { syntaxDiagnostic, codeFrame, sourceLocation } from './syntax-diagnostics.js';
import { scoreReport } from './scoring.js';

const MAX_LAYER_DEPTH = 5;
const MAX_LAYERS = 40;
const MAX_LAYER_BYTES = 1024 * 1024;
const MAX_RESOLVED_SCRIPT_CHARS = 1024 * 1024;
const MAX_EXTERNAL_SCRIPT_ORIGINS = 1000;
const MAX_WRITTEN_MARKUP_CHARS = 1024 * 1024;
const MAX_LAYER_ORIGINS = 1000;
const MAX_OCCURRENCES = 50;
const MAX_UNFLATTEN_ROUNDS = 6;
// Internal extraction state stays out of the public, JSON-serializable report.
const decryptionContexts = new WeakMap();

// Translate a copied character back through one rewrite, or return the edit that emitted it.
function beforeRewrite(replacements, offset) {
  if (!replacements?.length) return offset;
  let low = 0;
  let high = replacements.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (replacements[middle].end <= offset) low = middle + 1;
    else high = middle;
  }
  if (low < replacements.length && offset >= replacements[low].start) return replacements[low];
  const previous = replacements[low - 1];
  return previous ? previous.sourceEnd + offset - previous.end : offset;
}

const UNRESOLVED_DESTINATION = ' → a destination built at run time (';

function refinesDestination(before, after) {
  const index = before.indexOf(UNRESOLVED_DESTINATION);
  return index >= 0 && !after.includes(UNRESOLVED_DESTINATION) && after.startsWith(before.slice(0, index) + ' → ') &&
    after.endsWith(before.slice(index + UNRESOLVED_DESTINATION.length - 1));
}

function mergeExfiltration(evidence, occurrences, identify, base) {
  const sites = occurrences.map((occurrence) => {
    const start = occurrence.site?.start ?? occurrence.start - base;
    const { key, replaced } = identify(start);
    return { start, occurrence, key, replaced, previous: evidence.sites.get(key) };
  });
  const matched = new Set(sites.map(({ previous }) => previous).filter(Boolean));
  const priorSites = evidence.latest;
  evidence.latest = [];
  for (const { start, key, occurrence, replaced, previous } of sites) {
    let entry = previous;
    if (!entry && replaced) {
      // Generated code may move an existing call. Match only within that edit's input range.
      const candidates = priorSites.filter(({ start, entry }) =>
        start >= replaced.sourceStart && start < replaced.sourceEnd && !matched.has(entry));
      const same = candidates.filter(({ entry }) => entry.detail === occurrence.detail);
      entry = (same.find(({ entry }) => entry.snippet === occurrence.snippet) ?? same[0])?.entry;
      if (!entry && candidates.length === 1 && refinesDestination(candidates[0].entry.detail, occurrence.detail)) entry = candidates[0].entry;
    }
    if (entry) {
      if (refinesDestination(entry.detail, occurrence.detail)) entry.detail = occurrence.detail;
    } else if (evidence.occurrences.length < MAX_OCCURRENCES) {
      entry = occurrence;
      evidence.occurrences.push(entry);
    }
    if (entry) {
      matched.add(entry);
      evidence.sites.set(key, entry);
      evidence.latest.push({ start, entry });
    }
  }
}

function parses(code, layer) {
  try {
    parseProgram(code, layer);
    return true;
  } catch (error) {
    if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
    return false;
  }
}

// Starts at the "=": a pattern opening with the variable's name would rescan every long word in the source.
const JJENCODE_START = /=\s*~\s*\[\s*\]\s*;\s*[\w$]{1,64}\s*=\s*\{\s*___\s*:/;

function encoderSignature(source) {
  const dense = source.replace(/\s/g, '');
  if (dense.length >= 100 && /^[[\]()!+]+$/.test(dense)) return 'JSFuck';
  if (/[\w$]+=~\[\];/.test(dense.slice(0, 200))) return 'JJEncode';
  if (/ﾟωﾟ|ﾟДﾟ|ﾟΘﾟ/.test(source)) return 'AAEncode';
  return undefined;
}

export function analyzeSync(given, options = {}, captureDecryptionContext = false) {
  validateSource(given, options);
  const report = createReport(given, options.metadata ?? {}, options);
  delete report.metadata.syntaxErrors;
  delete report.metadata.syntaxErrorsTruncated;

  let source = given;
  let wholeAst;
  let wholeError;
  let php;
  let stored;
  const javascriptUrl = /^\s*javascript:/i.test(given);
  if (!javascriptUrl) {
    try {
      wholeAst = parseProgram(given, false);
    } catch (error) {
      if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
      wholeError = error;
    }
    // A PHP file: the quoted text its blocks print is kept to be read as a layer, and the PHP itself is
    // not analysed. Reading it this way only ever adds: see phpScripts.
    php = wholeError && (startsLikePhp(given) || /<\?php\s/i.test(given)) ? readPhp(given) : undefined;
    // Text copied out of a database, escaped and perhaps serialized, is read as what it holds. Everything
    // below reads the unwrapped text; positions are taken back to the text as given.
    stored = wholeError && !php ? unwrapStored(given, { parses, extract: extractScripts, looksLikeHtml }) : undefined;
    if (stored) {
      source = stored.text;
      if (!stored.input) { wholeAst = parseProgram(source, false); wholeError = undefined; }
    }
  }
  const at = stored ? (offset) => stored.map[offset] : (offset) => offset;

  const decoded = decodeStaticStrings(source, options);
  report.decodedStrings = stored
    ? decoded.decodedStrings.map((item) => ({ ...item, location: { start: at(item.location.start), end: at(item.location.end) } }))
    : decoded.decodedStrings;
  report.metadata.diagnostics = stored
    ? decoded.diagnostics.map((line) => line.replace(/\boffset (\d+)/, (match, offset) => `offset ${at(Number(offset))}`))
    : [...decoded.diagnostics];

  const lineStarts = [0];
  for (let index = given.indexOf('\n'); index !== -1; index = given.indexOf('\n', index + 1)) lineStarts.push(index + 1);
  // Takes an offset in the text being read to a line and column in the text as given.
  const position = (offset) => {
    offset = at(offset);
    let low = 0;
    let high = lineStarts.length - 1;
    while (low < high) { const mid = (low + high + 1) >> 1; if (lineStarts[mid] <= offset) low = mid; else high = mid - 1; }
    return { line: low + 1, column: offset - lineStarts[low] };
  };
  const recordSyntaxError = (error, chunk, isLayer) => {
    const errors = report.metadata.syntaxErrors ??= [];
    if (errors.length >= 32) { report.metadata.syntaxErrorsTruncated = true; return; }
    const diagnostic = syntaxDiagnostic(chunk.code, error);
    diagnostic.label = chunk.label ?? 'decoded script';
    if (!isLayer && chunk.exact) {
      const offset = at(chunk.base + diagnostic.location.start);
      diagnostic.location = sourceLocation(given, offset);
      diagnostic.frame = codeFrame(given, offset);
    } else {
      diagnostic.site = diagnostic.location;
      diagnostic.location = sourceLocation(given, at(chunk.base), at(chunk.end));
      diagnostic.approximate = true;
      if (isLayer) diagnostic.layerId = chunk.layer.id;
    }
    errors.push(diagnostic);
    return diagnostic;
  };

  // What was pasted: a script, a javascript: URL, or HTML carrying scripts and handlers.
  let input = { kind: 'javascript', chunks: [{ code: source, base: 0, end: source.length, exact: true, label: 'script' }], externalScripts: [] };
  if (javascriptUrl) {
    input = extractScripts(source);
  } else if (stored?.input) {
    input = stored.input;
  } else {
    // JavaScript treats a leading <!-- as a comment, so a page that opens with one parses as an empty
    // script. Text that opens like a document is read as one whenever it carries any script at all.
    if (php) input = { kind: 'html', ...phpScripts(source, php, extractScripts) };
    else if (wholeError ? looksLikeHtml(source) : startsLikeHtml(source)) {
      const extracted = extractScripts(source);
      // A page with no script at all is still a page, and is read as one, when the text opens with a tag.
      // Text that only opens with a comment and holds no tag stays what it was: JavaScript that did not parse.
      if (extracted.chunks.length || extracted.externalScripts.length || (wholeError && extracted.tags > 0 && startsLikeHtml(source))) input = extracted;
    }
  }

  const merged = new Map();
  const layers = [];
  const rewritten = [];
  const totals = { calls: 0, opaqueCalls: 0, tableCalls: 0, identifiers: 0, hexIdentifiers: 0, unresolvedLookups: 0, exhausted: false, changes: 0 };
  const layersByMode = { auto: new Map(), script: new Map(), module: new Map() };
  let layerBytes = 0;
  let foldedLayerBytes = 0;
  let layerOrigins = 0;
  let parsed = true;

  const mergeFinding = (finding, layer) => {
    if (!merged.has(finding.id)) merged.set(finding.id, { ...finding, evidence: { ...finding.evidence, occurrences: [] } });
    const { occurrences } = merged.get(finding.id).evidence;
    for (const occurrence of finding.evidence.occurrences) {
      if (occurrences.length >= MAX_OCCURRENCES) break;
      // Offsets are kept in the text being read until here, where they are taken to the text as given.
      const placed = stored ? { ...occurrence, start: at(occurrence.start), end: at(occurrence.end) } : occurrence;
      occurrences.push(layer ? { ...placed, layer: layer.depth, layerId: layer.id } : placed);
    }
  };

  // Whether a text is missing from the source as given, so that only decoding brought it out. JSON-style
  // escaped slashes and HTML entities in attributes are ordinary spellings, not concealment.
  let spellings;
  const concealed = (text) => {
    if (source.includes(text)) return false;
    spellings ??= source.replace(/\\\//g, '/').replace(/&amp;|&#0*38;|&#x0*26;/gi, '&');
    return !spellings.includes(text);
  };

  // Markup that acts on its own, which the page scan picked out.
  for (const element of input.elements ?? []) {
    const id = element.kind === 'meta-refresh' ? 'meta-refresh-redirect' : 'hidden-frame';
    const { severity, title, description } = RULES[id];
    const place = position(element.base);
    const snippet = source.slice(element.base, element.end).replace(/\s+/g, ' ').slice(0, 160);
    mergeFinding({ id, severity, title, description, location: place, evidence: { snippet, occurrences: [{ ...place, start: element.base, end: element.end, snippet }] } });
  }

  const queue = input.chunks.map((chunk, index) => ({ ...chunk, depth: 0, script: index + 1 }));
  const sourceOrigin = (via, anchor, exact, site) => ({
    via, ...anchor, start: at(anchor.start), end: at(anchor.end), ...(!exact && { approximate: true, site }),
  });
  const queueLayer = (code, depth, anchor, origin, mode = 'auto') => {
    const byCode = layersByMode[mode];
    let entry = byCode.get(code);
    if (!entry) {
      if (depth > MAX_LAYER_DEPTH || layers.length >= MAX_LAYERS || layerBytes + code.length > MAX_LAYER_BYTES) {
        totals.skippedLayers = true;
        return false;
      }
      const layer = { id: layers.length + 1, depth, via: origin.via, line: anchor.line, code, originalCode: code, origins: [] };
      entry = { layer, keys: new Set() };
      byCode.set(code, entry);
      layers.push(layer);
      layerBytes += code.length;
      queue.push({ code, depth, base: anchor.start, end: anchor.end, layer, mode });
    }
    const key = JSON.stringify(origin);
    if (entry.keys.has(key)) return true;
    // A layer retains its first origin even if other layers have used up the origin budget.
    if (entry.layer.origins.length && layerOrigins >= MAX_LAYER_ORIGINS) {
      totals.skippedLayerOrigins = true;
    } else {
      entry.keys.add(key);
      entry.layer.origins.push(origin);
      layerOrigins++;
    }
    return true;
  };
  const pairs = new Map(); // per script with two readings: how many are left, whether one parsed, what it showed
  for (const { pair } of input.chunks) if (pair) pairs.set(pair, { left: (pairs.get(pair)?.left ?? 0) + 1, read: false, found: new Set() });
  // Scripts a PHP file prints with echo are read as layers, as is text handed over by the emulator:
  // code and actions it observed. All of it is only ever parsed.
  const printedPage = php?.printed.trim() ? extractScripts(php.printed) : undefined;
  const printedScripts = printedPage?.chunks.map((chunk) => ({ code: chunk.code, via: `PHP output, ${chunk.label}` })) ?? [];
  const externalScripts = new Map();
  let remainingScriptChars = MAX_RESOLVED_SCRIPT_CHARS;
  let externalScriptOrigins = 0;
  const recordExternalScript = (specifier, origin, key) => {
    let entry = externalScripts.get(specifier);
    if (!entry) {
      if (specifier.length > remainingScriptChars) {
        totals.externalScriptsTruncated = true;
        return;
      }
      remainingScriptChars -= specifier.length;
      entry = { origins: [], keys: new Set() };
      externalScripts.set(specifier, entry);
    }
    if (entry.keys.has(key)) return;
    if (externalScriptOrigins >= MAX_EXTERNAL_SCRIPT_ORIGINS) {
      totals.externalScriptOriginsTruncated = true;
      return;
    }
    entry.keys.add(key);
    entry.origins.push(origin);
    externalScriptOrigins++;
  };
  for (const { specifier, via, start, end, approximate, site } of input.externalScriptReferences ?? []) {
    const origin = { via, ...position(start), start: at(start), end: at(end) };
    if (approximate) origin.approximate = true;
    if (site) origin.markupSite = { start, end, path: site };
    recordExternalScript(specifier, origin, JSON.stringify(['source', via, at(start), at(end), site]));
  }
  for (const { specifier, via, start, end, site } of printedPage?.externalScriptReferences ?? []) {
    const markupSite = { start, end, ...(site && { path: site }) };
    const origin = { via: `PHP output, ${via}`, approximate: true, markupSite };
    recordExternalScript(specifier, origin, JSON.stringify(['php', via, markupSite]));
  }
  let remainingWrittenMarkupChars = MAX_WRITTEN_MARKUP_CHARS;
  const emptyMarkup = { externalScripts: [], externalScriptReferences: [], scripts: [] };
  const generatedMarkup = (parts, length, mode) => {
    if (!parts) {
      totals.incompleteGeneratedHTML = true;
      return emptyMarkup;
    }
    if (length > remainingWrittenMarkupChars) {
      totals.exhausted = true;
      totals.incompleteGeneratedHTML = true;
      return emptyMarkup;
    }
    remainingWrittenMarkupChars -= length;
    const html = parts.join('');
    if (!html.includes('<')) return emptyMarkup;
    const result = extractGeneratedMarkup(html, mode);
    if (result.incomplete) totals.incompleteGeneratedHTML = true;
    return result;
  };
  let outputIndex = 0;
  for (const item of [...printedScripts, ...(options.observed ?? [])]) {
    outputIndex++;
    if (typeof item?.code !== 'string' || !item.code.trim()) continue;
    queueLayer(item.code, 1, { line: 1, start: 0, end: source.length }, { via: String(item.via), outputIndex });
  }
  // Read by position: shift() moves every remaining entry, which is quadratic over a page of many scripts.
  for (let next = 0; next < queue.length; next++) {
    const chunk = queue[next];
    const isLayer = chunk.depth > 0;
    const inlineDOMScript = isLayer && chunk.mode !== 'auto';
    // A JJEncode blob spells its payload from a fixed table, so the payload is read off and analysed as a layer.
    const recoverJJEncode = () => {
      if (!JJENCODE_START.test(chunk.code)) return;
      const payload = decodeJJEncode(chunk.code);
      if (!payload?.trim()) totals.encodedUnread = 'JJEncode';
      else {
        const anchor = { ...position(chunk.base), start: chunk.base, end: chunk.end };
        const origin = isLayer ? { via: 'JJEncode', parentLayer: chunk.layer.id, start: 0, end: chunk.code.length }
          : sourceOrigin('JJEncode', anchor, chunk.exact, { script: chunk.script, pass: 0, start: 0, end: chunk.code.length });
        if (queueLayer(payload, chunk.depth + 1, anchor, origin)) {
          totals.unwrapped ??= { line: anchor.line, snippet: chunk.code.trim().slice(0, 160) };
        }
      }
    };
    if (!inlineDOMScript) recoverJJEncode();
    let ast;
    try {
      const parseInline = chunk.mode === 'module' ? parseModule : parseScript;
      ast = inlineDOMScript ? parseInline(chunk.code, false)
        : !isLayer && input.kind === 'javascript' && wholeAst ? wholeAst
        : !isLayer && input.kind === 'javascript' && wholeError ? (() => { throw wholeError; })()
          : parseProgram(chunk.code, isLayer || Boolean(chunk.body));
    } catch (error) {
      if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
      // Acorn reports its own stack exhaustion as a syntax error; the code may well be valid.
      const tooDeep = error instanceof RangeError || /stack space/i.test(error.message);
      if (tooDeep) totals.aborted = true;
      if (isLayer) {
        totals.invalidLayer = true;
        if (!tooDeep) recordSyntaxError(error, chunk, true);
        continue;
      }
      if (chunk.maybePhp) continue;
      // One of two readings of the same script; only if neither parses is the script unread.
      const twin = !tooDeep && chunk.pair ? pairs.get(chunk.pair) : undefined;
      if (twin?.read) continue;
      if (twin && twin.left-- > 1) continue;
      parsed = false;
      const syntaxError = !tooDeep ? recordSyntaxError(error, chunk, false) : undefined;
      const errorLocation = syntaxError?.site ?? syntaxError?.location ?? error.loc;
      const where = input.kind === 'javascript' ? '' : ` in ${chunk.label} at line ${position(chunk.base).line}`;
      report.metadata.diagnostics.push(tooDeep
        ? `parse error: the source is nested too deeply to analyze${where}`
        : `parse error at line ${errorLocation?.line ?? '?'} column ${typeof errorLocation?.column === 'number' ? errorLocation.column + 1 : '?'}${where}: ${error.message.replace(/\s*\(\d+:\d+\)$/, '')}`);
      if (!isLayer) rewritten.push({ chunk, code: chunk.code, parsed: false });
      continue;
    }
    if (inlineDOMScript) recoverJJEncode();

    const originalSite = (offset) => ({ key: `0:${offset}` });
    const originalOffset = ({ key }) => key.startsWith('0:') ? Number(key.slice(2)) : undefined;
    const recordScriptReference = ({ specifier, via, node, markupSite }, pass, identify) => {
      const first = identify(node.start);
      const start = originalOffset(first);
      const last = originalOffset(identify(node.end - 1));
      const mapped = start !== undefined && last !== undefined && last >= start;
      const site = { pass, start: node.start, end: node.end };
      const approximate = pass > 0 || Boolean(markupSite);
      let origin, context;
      if (isLayer) {
        origin = { via, parentLayer: chunk.layer.id, ...(mapped && { start, end: last + 1 }) };
        if (approximate || !mapped) Object.assign(origin, { approximate: true, site });
        context = ['layer', chunk.layer.id, first.key];
      } else {
        const exactRange = chunk.exact && mapped;
        const absoluteStart = exactRange ? chunk.base + start : chunk.base;
        const absoluteEnd = exactRange ? chunk.base + last + 1 : chunk.end;
        origin = { via, ...position(absoluteStart), start: at(absoluteStart), end: at(absoluteEnd) };
        if (approximate || !exactRange) Object.assign(origin, { approximate: true, site: { script: chunk.script, ...site } });
        context = chunk.exact && start !== undefined ? ['source', at(chunk.base + start)] : ['script', chunk.script, first.key];
      }
      if (markupSite) origin.markupSite = markupSite;
      recordExternalScript(specifier, origin, JSON.stringify([...context, via, markupSite]));
    };

    // Static module dependencies are declared at the top level and their specifiers are literals.
    for (const node of ast.body) {
      if (node.type === 'ImportDeclaration' || node.type === 'ExportNamedDeclaration' || node.type === 'ExportAllDeclaration') {
        if (node.source) recordScriptReference({
          specifier: node.source.value,
          via: node.type === 'ImportDeclaration' ? 'import' : 'reexport',
          node: node.source,
        }, 0, originalSite);
      }
    }

    const lax = !inlineDOMScript && (isLayer || Boolean(chunk.body));
    const parseRewrite = (code, tree) => {
      try {
        return tree.sourceType === 'script' ? parseScript(code, lax) : parseModule(code, lax);
      } catch (error) {
        if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
        totals.rejectedRewrite = true;
        return undefined;
      }
    };
    const twin = !isLayer && chunk.pair ? pairs.get(chunk.pair) : undefined;
    const exfiltration = twin?.found.has('data-exfiltration') ? undefined : { sites: new Map(), occurrences: [], latest: [] };
    // Reads one text: runs the rules on it, folds it, and queues the code it hands to eval and the like.
    const study = (tree, code, pass, known, identify) => {
      const evaluator = createEvaluator(tree, code, { runsAgain: isLayer || Boolean(chunk.body) });
      const original = pass === 0;
      const exact = original && chunk.exact;
      const locate = (node) => {
        const start = exact ? chunk.base + node.start : chunk.base;
        const end = exact ? chunk.base + node.end : chunk.end;
        return { ...position(start), start, end };
      };
      const locateFinding = (node, id) => {
        const anchor = locate(node);
        if (exact || id !== 'data-exfiltration') return anchor;
        return { ...anchor, approximate: true, site: { pass, start: node.start, end: node.end } };
      };
      const result = collectFindings(tree, code, evaluator, locateFinding, {
        concealed, generatedMarkup, maxWrittenMarkupChars: MAX_WRITTEN_MARKUP_CHARS,
      });
      for (const reference of result.externalScriptReferences ?? []) recordScriptReference(reference, pass, identify);
      if (exfiltration && !result.findings.some(({ id }) => id === 'data-exfiltration')) exfiltration.latest = [];
      for (const finding of result.findings) {
        if (finding.id === 'data-exfiltration') {
          if (!exfiltration) continue;
          exfiltration.finding ??= finding;
          mergeExfiltration(exfiltration, finding.evidence.occurrences, identify, chunk.base);
        } else if (!known?.has(finding.id)) mergeFinding(finding, chunk.layer);
      }
      for (const { code: payload, node, via, mode } of result.layers) {
        // This is how encoders fetch a global, not a payload worth showing.
        if (!mode && /^\s*return\s*[\w$./]+\s*;?\s*$/.test(payload)) continue;
        const anchor = locate(node);
        const site = { pass, start: node.start, end: node.end };
        const origin = isLayer ? {
          via, parentLayer: chunk.layer.id, ...(original ? { start: site.start, end: site.end } : { approximate: true, site }),
        } : sourceOrigin(via, anchor, exact, { script: chunk.script, ...site });
        queueLayer(payload, chunk.depth + 1, anchor, origin, mode);
      }
      const folded = rewrite(tree, code, evaluator);
      const foldedTree = folded.changes ? parseRewrite(folded.code, tree) : tree;
      const output = foldedTree ? folded : { code, changes: 0 };
      totals.unresolvedLookups += evaluator.stats.unresolvedAccessorCalls + evaluator.stats.unreadArrays;
      totals.exhausted ||= evaluator.stats.exhausted;
      totals.unresolvedCode ||= result.stats.unresolvedCode;
      return { result, output, outputTree: foldedTree ?? tree };
    };

    try {
      let identify = originalSite;
      const first = study(ast, chunk.code, 0, twin?.found, identify);
      if (twin) { twin.read = true; for (const finding of first.result.findings) twin.found.add(finding.id); }
      let { result, output, outputTree } = first;
      let tableCalls = result.stats.tableCalls;
      let unresolvedDynamicImports = result.unresolvedDynamicImports;
      let unresolvedImportScripts = result.unresolvedImportScripts;
      let unresolvedWorkerScripts = result.unresolvedWorkerScripts;
      let unresolvedWorkletModules = result.unresolvedWorkletModules;
      let unresolvedDOMScripts = result.unresolvedDOMScripts;
      let unresolvedDOMInlineScripts = result.unresolvedDOMInlineScripts;
      let unresolvedIframeSrcdoc = result.unresolvedIframeSrcdoc;
      let unresolvedDocumentWrite = result.unresolvedDocumentWrite;
      // Control-flow flattening is undone in the folded text, which is then read again: the calls it
      // hid are plain calls there. The first reading keeps the exact positions of what it found.
      // One table is often written in terms of another, so this is repeated while it still changes the text.
      try {
        const known = new Set(result.findings.map((finding) => finding.id));
        for (let round = 0; round < MAX_UNFLATTEN_ROUNDS; round++) {
          const flat = unflatten(outputTree, output.code);
          if (!flat.changes) break;
          const flatTree = parseRewrite(flat.code, outputTree);
          if (!flatTree) break;
          const before = identify;
          const { replacements: folded, trimStart = 0 } = output;
          const { replacements: flattened } = flat;
          const pass = round + 1;
          identify = (offset) => {
            const flatOffset = beforeRewrite(flattened, offset);
            if (typeof flatOffset === 'number') {
              const original = beforeRewrite(folded, flatOffset + trimStart);
              if (typeof original === 'number') return { key: before(original).key };
              return { key: `${pass}:${offset}`, replaced: original };
            }
            const start = beforeRewrite(folded, flatOffset.sourceStart + trimStart);
            const end = beforeRewrite(folded, flatOffset.sourceEnd + trimStart);
            return { key: `${pass}:${offset}`, replaced: {
              sourceStart: typeof start === 'number' ? start : start.sourceStart,
              sourceEnd: typeof end === 'number' ? end : end.sourceEnd,
            } };
          };
          const again = study(flatTree, flat.code, pass, known, identify);
          for (const finding of again.result.findings) known.add(finding.id);
          output = { ...again.output, changes: output.changes + flat.changes + again.output.changes };
          outputTree = again.outputTree;
          tableCalls = again.result.stats.tableCalls;
          unresolvedDynamicImports = again.result.unresolvedDynamicImports;
          unresolvedImportScripts = again.result.unresolvedImportScripts;
          unresolvedWorkerScripts = again.result.unresolvedWorkerScripts;
          unresolvedWorkletModules = again.result.unresolvedWorkletModules;
          unresolvedDOMScripts = again.result.unresolvedDOMScripts;
          unresolvedDOMInlineScripts = again.result.unresolvedDOMInlineScripts;
          unresolvedIframeSrcdoc = again.result.unresolvedIframeSrcdoc;
          unresolvedDocumentWrite = again.result.unresolvedDocumentWrite;
          // A sink only the later reading sees may be given code that could not be read.
          const stats = { ...result.stats, unreadDynamicCode: result.stats.unreadDynamicCode || again.result.stats.unreadDynamicCode };
          result = { ...result, stats };
        }
      } catch (error) {
        // If a later analysis cannot finish, keep the last validated output.
        if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
      }
      totals.tableCalls += tableCalls;
      // A later successful reading can resolve a destination that was unknown on the first pass.
      totals.unresolvedDynamicImports ||= unresolvedDynamicImports;
      totals.unresolvedImportScripts ||= unresolvedImportScripts;
      totals.unresolvedWorkerScripts ||= unresolvedWorkerScripts;
      totals.unresolvedWorkletModules ||= unresolvedWorkletModules;
      totals.unresolvedDOMScripts ||= unresolvedDOMScripts;
      totals.unresolvedDOMInlineScripts ||= unresolvedDOMInlineScripts;
      totals.unresolvedIframeSrcdoc ||= unresolvedIframeSrcdoc;
      totals.unresolvedDocumentWrite ||= unresolvedDocumentWrite;
      // A hostname-keyed XOR decoder cannot be read without the original site's hostname.
      if (result.stats.unreadDynamicCode && /\bcharCodeAt\s*\(/.test(chunk.code) && /\^/.test(chunk.code) && /\bhostname\b/.test(chunk.code)) totals.unreadDynamicCode = true;
      if (!isLayer) {
        rewritten.push({ chunk, code: output.code, parsed: true });
        totals.changes += output.changes;
        totals.calls += result.stats.calls;
        totals.opaqueCalls += result.stats.opaqueCalls;
        totals.identifiers += result.stats.identifiers;
        totals.hexIdentifiers += result.stats.hexIdentifiers;
      } else if (output.changes) {
        if (foldedLayerBytes + output.code.length > MAX_LAYER_BYTES) totals.skippedFoldedLayers = true;
        else {
          chunk.layer.code = output.code;
          foldedLayerBytes += output.code.length;
        }
      }
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      // The rules for this script did not finish, so whatever it contains is unreported.
      totals.aborted = true;
      report.metadata.diagnostics.push('analysis stopped early: the source is nested too deeply');
      if (!isLayer && !rewritten.some((item) => item.chunk === chunk)) rewritten.push({ chunk, code: chunk.code, parsed: false });
    }
    if (exfiltration?.finding) {
      const { finding, occurrences } = exfiltration;
      mergeFinding({ ...finding, evidence: { ...finding.evidence, occurrences } }, chunk.layer);
      twin?.found.add(finding.id);
    }
  }
  report.metadata.parsed = parsed;
  if (totals.rejectedRewrite) {
    report.metadata.diagnostics.push('A rewrite was discarded because its output could not be parsed. The last valid code was kept.');
  }

  // Keep real boundaries. A comment inside a script can look exactly like our display header.
  let deobfuscatedCode = rewritten[0]?.code ?? source;
  const scripts = [];
  if (input.kind === 'html') {
    deobfuscatedCode = '';
    for (const { chunk, code } of rewritten) {
      if (scripts.length) deobfuscatedCode += '\n\n';
      deobfuscatedCode += `// ${chunk.label}, line ${position(chunk.base).line}\n`;
      const start = deobfuscatedCode.length;
      deobfuscatedCode += code.trim();
      scripts.push({ start, end: deobfuscatedCode.length, body: Boolean(chunk.body) });
    }
  }
  report.input = {
    kind: input.kind,
    scripts: input.chunks.length,
    externalScripts: [...externalScripts.keys()],
    externalScriptReferences: [...externalScripts].map(([specifier, { origins }]) => ({ specifier, origins })),
  };
  if (totals.externalScriptsTruncated) report.input.externalScriptsTruncated = true;
  if (totals.externalScriptOriginsTruncated) report.input.externalScriptOriginsTruncated = true;
  if (totals.unresolvedDynamicImports) report.input.unresolvedDynamicImports = true;
  if (totals.unresolvedImportScripts) report.input.unresolvedImportScripts = true;
  if (totals.unresolvedWorkerScripts) report.input.unresolvedWorkerScripts = true;
  if (totals.unresolvedWorkletModules) report.input.unresolvedWorkletModules = true;
  if (totals.unresolvedDOMScripts) report.input.unresolvedDOMScripts = true;
  if (totals.unresolvedDOMInlineScripts) report.input.unresolvedDOMInlineScripts = true;
  if (totals.unresolvedIframeSrcdoc) report.input.unresolvedIframeSrcdoc = true;
  if (totals.unresolvedDocumentWrite) report.input.unresolvedDocumentWrite = true;
  if (totals.incompleteGeneratedHTML) report.input.incompleteGeneratedHTML = true;
  if (stored) report.input.unwrapped = { rounds: stored.rounds, serialized: stored.serialized, cutAtStart: Boolean(input.cutAtStart), cutAtEnd: Boolean(input.cutAtEnd) };
  report.deobfuscated = { code: deobfuscatedCode, changed: totals.changes > 0 || input.kind !== 'javascript' || Boolean(stored), layers };
  if (scripts.length) report.deobfuscated.scripts = scripts;

  // How much of the code the rules could actually read.
  const reasons = [];
  const omittedExternalScripts = externalScripts.size > 0 || totals.externalScriptsTruncated;
  if (omittedExternalScripts) reasons.push('External script contents were not analyzed.');
  if (totals.unresolvedDynamicImports) reasons.push('At least one import() destination could not be resolved statically.');
  if (totals.unresolvedImportScripts) reasons.push('At least one importScripts() destination could not be resolved statically.');
  if (totals.unresolvedWorkerScripts) reasons.push('At least one Worker, SharedWorker, or Service Worker destination could not be resolved statically.');
  if (totals.unresolvedWorkletModules) reasons.push('At least one Worklet module destination could not be resolved statically.');
  if (totals.unresolvedDOMScripts) reasons.push('At least one DOM script destination could not be resolved statically.');
  if (totals.unresolvedDOMInlineScripts) reasons.push('At least one inline DOM script could not be resolved statically at insertion.');
  if (totals.unresolvedIframeSrcdoc) reasons.push('At least one iframe srcdoc value could not be resolved statically.');
  if (totals.unresolvedDocumentWrite) reasons.push('HTML passed to document.write() or document.writeln() could not be resolved statically in at least one call.');
  if (totals.incompleteGeneratedHTML) reasons.push('Some generated HTML was unresolved, incomplete, ambiguous, or exceeded an analysis limit.');
  if (totals.externalScriptsTruncated) reasons.push('The resolved script specifier limit was reached. Some references could not be added to the external script list.');
  if (totals.externalScriptOriginsTruncated) reasons.push('The external script origin limit was reached. Some reference locations are missing.');
  const encoder = encoderSignature(source);
  if (!parsed) reasons.push('Part of the source could not be parsed, so no rules ran on it.');
  let opaque = false;
  if (totals.unreadDynamicCode) { opaque = true; reasons.push('Code passed to a dynamic execution sink could not be recovered, so its behavior is unknown.'); }
  if (totals.unresolvedLookups > 0) { opaque = true; reasons.push('Strings are hidden behind lookups that could not be resolved.'); }
  if (totals.hexIdentifiers >= 4 && totals.hexIdentifiers / Math.max(1, totals.identifiers) >= 0.3 && totals.opaqueCalls > 0) {
    opaque = true;
    reasons.push('Names are machine-generated and calls go through computed properties that could not be read.');
  }
  if (totals.tableCalls > 0) {
    opaque = true;
    reasons.push('Calls are routed through a table of helper functions (control-flow flattening), which is not followed; what they really call may be missed.');
  }
  // AAEncode is never decoded here; JSFuck and JJEncode count as unread only when no payload came out.
  const unread = totals.encodedUnread ?? (encoder === 'AAEncode' || (encoder && !layers.length) ? encoder : undefined);
  if (unread) { opaque = true; reasons.push(`The source is encoded with ${unread} and its payload could not be recovered.`); }
  if (totals.aborted) { opaque = true; reasons.push('Part of the code is nested too deeply to walk, so the rules did not run on it.'); }
  if (totals.exhausted) reasons.push('The analysis budget ran out before all input could be checked.');
  if (totals.invalidLayer) {
    const message = 'A decoded layer could not be parsed, so its contents were not analysed.';
    reasons.push(message);
    report.metadata.diagnostics.push(message);
  }
  if (totals.unresolvedCode) {
    const message = 'Some dynamically executed code could not be resolved statically.';
    reasons.push(message);
    report.metadata.diagnostics.push(message);
  }
  if (totals.skippedLayers) reasons.push('More decoded layers exist than were analysed; the ones past the limit are unread.');
  if (totals.skippedLayerOrigins) reasons.push('The decoded layer origin limit was reached; some origins are missing.');
  if (totals.skippedFoldedLayers) reasons.push('The rewritten layer output limit was reached; indicator extraction used only the original text for some layers.');
  // Code that had to be unwrapped from an encoder was hidden on purpose, whatever it turns out to do.
  if (totals.unwrapped && !merged.has('obfuscation')) {
    const { severity, title, description } = RULES.obfuscation;
    merged.set('obfuscation', { id: 'obfuscation', severity, title, description, location: { line: totals.unwrapped.line, column: 0 }, evidence: { snippet: totals.unwrapped.snippet, occurrences: [] } });
  }
  if (php) reasons.push('This is a PHP file. Only the JavaScript between its PHP blocks, or printed by them as quoted text, was analysed; the PHP was not.');
  // The page scan reads such a page both ways, but one can be written so that neither reading sees a script.
  const ambiguous = Boolean(input.ambiguous);
  if (ambiguous) reasons.push('The markup can be read more than one way, or is nested too deeply to follow, so a script may have been missed.');
  const cut = report.input.unwrapped && (report.input.unwrapped.cutAtStart || report.input.unwrapped.cutAtEnd);
  if (stored) {
    const times = stored.rounds === 1 ? '' : ` (${stored.rounds} levels)`;
    reasons.push(`The input is text as a database stores it${stored.serialized ? ', inside PHP serialized data' : ''}, and was unwrapped before it was read: its backslash escapes were undone${times}. Positions refer to the text as given.`);
    if (input.cutAtStart) reasons.push('The text starts inside a script, so the start of that script is missing.');
    if (input.cutAtEnd) reasons.push('The text ends inside a script, so the end of that script may be missing.');
  }
  const partial = totals.exhausted || totals.invalidLayer || totals.unresolvedCode || totals.unresolvedDynamicImports ||
    totals.unresolvedImportScripts || totals.unresolvedWorkerScripts || totals.unresolvedWorkletModules ||
    totals.unresolvedDOMScripts || totals.unresolvedDOMInlineScripts || totals.unresolvedIframeSrcdoc ||
    totals.unresolvedDocumentWrite || totals.incompleteGeneratedHTML || totals.skippedLayers || totals.skippedLayerOrigins ||
    totals.skippedFoldedLayers || omittedExternalScripts || php || cut || ambiguous;
  report.verdict = { confidence: opaque || !parsed || (ambiguous && !merged.size) ? 'low' : partial ? 'medium' : 'high', reasons };
  if (opaque) {
    const { severity, title, description } = RULES['opaque-code'];
    merged.set('opaque-code', { id: 'opaque-code', severity, title, description, location: { line: 1, column: 0 }, evidence: { snippet: source.trim().slice(0, 160), occurrences: [] } });
  }

  const findings = [...merged.values()].sort((a, b) => a.location.line - b.location.line || a.location.column - b.location.column);
  for (const finding of findings) addFinding(report, finding);

  const layerTexts = layers.flatMap(({ code, originalCode }) => code === originalCode ? [code] : [originalCode, code]);
  report.indicators = extractIndicators([source, report.deobfuscated.changed ? deobfuscatedCode : '', ...layerTexts].join('\n'));
  const coverageReasons = [];
  if (php) coverageReasons.push('php_not_analyzed');
  if (ambiguous) coverageReasons.push('ambiguous_markup');
  if (opaque) coverageReasons.push('opaque_code');
  if (totals.invalidLayer) coverageReasons.push('invalid_decoded_layer');
  if (totals.unresolvedCode) coverageReasons.push('unresolved_dynamic_code');
  if (totals.exhausted) coverageReasons.push('analysis_budget_exhausted');
  if (totals.skippedLayers) coverageReasons.push('decoded_layer_limit');
  if (totals.skippedLayerOrigins) coverageReasons.push('decoded_layer_origin_limit');
  if (totals.skippedFoldedLayers) coverageReasons.push('rewritten_layer_limit');
  report.coverage = analysisCoverage(report, coverageReasons);
  scoreReport(report, parsed && !ambiguous, {code: rewritten.find(({chunk, parsed}) => !chunk.depth && parsed)?.code});
  if (captureDecryptionContext) decryptionContexts.set(report, { rewritten, source, at, position });
  return report;
}

/** The readable form of a script: folded strings, resolved lookups and every decoded layer. */
export function deobfuscate(source, options = {}) {
  const report = analyzeSync(source, options);
  return { code: report.deobfuscated.code, layers: report.deobfuscated.layers, diagnostics: report.metadata.diagnostics };
}

/** Include authenticated embedded plaintext in the static report without executing the input. */
export async function analyze(source, options = {}) {
  const report = analyzeSync(source, options, true);
  const coverageReasons = [...report.coverage.reasons];
  report.decryptedStrings = [];
  const { rewritten, source: normalized, at, position } = decryptionContexts.get(report);
  decryptionContexts.delete(report);
  const budget = { remaining: 16 }, occurrences = [], reconstructedUrls = [];
  let checkedScripts = 0, skippedScripts = false;
  for (const { chunk, code, parsed } of rewritten) {
    if (!parsed) continue;
    if (checkedScripts++ >= 512) { skippedScripts = true; break; }
    let values;
    try {
      const context = {};
      values = await decryptEmbeddedStrings(chunk.code, { ...options, allowReturnOutsideFunction: chunk.body }, budget, context);
      reconstructedUrls.push(...(context.websocketUrls ?? []));
    } catch (error) {
      report.verdict.confidence = 'low';
      report.verdict.reasons.push('Embedded encrypted strings could not be checked.');
      coverageReasons.push('encrypted_string_analysis_failed');
      report.metadata.diagnostics.push(`Encrypted-string analysis failed: ${error instanceof Error ? error.message : 'unknown error'}`);
      continue;
    }
    const replacing = /\.srcdoc\s*=/.test(code) && /\.style\.display\s*=\s*["']none["']/.test(code);
    const sending = /\bWebSocket\b/.test(code) && /\.send\s*\(/.test(code);
    for (const value of values) {
      const start = chunk.exact ? chunk.base + value.start : chunk.base;
      const end = chunk.exact ? chunk.base + value.end : chunk.end;
      const mapped = { ...value, start: at(start), end: at(end) };
      report.decryptedStrings.push(mapped);
      const text = value.text;
      if (!replacing || !sending || !/<input\b/i.test(text) || !/(?:cc-number|cardnumber)/i.test(text) ||
          !/(?:cc-exp|expir)/i.test(text) || !/(?:cc-csc|cvv|cvc)/i.test(text) || !/\bpostMessage\s*\(/.test(text)) continue;
      const { line, column } = position(start);
      const snippet = normalized.slice(start, end).replace(/\s+/g, ' ').slice(0, 160);
      occurrences.push({ line, column, start: mapped.start, end: mapped.end, snippet,
        detail: 'Decrypted card form posts data to parent; iframe replacement and WebSocket sending appear in the script.' });
    }
  }
  if (budget.exhausted) {
    if (report.verdict.confidence === 'high') report.verdict.confidence = 'medium';
    report.verdict.reasons.push('The encrypted-string analysis limit was reached; some candidates were not checked.');
    coverageReasons.push('encrypted_string_limit');
  }
  if (skippedScripts) {
    if (report.verdict.confidence === 'high') report.verdict.confidence = 'medium';
    report.verdict.reasons.push('The encrypted-string analysis script limit was reached; some scripts were not checked.');
    coverageReasons.push('encrypted_string_script_limit');
  }
  const extra = extractIndicators(JSON.stringify([...report.decryptedStrings.map((item) => item.text), ...reconstructedUrls]));
  for (const key of Object.keys(report.indicators)) report.indicators[key] = [...new Set([...report.indicators[key], ...extra[key]])];
  if (occurrences.length) {
    const rule = RULES['payment-form-skimmer'], first = occurrences[0];
    addFinding(report, { id: 'payment-form-skimmer', severity: rule.severity, title: rule.title, description: rule.description,
      location: { line: first.line, column: first.column }, evidence: { snippet: first.snippet, occurrences: occurrences.slice(0, MAX_OCCURRENCES) } });
    report.findings.sort((a, b) => a.location.line - b.location.line || a.location.column - b.location.column);
    scoreReport(report, report.metadata.parsed && report.risk !== 'unknown');
  }
  report.coverage = analysisCoverage(report, coverageReasons);
  if (report.scoring && (report.decryptedStrings.length || report.coverage.reasons.some(reason => !['opaque_code', 'limited_confidence', 'unresolved_dom_script', 'external_scripts_not_analyzed'].includes(reason)))) {
    scoreReport(report, report.metadata.parsed && report.risk !== 'unknown');
  }
  return report;
}
