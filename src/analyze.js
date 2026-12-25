import { parseModule, parseProgram, parseScript } from './parse.js';
import { createReport, addFinding } from './report.js';
import { validateSource } from './validate.js';
import { extractIndicators } from './indicators.js';
import { decodeStaticStrings } from './decode.js';
import { collectFindings, RULES } from './rules.js';
import { createEvaluator } from './fold.js';
import { rewrite } from './deobfuscate.js';
import { extractScripts, looksLikeHtml, startsLikeHtml } from './html.js';
import { decodeJJEncode } from './jjencode.js';
import { unflatten } from './unflatten.js';
import { readPhp, startsLikePhp, phpScripts } from './php.js';
import { unwrapStored } from './unwrap.js';
import { decryptEmbeddedStrings } from './decrypt.js';

const MAX_LAYER_DEPTH = 5;
const MAX_LAYERS = 40;
const MAX_LAYER_BYTES = 1024 * 1024;
const MAX_OCCURRENCES = 50;
const MAX_UNFLATTEN_ROUNDS = 6;
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
// Internal extraction state stays out of the public, JSON-serializable report.
const decryptionContexts = new WeakMap();

function scoreReport(report, parsed) {
  report.scoreBreakdown = report.findings.map((item) => ({ id: item.id, points: RULES[item.id].points }));
  report.score = Math.min(100, report.scoreBreakdown.reduce((score, item) => score + item.points, 0));
  const worst = SEVERITIES.find((severity) => report.findings.some((item) => item.severity === severity));
  report.risk = worst === 'critical' ? 'critical'
    : worst === 'high' || report.score >= 60 ? 'high'
      : worst === 'medium' || report.score >= 30 ? 'medium'
        : report.score > 0 ? 'low' : parsed ? 'none' : 'unknown';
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
  const seenLayers = new Set();
  let layerBytes = 0;
  let parsed = true;

  const mergeFinding = (finding, layer) => {
    if (!merged.has(finding.id)) merged.set(finding.id, { ...finding, evidence: { ...finding.evidence, occurrences: [] } });
    const { occurrences } = merged.get(finding.id).evidence;
    for (const occurrence of finding.evidence.occurrences) {
      if (occurrences.length >= MAX_OCCURRENCES) break;
      // Offsets are kept in the text being read until here, where they are taken to the text as given.
      const placed = stored ? { ...occurrence, start: at(occurrence.start), end: at(occurrence.end) } : occurrence;
      occurrences.push(layer ? { ...placed, layer } : placed);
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

  const queue = input.chunks.map((chunk) => ({ ...chunk, depth: 0 }));
  const pairs = new Map(); // per script with two readings: how many are left, whether one parsed, what it showed
  for (const { pair } of input.chunks) if (pair) pairs.set(pair, { left: (pairs.get(pair)?.left ?? 0) + 1, read: false, found: new Set() });
  // Scripts a PHP file prints with echo are read as layers, as is text handed over by the emulator:
  // code and actions it observed. All of it is only ever parsed.
  const printedScripts = php?.printed.trim()
    ? extractScripts(php.printed).chunks.map((chunk) => ({ code: chunk.code, via: `PHP output, ${chunk.label}` })) : [];
  for (const item of [...printedScripts, ...(options.observed ?? [])]) {
    if (typeof item?.code !== 'string' || !item.code.trim() || seenLayers.has(item.code)) continue;
    if (layers.length >= MAX_LAYERS || layerBytes + item.code.length > MAX_LAYER_BYTES) { totals.skippedLayers = true; continue; }
    seenLayers.add(item.code);
    layerBytes += item.code.length;
    layers.push({ depth: 1, via: String(item.via), line: 1, code: item.code });
    queue.push({ code: item.code, base: 0, end: source.length, exact: false, label: String(item.via), depth: 1 });
  }
  // Read by position: shift() moves every remaining entry, which is quadratic over a page of many scripts.
  for (let next = 0; next < queue.length; next++) {
    const chunk = queue[next];
    const isLayer = chunk.depth > 0;
    // A JJEncode blob spells its payload from a fixed table, so the payload is read off and analysed as a layer.
    if (JJENCODE_START.test(chunk.code)) {
      const payload = decodeJJEncode(chunk.code);
      if (!payload?.trim()) totals.encodedUnread = 'JJEncode';
      else if (!seenLayers.has(payload)) {
        if (chunk.depth >= MAX_LAYER_DEPTH || layers.length >= MAX_LAYERS || layerBytes + payload.length > MAX_LAYER_BYTES) totals.skippedLayers = true;
        else {
          seenLayers.add(payload);
          layerBytes += payload.length;
          layers.push({ depth: chunk.depth + 1, via: 'JJEncode', line: position(chunk.base).line, code: payload });
          totals.unwrapped ??= { line: position(chunk.base).line, snippet: chunk.code.trim().slice(0, 160) };
          queue.push({ code: payload, base: chunk.base, end: chunk.end, exact: false, label: 'JJEncode', depth: chunk.depth + 1 });
        }
      }
    }
    let ast;
    try {
      ast = !isLayer && input.kind === 'javascript' && wholeAst ? wholeAst
        : !isLayer && input.kind === 'javascript' && wholeError ? (() => { throw wholeError; })()
          : parseProgram(chunk.code, isLayer || Boolean(chunk.body));
    } catch (error) {
      if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
      // Acorn reports its own stack exhaustion as a syntax error; the code may well be valid.
      const tooDeep = error instanceof RangeError || /stack space/i.test(error.message);
      if (tooDeep) totals.aborted = true;
      if (isLayer) {
        totals.invalidLayer = true;
        continue;
      }
      if (chunk.maybePhp) continue;
      // One of two readings of the same script; only if neither parses is the script unread.
      const twin = !tooDeep && chunk.pair ? pairs.get(chunk.pair) : undefined;
      if (twin?.read) continue;
      if (twin && twin.left-- > 1) continue;
      parsed = false;
      const where = input.kind === 'javascript' ? '' : ` in ${chunk.label} at line ${position(chunk.base).line}`;
      report.metadata.diagnostics.push(tooDeep
        ? `parse error: the source is nested too deeply to analyze${where}`
        : `parse error at line ${error.loc?.line ?? '?'} column ${error.loc?.column ?? '?'}${where}`);
      if (!isLayer) rewritten.push({ chunk, code: chunk.code, parsed: false });
      continue;
    }

    const lax = isLayer || Boolean(chunk.body);
    const parseRewrite = (code, tree) => {
      try {
        return tree.sourceType === 'script' ? parseScript(code, lax) : parseModule(code, lax);
      } catch (error) {
        if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
        totals.rejectedRewrite = true;
        return undefined;
      }
    };
    // Reads one text: runs the rules on it, folds it, and queues the code it hands to eval and the like.
    // `known` names findings already reported for the same script, which a second reading must not repeat.
    const study = (tree, code, exact, known) => {
      const evaluator = createEvaluator(tree, code, { runsAgain: isLayer || Boolean(chunk.body) });
      const locate = (node) => {
        const start = exact ? chunk.base + node.start : chunk.base;
        const end = exact ? chunk.base + node.end : chunk.end;
        return { ...position(start), start, end };
      };
      const result = collectFindings(tree, code, evaluator, locate, { concealed });
      for (const finding of result.findings) if (!known?.has(finding.id)) mergeFinding(finding, chunk.depth);
      const folded = rewrite(tree, code, evaluator);
      const foldedTree = folded.changes ? parseRewrite(folded.code, tree) : tree;
      const output = foldedTree ? folded : { code, changes: 0 };
      totals.unresolvedLookups += evaluator.stats.unresolvedAccessorCalls + evaluator.stats.unreadArrays;
      totals.exhausted ||= evaluator.stats.exhausted;
      totals.unresolvedCode ||= result.stats.unresolvedCode;
      return { result, output, outputTree: foldedTree ?? tree, locate };
    };

    try {
      const twin = !isLayer && chunk.pair ? pairs.get(chunk.pair) : undefined;
      const first = study(ast, chunk.code, chunk.exact, twin?.found);
      if (twin) { twin.read = true; for (const finding of first.result.findings) twin.found.add(finding.id); }
      let { result, output, outputTree, locate } = first;
      let tableCalls = result.stats.tableCalls;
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
          const again = study(flatTree, flat.code, false, known);
          for (const finding of again.result.findings) known.add(finding.id);
          output = { code: again.output.code, changes: output.changes + flat.changes + again.output.changes };
          outputTree = again.outputTree;
          tableCalls = again.result.stats.tableCalls;
          // A sink only the later reading sees may be given code that could not be read.
          const stats = { ...result.stats, unreadDynamicCode: result.stats.unreadDynamicCode || again.result.stats.unreadDynamicCode };
          result = { ...result, stats, layers: [...result.layers.map((layer) => ({ ...layer, at: layer.at ?? locate(layer.node) })), ...again.result.layers.map((layer) => ({ ...layer, at: again.locate(layer.node) }))] };
        }
      } catch (error) {
        // If a later analysis cannot finish, keep the last validated output.
        if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
      }
      totals.tableCalls += tableCalls;
      // A hostname-keyed XOR decoder cannot be read without the original site's hostname.
      if (result.stats.unreadDynamicCode && /\bcharCodeAt\s*\(/.test(chunk.code) && /\^/.test(chunk.code) && /\bhostname\b/.test(chunk.code)) totals.unreadDynamicCode = true;
      if (!isLayer) {
        rewritten.push({ chunk, code: output.code, parsed: true });
        totals.changes += output.changes;
        totals.calls += result.stats.calls;
        totals.opaqueCalls += result.stats.opaqueCalls;
        totals.identifiers += result.stats.identifiers;
        totals.hexIdentifiers += result.stats.hexIdentifiers;
      }

      for (const layer of result.layers) {
        // `Function("return escape")()` is how encoders fetch a global, not a payload worth showing.
        if (/^\s*return\s*[\w$./]+\s*;?\s*$/.test(layer.code)) continue;
        if (seenLayers.has(layer.code)) continue;
        // A layer left unread is unread code: decoys must not be able to push the real one past a limit quietly.
        if (chunk.depth >= MAX_LAYER_DEPTH || layers.length >= MAX_LAYERS || layerBytes + layer.code.length > MAX_LAYER_BYTES) { totals.skippedLayers = true; continue; }
        seenLayers.add(layer.code);
        layerBytes += layer.code.length;
        const anchor = layer.at ?? locate(layer.node);
        layers.push({ depth: chunk.depth + 1, via: layer.via, line: anchor.line, code: layer.code });
        queue.push({ code: layer.code, base: anchor.start, end: anchor.end, exact: false, label: layer.via, depth: chunk.depth + 1 });
      }
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      // The rules for this script did not finish, so whatever it contains is unreported.
      totals.aborted = true;
      report.metadata.diagnostics.push('analysis stopped early: the source is nested too deeply');
      if (!isLayer && !rewritten.some((item) => item.chunk === chunk)) rewritten.push({ chunk, code: chunk.code, parsed: false });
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
  report.input = { kind: input.kind, scripts: input.chunks.length, externalScripts: [...new Set(input.externalScripts)] };
  if (stored) report.input.unwrapped = { rounds: stored.rounds, serialized: stored.serialized, cutAtStart: Boolean(input.cutAtStart), cutAtEnd: Boolean(input.cutAtEnd) };
  report.deobfuscated = { code: deobfuscatedCode, changed: totals.changes > 0 || input.kind !== 'javascript' || Boolean(stored), layers };
  if (scripts.length) report.deobfuscated.scripts = scripts;

  // How much of the code the rules could actually read.
  const reasons = [];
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
  if (totals.exhausted) reasons.push('The analysis budget ran out before every expression was evaluated.');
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
  const partial = totals.exhausted || totals.invalidLayer || totals.unresolvedCode || totals.skippedLayers || php || cut || ambiguous;
  report.verdict = { confidence: opaque || !parsed || (ambiguous && !merged.size) ? 'low' : partial ? 'medium' : 'high', reasons };
  if (opaque) {
    const { severity, title, description } = RULES['opaque-code'];
    merged.set('opaque-code', { id: 'opaque-code', severity, title, description, location: { line: 1, column: 0 }, evidence: { snippet: source.trim().slice(0, 160), occurrences: [] } });
  }

  const findings = [...merged.values()].sort((a, b) => a.location.line - b.location.line || a.location.column - b.location.column);
  for (const finding of findings) addFinding(report, finding);

  report.indicators = extractIndicators([source, report.deobfuscated.changed ? deobfuscatedCode : '', ...layers.map((layer) => layer.code)].join('\n'));
  scoreReport(report, parsed && !ambiguous);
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
  }
  if (skippedScripts) {
    if (report.verdict.confidence === 'high') report.verdict.confidence = 'medium';
    report.verdict.reasons.push('The encrypted-string analysis script limit was reached; some scripts were not checked.');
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
  return report;
}
