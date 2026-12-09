import { parse } from 'acorn';
import { createReport, addFinding } from './report.js';
import { validateSource } from './validate.js';
import { extractIndicators } from './indicators.js';
import { decodeStaticStrings } from './decode.js';
import { collectFindings, RULES } from './rules.js';
import { createEvaluator } from './fold.js';
import { rewrite } from './deobfuscate.js';
import { extractScripts, looksLikeHtml, startsLikeHtml } from './html.js';

const MAX_LAYER_DEPTH = 5;
const MAX_LAYERS = 40;
const MAX_LAYER_BYTES = 1024 * 1024;
const MAX_OCCURRENCES = 50;
const SEVERITIES = ['critical', 'high', 'medium', 'low'];

function parseProgram(code, layer) {
  const options = { ecmaVersion: 'latest', locations: true, allowHashBang: true, allowReturnOutsideFunction: layer };
  try {
    return parse(code, { ...options, sourceType: 'module' });
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    return parse(code, { ...options, sourceType: 'script' });
  }
}

function encoderSignature(source) {
  const dense = source.replace(/\s/g, '');
  if (dense.length >= 100 && /^[[\]()!+]+$/.test(dense)) return 'JSFuck';
  if (/[\w$]+=~\[\];/.test(dense.slice(0, 200))) return 'JJEncode';
  if (/ﾟωﾟ|ﾟДﾟ|ﾟΘﾟ/.test(source)) return 'AAEncode';
  return undefined;
}

export function analyze(source, options = {}) {
  validateSource(source, options);
  const report = createReport(source, options.metadata ?? {}, options);
  const decoded = decodeStaticStrings(source, options);
  report.decodedStrings = decoded.decodedStrings;
  report.metadata.diagnostics = [...decoded.diagnostics];

  const lineStarts = [0];
  for (let index = source.indexOf('\n'); index !== -1; index = source.indexOf('\n', index + 1)) lineStarts.push(index + 1);
  const position = (offset) => {
    let low = 0;
    let high = lineStarts.length - 1;
    while (low < high) { const mid = (low + high + 1) >> 1; if (lineStarts[mid] <= offset) low = mid; else high = mid - 1; }
    return { line: low + 1, column: offset - lineStarts[low] };
  };

  // What was pasted: a script, a javascript: URL, or HTML carrying scripts and handlers.
  let input = { kind: 'javascript', chunks: [{ code: source, base: 0, end: source.length, exact: true, label: 'script' }], externalScripts: [] };
  let wholeAst;
  let wholeError;
  if (/^\s*javascript:/i.test(source)) {
    input = extractScripts(source);
  } else {
    try {
      wholeAst = parseProgram(source, false);
    } catch (error) {
      if (!(error instanceof SyntaxError) && !(error instanceof RangeError)) throw error;
      wholeError = error;
    }
    // JavaScript treats a leading <!-- as a comment, so a page that opens with one parses as an empty
    // script. Text that opens like a document is read as one whenever it carries any script at all.
    if (wholeError ? looksLikeHtml(source) : startsLikeHtml(source)) {
      const extracted = extractScripts(source);
      if (extracted.chunks.length || extracted.externalScripts.length) input = extracted;
    }
  }

  const merged = new Map();
  const layers = [];
  const rewritten = [];
  const totals = { calls: 0, opaqueCalls: 0, identifiers: 0, hexIdentifiers: 0, unresolvedLookups: 0, exhausted: false, changes: 0 };
  const seenLayers = new Set();
  let layerBytes = 0;
  let parsed = true;

  const mergeFinding = (finding, layer) => {
    if (!merged.has(finding.id)) merged.set(finding.id, { ...finding, evidence: { ...finding.evidence, occurrences: [] } });
    const { occurrences } = merged.get(finding.id).evidence;
    for (const occurrence of finding.evidence.occurrences) {
      if (occurrences.length >= MAX_OCCURRENCES) break;
      occurrences.push(layer ? { ...occurrence, layer } : occurrence);
    }
  };

  const queue = input.chunks.map((chunk) => ({ ...chunk, depth: 0 }));
  // Text handed over by the emulator: code and actions it observed. It is only ever parsed, like any layer.
  for (const item of options.observed ?? []) {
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
      if (isLayer) continue;
      parsed = false;
      const where = input.kind === 'javascript' ? '' : ` in ${chunk.label} at line ${position(chunk.base).line}`;
      report.metadata.diagnostics.push(tooDeep
        ? `parse error: the source is nested too deeply to analyze${where}`
        : `parse error at line ${error.loc?.line ?? '?'} column ${error.loc?.column ?? '?'}${where}`);
      if (!isLayer) rewritten.push({ chunk, code: chunk.code });
      continue;
    }

    try {
      const evaluator = createEvaluator(ast, chunk.code);
      const locate = (node) => {
        const start = chunk.exact ? chunk.base + node.start : chunk.base;
        const end = chunk.exact ? chunk.base + node.end : chunk.end;
        return { ...position(start), start, end };
      };
      const result = collectFindings(ast, chunk.code, evaluator, locate);
      for (const finding of result.findings) mergeFinding(finding, chunk.depth);
      const output = rewrite(ast, chunk.code, evaluator);
      if (!isLayer) {
        rewritten.push({ chunk, code: output.code });
        totals.changes += output.changes;
        totals.calls += result.stats.calls;
        totals.opaqueCalls += result.stats.opaqueCalls;
        totals.identifiers += result.stats.identifiers;
        totals.hexIdentifiers += result.stats.hexIdentifiers;
      }
      totals.unresolvedLookups += evaluator.stats.unresolvedAccessorCalls;
      totals.exhausted ||= evaluator.stats.exhausted;

      for (const layer of result.layers) {
        // `Function("return escape")()` is how encoders fetch a global, not a payload worth showing.
        if (/^\s*return\s*[\w$./]+\s*;?\s*$/.test(layer.code)) continue;
        if (seenLayers.has(layer.code)) continue;
        // A layer left unread is unread code: decoys must not be able to push the real one past a limit quietly.
        if (chunk.depth >= MAX_LAYER_DEPTH || layers.length >= MAX_LAYERS || layerBytes + layer.code.length > MAX_LAYER_BYTES) { totals.skippedLayers = true; continue; }
        seenLayers.add(layer.code);
        layerBytes += layer.code.length;
        const anchor = locate(layer.node);
        layers.push({ depth: chunk.depth + 1, via: layer.via, line: anchor.line, code: layer.code });
        queue.push({ code: layer.code, base: anchor.start, end: anchor.end, exact: false, label: layer.via, depth: chunk.depth + 1 });
      }
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      // The rules for this script did not finish, so whatever it contains is unreported.
      totals.aborted = true;
      report.metadata.diagnostics.push('analysis stopped early: the source is nested too deeply');
      if (!isLayer && !rewritten.some((item) => item.chunk === chunk)) rewritten.push({ chunk, code: chunk.code });
    }
  }
  report.metadata.parsed = parsed;

  const deobfuscatedCode = input.kind === 'html'
    ? rewritten.map((item) => `// ${item.chunk.label}, line ${position(item.chunk.base).line}\n${item.code.trim()}`).join('\n\n')
    : rewritten[0]?.code ?? source;
  report.input = { kind: input.kind, scripts: input.chunks.length, externalScripts: [...new Set(input.externalScripts)] };
  report.deobfuscated = { code: deobfuscatedCode, changed: totals.changes > 0 || input.kind !== 'javascript', layers };

  // How much of the code the rules could actually read.
  const reasons = [];
  const encoder = encoderSignature(source);
  if (!parsed) reasons.push('Part of the source could not be parsed, so no rules ran on it.');
  let opaque = false;
  if (totals.unresolvedLookups > 0) { opaque = true; reasons.push('Strings are hidden behind lookups that could not be resolved.'); }
  if (totals.hexIdentifiers >= 4 && totals.hexIdentifiers / Math.max(1, totals.identifiers) >= 0.3 && totals.opaqueCalls > 0) {
    opaque = true;
    reasons.push('Names are machine-generated and calls go through computed properties that could not be read.');
  }
  // JJEncode and AAEncode are never decoded here; JSFuck counts as unread only when no payload came out.
  if (encoder && (encoder !== 'JSFuck' || !layers.length)) { opaque = true; reasons.push(`The source is encoded with ${encoder} and its payload could not be recovered.`); }
  if (totals.aborted) { opaque = true; reasons.push('Part of the code is nested too deeply to walk, so the rules did not run on it.'); }
  if (totals.exhausted) reasons.push('The analysis budget ran out before every expression was evaluated.');
  if (totals.skippedLayers) reasons.push('More decoded layers exist than were analysed; the ones past the limit are unread.');
  report.verdict = { confidence: opaque || !parsed ? 'low' : totals.exhausted || totals.skippedLayers ? 'medium' : 'high', reasons };
  if (opaque) {
    const { severity, title, description } = RULES['opaque-code'];
    merged.set('opaque-code', { id: 'opaque-code', severity, title, description, location: { line: 1, column: 0 }, evidence: { snippet: source.trim().slice(0, 160), occurrences: [] } });
  }

  const findings = [...merged.values()].sort((a, b) => a.location.line - b.location.line || a.location.column - b.location.column);
  for (const finding of findings) addFinding(report, finding);

  report.indicators = extractIndicators([source, report.deobfuscated.changed ? deobfuscatedCode : '', ...layers.map((layer) => layer.code)].join('\n'));
  report.scoreBreakdown = report.findings.map((item) => ({ id: item.id, points: RULES[item.id].points }));
  report.score = Math.min(100, report.scoreBreakdown.reduce((score, item) => score + item.points, 0));
  const worst = SEVERITIES.find((severity) => report.findings.some((item) => item.severity === severity));
  report.risk = worst === 'critical' ? 'critical'
    : worst === 'high' || report.score >= 60 ? 'high'
      : worst === 'medium' || report.score >= 30 ? 'medium'
        : report.score > 0 ? 'low' : 'none';
  return report;
}

/** The readable form of a script: folded strings, resolved lookups and every decoded layer. */
export function deobfuscate(source, options = {}) {
  const report = analyze(source, options);
  return { code: report.deobfuscated.code, layers: report.deobfuscated.layers, diagnostics: report.metadata.diagnostics };
}
