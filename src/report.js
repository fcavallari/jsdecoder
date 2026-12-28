function copyJsonValue(value, label) {
  const seen = new Set();
  const check = (item) => {
    if (item === null || typeof item === 'string' || typeof item === 'boolean') return;
    if (typeof item === 'number' && Number.isFinite(item)) return;
    if (typeof item !== 'object' || seen.has(item) ||
        (Object.getPrototypeOf(item) !== Object.prototype && !Array.isArray(item))) {
      throw new TypeError(`${label} must be JSON-serializable`);
    }
    if (Object.getOwnPropertySymbols(item).length ||
        (Array.isArray(item) && Object.keys(item).length !== item.length)) {
      throw new TypeError(`${label} must be JSON-serializable`);
    }
    if (Array.isArray(item)) {
      for (let index = 0; index < item.length; index += 1) {
        if (!Object.hasOwn(item, index)) {
          throw new TypeError(`${label} must be JSON-serializable`);
        }
      }
    }
    seen.add(item);
    for (const key of Object.keys(item)) check(item[key]);
    seen.delete(item);
  };
  check(value);
  let serialized;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw new TypeError(`${label} must be JSON-serializable`);
  }
  if (serialized === undefined) {
    throw new TypeError(`${label} must be JSON-serializable`);
  }
  return JSON.parse(serialized);
}

export function createReport(source, metadata = {}, options = {}) {
  if (typeof source !== 'string') {
    throw new TypeError('source must be a string');
  }
  const sourceBytes = utf8ByteLength(source);
  const maxSourceBytes = options.maxSourceBytes ?? 2 * 1024 * 1024;
  if (!Number.isSafeInteger(maxSourceBytes) || maxSourceBytes < 0) throw new TypeError('maxSourceBytes must be a non-negative safe integer');
  if (sourceBytes > maxSourceBytes) throw new RangeError(`source exceeds the ${maxSourceBytes === 2 * 1024 * 1024 ? '2 MiB' : `${maxSourceBytes} bytes`} limit`);
  const extra = copyJsonValue(metadata, 'metadata');

  return {
    version: 1,
    metadata: { ...extra, sourceBytes, parsed: false, diagnostics: [] },
    findings: []
  };
}

export function addFinding(report, finding) {
  if (!report || !Array.isArray(report.findings)) {
    throw new TypeError('report must be created by createReport');
  }
  report.findings.push(copyJsonValue(finding, 'finding'));
  return report;
}

const INPUT_COVERAGE_REASONS = [
  ['unresolvedDynamicImports', 'unresolved_dynamic_import'],
  ['unresolvedImportScripts', 'unresolved_import_scripts'],
  ['unresolvedWorkerScripts', 'unresolved_worker_script'],
  ['unresolvedWorkletModules', 'unresolved_worklet_module'],
  ['unresolvedDOMScripts', 'unresolved_dom_script'],
  ['unresolvedDOMInlineScripts', 'unresolved_dom_inline_script'],
  ['unresolvedIframeSrcdoc', 'unresolved_iframe_srcdoc'],
  ['unresolvedDocumentWrite', 'unresolved_document_write'],
  ['incompleteGeneratedHTML', 'incomplete_generated_html'],
  ['externalScriptsTruncated', 'external_script_limit'],
  ['externalScriptOriginsTruncated', 'external_script_origin_limit'],
];

export function analysisCoverage(report, extraReasons = []) {
  const { input, metadata, verdict } = report;
  const reasons = new Set();
  if (metadata.parsed !== true) reasons.add('parse_incomplete');
  if (input.unwrapped?.cutAtStart || input.unwrapped?.cutAtEnd) reasons.add('fragment');
  if (input.externalScripts.length || input.externalScriptsTruncated) reasons.add('external_scripts_not_analyzed');
  for (const [field, reason] of INPUT_COVERAGE_REASONS) if (input[field]) reasons.add(reason);
  for (const reason of extraReasons) if (reason !== 'limited_confidence') reasons.add(reason);
  if (verdict.confidence !== 'high') reasons.add('limited_confidence');
  return { state: reasons.size ? 'partial' : 'parsed', reasons: [...reasons], observedBytes: metadata.sourceBytes };
}

import { utf8ByteLength } from './bytes.js';
