import { parse } from 'acorn';
import { createReport, addFinding } from './report.js';
import { validateSource } from './source.js';
import { extractIndicators } from './indicators.js';
import { decodeStaticStrings } from './decode.js';
import { collectFindings } from './rules.js';

const WEIGHTS = {
  'dynamic-code-execution': 25,
  websocket: 15,
  'network-request': 10,
  'sensitive-browser-data': 15,
  'script-injection': 15,
  obfuscation: 10,
  'remote-code-execution-chain': 70,
};

export function analyze(source, options = {}) {
  validateSource(source, options);
  const report = createReport(source, options.metadata ?? {}, options);
  report.indicators = extractIndicators(source);
  const decoded = decodeStaticStrings(source, options);
  report.decodedStrings = decoded.decodedStrings;
  report.metadata.diagnostics = [...decoded.diagnostics];
  try {
    let ast;
    const parseOptions = { ecmaVersion: 'latest', locations: true, allowHashBang: true };
    try {
      ast = parse(source, { ...parseOptions, sourceType: 'module' });
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      ast = parse(source, { ...parseOptions, sourceType: 'script' });
    }
    report.metadata.parsed = true;
    for (const finding of collectFindings(ast)) addFinding(report, finding);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    report.metadata.diagnostics.push(`parse error at line ${error.loc?.line ?? '?'} column ${error.loc?.column ?? '?'}`);
  }
  report.scoreBreakdown = report.findings.map((item) => ({ id: item.id, points: WEIGHTS[item.id] }));
  report.score = Math.min(100, report.scoreBreakdown.reduce((score, item) => score + item.points, 0));
  report.risk = report.findings.some((item) => item.severity === 'critical')
    ? 'critical' : report.findings.some((item) => item.severity === 'high') || report.score >= 60
      ? 'high' : report.findings.some((item) => item.severity === 'medium') || report.score >= 30
        ? 'medium' : report.score > 0 ? 'low' : 'none';
  return report;
}
