import { parse } from 'acorn';
import { createReport, addFinding } from './report.js';
import { validateSource } from './source.js';
import { extractIndicators } from './indicators.js';
import { decodeStaticStrings } from './decode.js';
import { collectFindings } from './rules.js';

const WEIGHTS = {
  'dynamic-execution': 25,
  'websocket-endpoint': 15,
  'network-request': 10,
  'sensitive-browser-data': 15,
  'script-injection': 15,
  'blob-code': 10,
  obfuscation: 10,
  'remote-code-execution-chain': 70,
};

export function analyze(source, options = {}) {
  validateSource(source);
  const report = createReport(source, options.metadata ?? {});
  report.indicators = extractIndicators(source);
  const decoded = decodeStaticStrings(source);
  report.decodedStrings = decoded.decodedStrings;
  report.diagnostics = [...decoded.diagnostics];
  try {
    let ast;
    const parseOptions = { ecmaVersion: 'latest', locations: true, allowHashBang: true };
    try {
      ast = parse(source, { ...parseOptions, sourceType: 'module' });
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      ast = parse(source, { ...parseOptions, sourceType: 'script' });
    }
    for (const finding of collectFindings(ast)) addFinding(report, finding);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    report.diagnostics.push(`parse error at line ${error.loc?.line ?? '?'} column ${error.loc?.column ?? '?'}`);
  }
  report.scoreBreakdown = report.findings.map((item) => ({ ruleId: item.ruleId, points: WEIGHTS[item.ruleId] }));
  report.score = Math.min(100, report.scoreBreakdown.reduce((score, item) => score + item.points, 0));
  report.risk = report.findings.some((item) => item.ruleId === 'remote-code-execution-chain')
    ? 'critical' : report.score >= 60 ? 'high' : report.score >= 30 ? 'medium' : report.score > 0 ? 'low' : 'none';
  return report;
}
