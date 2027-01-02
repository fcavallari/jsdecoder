#!/usr/bin/env node
import { createReadStream } from 'node:fs';
import { stdin, stdout, stderr } from 'node:process';
import { analyze, cleanCopyEscapes, decodeStaticStrings, decryptEmbeddedStrings, defang } from '../src/index.js';
import { defangedReport, originLabel, reportExternalScripts, EXTERNAL_SCRIPT_GROUP } from '../src/report-view.js';
import { checkReferrer, checkVariables } from '../src/validate.js';
import { analyzeInSandbox, EMULATION_MS } from './sandbox-host.js';
import { formatInWorker } from './format-host.js';

const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const USAGE = `Usage: jsdecoder analyze <file|-> [--json] [--pretty] [--defang] [--emulate] [--emulate-ms <n>] [--referrer <url|none>] [--max-bytes <n>] [--coverage]
       jsdecoder deobfuscate <file|-> [--json] [--emulate] [--referrer <url|none>]
       jsdecoder beautify <file|->
       jsdecoder clean <file|-> [--json]
       jsdecoder decode <file|-> [--json]
       jsdecoder decrypt <file|-> [--json]
Reads JavaScript, HTML or a javascript: URL from a UTF-8 file, or stdin when the file is - (or omitted).
--coverage adds a structured refusal on the size limit (analyze --json only, exit 2).
The source is only parsed unless --emulate is given, which also runs it inside a sandboxed interpreter.
--referrer sets the page the sandboxed visit claims to come from (default https://www.google.com/).
--var name=value supplies a string variable to the sandbox; repeat for multiple values (requires --emulate).`;

class SourceLimit extends RangeError {
  constructor(limitBytes, observedBytes) {
    super(`source exceeds the ${limitBytes === MAX_SOURCE_BYTES ? '2 MiB' : `${limitBytes} bytes`} limit`);
    this.coverage = { state: 'unread', reasons: ['source_limit'], limitBytes, observedBytes };
  }
}

// The CLI sees the original bytes as well as the text shared by the analyzer and web application.
function addByteCoverage(coverage, input) {
  return {
    ...coverage,
    state: input.lossy ? 'partial' : coverage.state,
    reasons: input.lossy ? ['invalid_utf8', ...coverage.reasons] : coverage.reasons,
    observedBytes: input.bytes,
  };
}

async function readSource(inputPath, maxSourceBytes = MAX_SOURCE_BYTES) {
  const stream = inputPath === '-' ? stdin : createReadStream(inputPath);
  const chunks = [];
  let bytes = 0;
  for await (const chunk of stream) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += buffer.length;
    if (bytes > maxSourceBytes) {
      stream.destroy?.();
      throw new SourceLimit(maxSourceBytes, bytes);
    }
    chunks.push(buffer);
  }
  const raw = Buffer.concat(chunks);
  const text = raw.toString('utf8');
  const decoded = Buffer.from(text, 'utf8');
  // Replacement characters can push a lossy input over the parser's own byte budget.
  if (decoded.length > maxSourceBytes) {
    const err = new SourceLimit(maxSourceBytes, bytes);
    err.coverage.reasons = ['invalid_utf8', 'decoded_limit'];
    err.coverage.decodedBytes = decoded.length;
    throw err;
  }
  return { text, bytes, lossy: !raw.equals(decoded) };
}

// Text from a sample goes to a terminal here, and a terminal obeys escape sequences: one could move the
// cursor and repaint the verdict. Control characters are shown as \xNN instead of being sent.
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
const printable = (text) => String(text).replace(CONTROL, (char) => `\\x${char.charCodeAt(0).toString(16).padStart(2, '0')}`);
// Code and decoded text are output another program may read, so a pipe or file gets them byte for byte;
// only a terminal gets the escaped form.
const onScreen = (text) => (stdout.isTTY ? printable(text) : text);

function writeSyntaxErrors(errors = []) {
  for (const error of errors) {
    const location = error.site ?? error.location;
    const where = error.layerId ? ` in decoded layer ${error.layerId}` : error.approximate ? ' in extracted code (approximate source location)' : '';
    stderr.write(`parse error at line ${location.line} column ${location.column + 1}${where}: ${printable(error.message)}\n`);
    stderr.write(`${printable(error.frame.text)}\n${printable(error.frame.text.slice(0, error.frame.caret)).replace(/[^\t]/g, ' ')}^\n`);
    if (error.hint) stderr.write(`${printable(error.hint)}\n`);
  }
}

function writeDiagnostics(metadata) {
  for (const diagnostic of metadata.diagnostics) {
    if (metadata.syntaxErrors?.length && diagnostic.startsWith('parse error at ')) continue;
    stderr.write(`${printable(diagnostic)}\n`);
  }
  writeSyntaxErrors(metadata.syntaxErrors);
}

function unwrappedLine({ rounds, serialized, cutAtStart, cutAtEnd }) {
  const details = [
    `backslash escapes undone${rounds > 1 ? ` (${rounds} levels)` : ''}`,
    ...(serialized ? ['PHP serialized data'] : []),
    ...(cutAtStart ? ['starts inside a script'] : []),
    ...(cutAtEnd ? ['ends inside a script'] : []),
  ];
  return `Unwrapped: stored database text, ${details.join(', ')}`;
}

function humanReport(report, safe) {
  const { parsed } = report.metadata;
  const risk = report.risk === 'unknown' ? 'Risk: unknown (the source could not be parsed, so no rules ran)'
    : `Risk: ${report.risk} (score ${report.score}/100)${parsed ? '' : ', but part of the source could not be parsed'}`;
  const lines = [
    risk,
    ...(report.coverage.state === 'partial' ? [`Partial input analysis (${report.coverage.reasons.join(', ')})`] : []),
    `Source: ${report.metadata.sourceBytes} bytes`,
    ...(report.input.unwrapped ? [unwrappedLine(report.input.unwrapped)] : []),
    `Confidence: ${report.verdict.confidence}`,
    ...(report.scoring ? [`Scoring context: ${report.scoring.profile} (unadjusted ${report.scoring.baseRisk}, ${report.scoring.baseScore}/100). ${report.scoring.reason}`] : []),
    ...report.verdict.reasons.map((reason) => `  ${reason}`),
    ...(report.emulation ? [`Emulation: ${report.emulation.stopped}, ${report.emulation.events.length} actions observed in the sandbox`] : []),
    `Findings: ${report.findings.length}`,
  ];
  for (const finding of report.findings) {
    lines.push(`- [${finding.id}] ${finding.severity}: ${finding.title}: ${finding.description}`);
    const occurrences = finding.evidence?.occurrences ?? [];
    for (const occurrence of occurrences.slice(0, 5)) {
      const location = occurrence.approximate ? `near line ${occurrence.line}, deobfuscated` : `line ${occurrence.line}`;
      lines.push(`    ${location}: ${occurrence.snippet.slice(0, 100)}${occurrence.detail ? `  (${occurrence.detail})` : ''}`);
    }
    if (occurrences.length > 5) lines.push(`    and ${occurrences.length - 5} more`);
  }
  const values = [...report.indicators.urls, ...report.indicators.domains, ...report.indicators.ipAddresses];
  const indicators = [...new Set(safe ? values.map(defang) : values)];
  if (indicators.length) lines.push(`Indicators: ${indicators.length}`, ...indicators.map((item) => `  ${item}`));
  const externalScripts = reportExternalScripts(report, safe);
  if (externalScripts.length) {
    lines.push(`${EXTERNAL_SCRIPT_GROUP}: ${externalScripts.length}`);
    for (const { value, origins = [] } of externalScripts) {
      lines.push(`  ${value.replaceAll('\n', '\\n').replaceAll('\t', '\\t')}`);
      for (const origin of origins.slice(0, 5)) lines.push(`    ${originLabel(origin)}`);
      if (origins.length > 5) lines.push(`    and ${origins.length - 5} more (see --json)`);
    }
  }
  if (report.deobfuscated.layers.length) lines.push(`Decoded layers: ${report.deobfuscated.layers.length} (see jsdecoder deobfuscate)`);
  return `${lines.map(printable).join('\n')}\n`;
}

// The readable code, formatted in a worker that is ended at its deadline. Formatting never fails the
// command: whatever was not formatted in time is shown as analyze built it.
async function readableCode(input, kind) {
  const { deobfuscated, stopped } = await formatInWorker(input, kind);
  if (stopped) stderr.write(`formatting stopped (${stopped}); some readable code is shown unformatted\n`);
  return deobfuscated;
}

function usageError() {
  stderr.write(`${USAGE}\n`);
  process.exitCode = 1;
}

async function main(args) {
  const command = args.shift();
  if (!['analyze', 'deobfuscate', 'beautify', 'clean', 'decode', 'decrypt'].includes(command)) {
    usageError();
    return;
  }
  let coverage = false;
  let json = false;
  let pretty = false;
  let safe = false;
  let sandbox = false;
  let sandboxMs = EMULATION_MS;
  let referrer;
  const variables = [];
  let maxSourceBytes = MAX_SOURCE_BYTES;
  let inputPath;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === '--coverage' && command === 'analyze' && !coverage) {
      coverage = true;
    } else if (arg === '--json') {
      if (json) {
        usageError();
        return;
      }
      json = true;
    } else if (arg === '--pretty' && command === 'analyze' && !pretty) {
      pretty = true;
    } else if (arg === '--defang' && command === 'analyze' && !safe) {
      safe = true;
    } else if (arg === '--emulate' && ['analyze', 'deobfuscate'].includes(command) && !sandbox) {
      sandbox = true;
    } else if (arg === '--emulate-ms' && ['analyze', 'deobfuscate'].includes(command)) {
      const value = Number(args[++index]);
      if (!Number.isInteger(value) || value < 50 || value > 60000) {
        usageError();
        return;
      }
      sandboxMs = value;
    } else if (arg === '--referrer' && ['analyze', 'deobfuscate'].includes(command) && referrer === undefined) {
      const value = args[++index];
      try {
        referrer = checkReferrer(value === 'none' ? '' : value);
      } catch {
        usageError();
        return;
      }
    } else if (arg === '--var' && ['analyze', 'deobfuscate'].includes(command)) {
      const value = args[++index];
      const split = value?.indexOf('=') ?? -1;
      if (split < 1) { usageError(); return; }
      variables.push({ name: value.slice(0, split), value: value.slice(split + 1) });
    } else if (arg === '--max-bytes' && command === 'analyze') {
      const value = args[++index];
      if (!value || !/^(0|[1-9][0-9]*)$/.test(value) || !Number.isSafeInteger(Number(value))) {
        usageError();
        return;
      }
      maxSourceBytes = Number(value);
    } else if (arg.startsWith('-') && arg !== '-') {
      usageError();
      return;
    } else if (inputPath === undefined) {
      inputPath = arg;
    } else {
      usageError();
      return;
    }
  }
  try { checkVariables(variables); } catch { usageError(); return; }
  if ((coverage && !json) || (json && command === 'beautify') || ((referrer !== undefined || variables.length) && !sandbox)) {
    usageError();
    return;
  }
  const sandboxOptions = { maxSourceBytes, variables, ...(referrer === undefined ? {} : { referrer }) };

  try {
    const input = await readSource(inputPath ?? '-', maxSourceBytes);
    const source = input.text;
    if (command === 'analyze') {
      const report = sandbox ? await analyzeInSandbox(source, sandboxOptions, sandboxMs) : await analyze(source, { maxSourceBytes });
      report.coverage = addByteCoverage(report.coverage, input);
      if (json || pretty) report.deobfuscated = await readableCode(report.deobfuscated, report.input.kind);
      stdout.write(json || pretty
        ? `${JSON.stringify(safe ? defangedReport(report) : report, null, pretty ? 2 : 0)}\n`
        : humanReport(report, safe));
      writeDiagnostics(report.metadata);
    } else if (command === 'deobfuscate') {
      const report = sandbox ? await analyzeInSandbox(source, sandboxOptions, sandboxMs) : await analyze(source, { maxSourceBytes });
      const { metadata } = report;
      const deobfuscated = await readableCode(report.deobfuscated, report.input.kind);
      if (json) stdout.write(`${JSON.stringify(deobfuscated)}\n`);
      else {
        stdout.write(`${onScreen(deobfuscated.code.trimEnd())}\n`);
        for (const layer of deobfuscated.layers) {
          stdout.write(onScreen(`\n// layer ${layer.depth}, via ${layer.via}, line ${layer.line}\n${layer.code.trimEnd()}\n`));
        }
      }
      writeDiagnostics(metadata);
    } else if (command === 'clean') {
      const result = cleanCopyEscapes(source, {maxSourceBytes});
      stdout.write(json ? `${JSON.stringify(result)}\n` : onScreen(result.code));
      if (result.changed) stderr.write(`Removed ${result.edits.length} copy escape(s). Braces and other syntax were not completed.\n`);
      if (result.limited) stderr.write('Copy-escape cleanup reached its work limit; review the partial edits.\n');
      writeSyntaxErrors(result.syntaxErrors);
      if (!result.parsed) process.exitCode = 1;
    } else if (command === 'decrypt') {
      const result = await decryptEmbeddedStrings(source, { maxSourceBytes });
      if (json) stdout.write(`${JSON.stringify(result)}\n`);
      else for (const item of result) stdout.write(onScreen(`// ${item.property} (offset ${item.start})\n${item.text}\n`));
    } else if (command === 'beautify') {
      const formatted = await readableCode({ code: source, layers: [] }, 'source');
      stdout.write(formatted.code);
    } else {
      const result = decodeStaticStrings(source);
      if (json) stdout.write(`${JSON.stringify(result)}\n`);
      else for (const item of result.decodedStrings) stdout.write(`${onScreen(item.decoded)}\n`);
      for (const diagnostic of result.diagnostics) stderr.write(`${printable(diagnostic)}\n`);
    }
  } catch (error) {
    stderr.write(`${error instanceof Error ? error.message : 'Unable to process source'}\n`);
    if (coverage && error instanceof SourceLimit) {
      stdout.write(`${JSON.stringify({ coverage: error.coverage })}\n`);
    }
    process.exitCode = error instanceof SourceLimit ? 2 : 1;
  }
}

main(process.argv.slice(2));
