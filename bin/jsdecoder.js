#!/usr/bin/env node
import { createReadStream } from 'node:fs';
import { stdin, stdout, stderr } from 'node:process';
import { analyze, decodeStaticStrings, decryptEmbeddedStrings, defang } from '../src/index.js';
import { checkReferrer, checkVariables } from '../src/validate.js';
import { analyzeInSandbox, EMULATION_MS } from './sandbox-host.js';
import { formatInWorker } from './format-host.js';

const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const USAGE = `Usage: jsdecoder analyze <file|-> [--json] [--pretty] [--defang] [--emulate] [--emulate-ms <n>] [--referrer <url|none>] [--max-bytes <n>] [--coverage]
       jsdecoder deobfuscate <file|-> [--json] [--emulate] [--referrer <url|none>]
       jsdecoder beautify <file|->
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

// Findings and the quality of the input are independent. Never infer
// complete inspection of the page or of code that was not supplied.
function coverageFor(report, input) {
  const reasons = [];
  if (input.lossy) reasons.push('invalid_utf8');
  if (report.metadata.parsed !== true) reasons.push('parse_incomplete');
  if (report.input?.unwrapped?.cutAtStart || report.input?.unwrapped?.cutAtEnd) reasons.push('fragment');
  if (report.input.externalScripts.length || report.input.externalScriptsTruncated) reasons.push('external_scripts_not_analyzed');
  if (report.input.unresolvedDynamicImports) reasons.push('unresolved_dynamic_import');
  if (report.input.unresolvedImportScripts) reasons.push('unresolved_import_scripts');
  if (report.input.unresolvedWorkerScripts) reasons.push('unresolved_worker_script');
  if (report.input.unresolvedWorkletModules) reasons.push('unresolved_worklet_module');
  if (report.input.unresolvedDOMScripts) reasons.push('unresolved_dom_script');
  if (report.input.unresolvedDOMInlineScripts) reasons.push('unresolved_dom_inline_script');
  if (report.input.unresolvedIframeSrcdoc) reasons.push('unresolved_iframe_srcdoc');
  if (report.input.unresolvedDocumentWrite) reasons.push('unresolved_document_write');
  if (report.input.incompleteGeneratedHTML) reasons.push('incomplete_generated_html');
  if (report.verdict.confidence !== 'high') reasons.push('limited_confidence');
  return { state: reasons.length ? 'partial' : 'parsed', reasons, observedBytes: input.bytes };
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

function unwrappedLine({ rounds, serialized, cutAtStart, cutAtEnd }) {
  const details = [
    `backslash escapes undone${rounds > 1 ? ` (${rounds} levels)` : ''}`,
    ...(serialized ? ['PHP serialized data'] : []),
    ...(cutAtStart ? ['starts inside a script'] : []),
    ...(cutAtEnd ? ['ends inside a script'] : []),
  ];
  return `Unwrapped: stored database text, ${details.join(', ')}`;
}

function humanReport(report) {
  const { parsed } = report.metadata;
  const risk = report.risk === 'unknown' ? 'Risk: unknown (the source could not be parsed, so no rules ran)'
    : `Risk: ${report.risk} (score ${report.score}/100)${parsed ? '' : ', but part of the source could not be parsed'}`;
  const lines = [
    risk,
    ...(report.coverage.state === 'partial' ? [`Partial input analysis (${report.coverage.reasons.join(', ')})`] : []),
    `Source: ${report.metadata.sourceBytes} bytes`,
    ...(report.input.unwrapped ? [unwrappedLine(report.input.unwrapped)] : []),
    `Confidence: ${report.verdict.confidence}`,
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
  const indicators = [...new Set([...report.indicators.urls, ...report.indicators.domains, ...report.indicators.ipAddresses])];
  if (indicators.length) lines.push(`Indicators: ${indicators.length}`, ...indicators.map((item) => `  ${item}`));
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

function defangReport(report) {
  for (const key of Object.keys(report.indicators)) report.indicators[key] = report.indicators[key].map(defang);
  return report;
}

function usageError() {
  stderr.write(`${USAGE}\n`);
  process.exitCode = 1;
}

async function main(args) {
  const command = args.shift();
  if (!['analyze', 'deobfuscate', 'beautify', 'decode', 'decrypt'].includes(command)) {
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
      report.coverage = coverageFor(report, input);
      if (json || pretty) report.deobfuscated = await readableCode(report.deobfuscated, report.input.kind);
      if (safe) defangReport(report);
      stdout.write(json || pretty ? `${JSON.stringify(report, null, pretty ? 2 : 0)}\n` : humanReport(report));
      for (const diagnostic of report.metadata.diagnostics) stderr.write(`${printable(diagnostic)}\n`);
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
      for (const diagnostic of metadata.diagnostics) stderr.write(`${printable(diagnostic)}\n`);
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
