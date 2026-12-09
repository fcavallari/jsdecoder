#!/usr/bin/env node
import { createReadStream } from 'node:fs';
import { stdin, stdout, stderr } from 'node:process';
import { analyze, beautify, decodeStaticStrings } from '../src/index.js';

const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const USAGE = `Usage: jsdecoder <analyze|beautify|decode> [file|-] [--json]
Reads JavaScript source from a UTF-8 file, or stdin when the file is - (or omitted).
--json is supported by analyze and emits the complete JSON report.`;

async function readSource(inputPath) {
  const stream = inputPath === '-' ? stdin : createReadStream(inputPath);
  const chunks = [];
  let bytes = 0;
  for await (const chunk of stream) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += buffer.length;
    if (bytes > MAX_SOURCE_BYTES) {
      stream.destroy?.();
      throw new RangeError('source exceeds the 2 MiB limit');
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function humanReport(report) {
  const lines = [
    `Risk: ${report.risk} (score ${report.score}/100)`,
    `Source: ${report.sourceBytes} bytes`,
    `Findings: ${report.findings.length}`,
  ];
  for (const finding of report.findings) {
    lines.push(`- [${finding.ruleId}] ${finding.message}`);
  }
  return `${lines.join('\n')}\n`;
}

function usageError() {
  stderr.write(`${USAGE}\n`);
  process.exitCode = 1;
}

async function main(args) {
  const command = args.shift();
  if (!['analyze', 'beautify', 'decode'].includes(command)) {
    usageError();
    return;
  }
  let json = false;
  let inputPath;
  for (const arg of args) {
    if (arg === '--json') {
      if (json) {
        usageError();
        return;
      }
      json = true;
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
  if (json && command !== 'analyze') {
    usageError();
    return;
  }

  try {
    const source = await readSource(inputPath ?? '-');
    if (command === 'analyze') {
      const report = analyze(source);
      stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : humanReport(report));
      if (!json) {
        for (const diagnostic of report.diagnostics) stderr.write(`${diagnostic}\n`);
      }
    } else if (command === 'beautify') {
      stdout.write(await beautify(source));
    } else {
      const result = decodeStaticStrings(source);
      for (const item of result.decodedStrings) {
        stdout.write(`${item.decoded}\n`);
      }
      for (const diagnostic of result.diagnostics) stderr.write(`${diagnostic}\n`);
    }
  } catch (error) {
    stderr.write(`${error instanceof Error ? error.message : 'Unable to process source'}\n`);
    process.exitCode = error instanceof RangeError ? 2 : 1;
  }
}

main(process.argv.slice(2));
