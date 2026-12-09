#!/usr/bin/env node
import { createReadStream } from 'node:fs';
import { stdin, stdout, stderr } from 'node:process';
import { analyze, beautify, decodeStaticStrings } from '../src/index.js';

const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const USAGE = `Usage: jsdecoder analyze <file|-> [--json] [--pretty] [--max-bytes <n>]
       jsdecoder beautify <file|->
       jsdecoder decode <file|-> [--json]
Reads JavaScript source from a UTF-8 file, or stdin when the file is - (or omitted).`;

async function readSource(inputPath, maxSourceBytes = MAX_SOURCE_BYTES) {
  const stream = inputPath === '-' ? stdin : createReadStream(inputPath);
  const chunks = [];
  let bytes = 0;
  for await (const chunk of stream) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += buffer.length;
    if (bytes > maxSourceBytes) {
      stream.destroy?.();
      throw new RangeError(`source exceeds the ${maxSourceBytes === MAX_SOURCE_BYTES ? '2 MiB' : `${maxSourceBytes} bytes`} limit`);
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function humanReport(report) {
  const lines = [
    `Risk: ${report.risk} (score ${report.score}/100)`,
    `Source: ${report.metadata.sourceBytes} bytes`,
    `Findings: ${report.findings.length}`,
  ];
  for (const finding of report.findings) {
    lines.push(`- [${finding.id}] ${finding.title}: ${finding.description}`);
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
  let pretty = false;
  let maxSourceBytes = MAX_SOURCE_BYTES;
  let inputPath;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === '--json') {
      if (json) {
        usageError();
        return;
      }
      json = true;
    } else if (arg === '--pretty' && command === 'analyze' && !pretty) {
      pretty = true;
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
  if (json && command === 'beautify') {
    usageError();
    return;
  }

  try {
    const source = await readSource(inputPath ?? '-', maxSourceBytes);
    if (command === 'analyze') {
      const report = analyze(source, { maxSourceBytes });
      stdout.write(json || pretty ? `${JSON.stringify(report, null, pretty ? 2 : 0)}\n` : humanReport(report));
      for (const diagnostic of report.metadata.diagnostics) stderr.write(`${diagnostic}\n`);
    } else if (command === 'beautify') {
      stdout.write(await beautify(source));
    } else {
      const result = decodeStaticStrings(source);
      if (json) stdout.write(`${JSON.stringify(result)}\n`);
      else for (const item of result.decodedStrings) stdout.write(`${item.decoded}\n`);
      for (const diagnostic of result.diagnostics) stderr.write(`${diagnostic}\n`);
    }
  } catch (error) {
    stderr.write(`${error instanceof Error ? error.message : 'Unable to process source'}\n`);
    process.exitCode = error instanceof RangeError ? 2 : 1;
  }
}

main(process.argv.slice(2));
