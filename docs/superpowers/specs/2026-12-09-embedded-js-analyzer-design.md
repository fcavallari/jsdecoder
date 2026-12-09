# Embedded JavaScript Analyzer — Design

## Intent

Build an offline Node.js package that researchers and scanners can use to turn untrusted JavaScript source into readable, structured evidence of potentially malicious behavior. The input is never evaluated, imported, written to executable locations, or handed to a shell.

The initial audience is security researchers and code-scanning integrations. Success means an integration can call one function with source text and reliably receive a JSON-safe report that highlights dangerous execution and data-flow patterns, extracted indicators, and recoverable static content.

## Goals

- Provide an ESM library API: `analyze(source, options?)`, `beautify(source)`, and `decodeStaticStrings(source)`.
- Provide a CLI that accepts a path or standard input and emits human-readable output or JSON.
- Parse source structurally, preserving a useful best-effort report even when syntax is malformed.
- Identify high-signal suspicious behavior: dynamic execution, script/Blob injection, WebSockets, network requests, storage/cookie access, obfuscation, and an inbound-network-to-code-execution chain.
- Extract non-sensitive indicators from static source: URL-like strings, WebSocket URLs, domains, and IP addresses.
- Decode only bounded, known static encodings such as Base64 string literals. Never execute decoded output.
- Return stable report types suitable for persistence and scanner-to-analyzer handoff.

## Non-goals

- Sandboxing or dynamically executing suspect code.
- Claiming that every flagged code sample is malicious.
- Full deobfuscation of arbitrary control flow, encryption, or packed code in the first release.
- Network reputation lookups, telemetry, or uploading source.
- A web service or graphical interface.

## Constraints

- Runtime: Node.js 20 or newer; ESM JavaScript.
- Source stays local and processing is deterministic.
- Maximum input length defaults to 2 MiB and is configurable; oversized input produces a diagnostic rather than partial execution.
- Parsing uses `acorn`; formatting uses `prettier`. These are runtime dependencies, pinned through `package-lock.json`.
- Tests use Node's built-in `node:test` runner.
- The public report is JSON-serializable and includes no raw exception stacks by default.

## Approaches considered

1. Regex-only scanner: no dependencies, but unable to reliably distinguish a call from a comment/string or establish behavior chains.
2. **AST-backed Node package (chosen):** structural detection with `acorn`, targeted literal decoding, a library-first API, and a CLI wrapper. It supplies a stable integration point without executing input.
3. HTTP service: centralizes reports but adds deployment, authentication, and source-retention risk that does not fit a local research workflow.

## Architecture

`analyze()` validates limits, parses the supplied text, runs independent AST and text analyzers, extracts indicators, attempts bounded static string decoding, and calculates a transparent risk verdict. A parser failure is recorded as a finding; text-level indicator extraction still runs.

The AST walker builds facts from `CallExpression`, `NewExpression`, `MemberExpression`, and literal nodes. Rules emit findings with a stable identifier, severity, title, evidence snippet, source location, and remediation-oriented explanation. A correlation rule raises a critical finding only when a WebSocket `message` listener's callback contains a dynamic execution sink; unrelated WebSocket and execution calls are reported independently.

The formatter is separate from analysis. `beautify()` returns formatted source or the original source when parsing/formatting fails; it never throws for ordinary malformed JavaScript. `decodeStaticStrings()` finds quoted Base64 literals, decodes only plausible UTF-8 text, caps each decoded value at 256 KiB and all decoded output at 1 MiB, and returns source ranges plus decoded values. Invalid Base64, invalid UTF-8, and values beyond either cap are skipped with a diagnostic.

## Public API

```js
import { analyze, beautify, decodeStaticStrings } from 'jsdecoder';

const report = analyze(source, { maxSourceBytes: 2 * 1024 * 1024 });
const formatted = await beautify(source);
const decoded = decodeStaticStrings(source);
```

`analyze()` returns:

```js
{
  version: 1,
  risk: 'none' | 'low' | 'medium' | 'high' | 'critical',
  score: number,
  findings: [{ id, severity, title, description, location?, evidence? }],
  indicators: { urls: string[], websocketUrls: string[], domains: string[], ipAddresses: string[] },
  decodedStrings: [{ value, decoded, encoding, location }],
  metadata: { sourceBytes, parsed, diagnostics: string[] }
}
```

## Detection rules (initial release)

- `dynamic-code-execution`: `eval`, `Function`, or `new Function`.
- `script-injection`: a script element receives a dynamic `src`, or a Blob URL is assigned to script source.
- `websocket`: `new WebSocket(...)`, with extracted literal endpoints where available.
- `network-request`: `fetch`, `XMLHttpRequest`, `sendBeacon`.
- `sensitive-browser-data`: reads from `document.cookie`, `localStorage`, or `sessionStorage`.
- `obfuscation`: `atob`, character-code reconstruction, escaped-string density, or high-entropy Base64-like literals.
- `remote-code-execution-chain`: a WebSocket `message` listener whose callback directly contains a dynamic code execution sink. Severity is critical.

Risk is an explainable score summed from findings and capped at 100; the highest meaningful severity maps to the final label. The report is evidence, not a malware verdict.

## CLI

```text
jsdecoder analyze <file|-> [--json] [--pretty] [--max-bytes <n>]
jsdecoder beautify <file|->
jsdecoder decode <file|-> [--json]
```

The CLI writes reports to stdout and diagnostics to stderr. It exits with `0` for successful analysis regardless of risk, `1` for invalid arguments/input I/O, and `2` when the input exceeds configured limits.

## Security posture

- No `eval`, `Function`, `vm`, browser automation, subprocess calls, or network calls exist in the package.
- Source text is data throughout the pipeline.
- Decoding has a per-value and aggregate output cap.
- Diagnostic messages do not echo entire untrusted inputs.

## Testing and acceptance

- Unit tests cover detection rules, malformed input, limits, and safe Base64 decoding.
- A fixture modeled on the supplied sample must yield `critical`, detect WebSocket and dynamic execution, and report the RCE chain without executing it.
- CLI integration tests verify stdin/file input and valid JSON output.
- The complete test suite must pass with Node 20+.
