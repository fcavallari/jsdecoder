# Embedded JavaScript Analyzer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a safe, offline Node.js package and CLI that structure-analyzes untrusted JavaScript without executing it.

**Architecture:** An ESM library validates input and parses it with Acorn, then combines AST rule findings with text-level indicator extraction and bounded static Base64 decoding. A CLI delegates to this library for file/stdin input and output rendering; test fixtures exercise the supplied backdoor pattern without evaluating it.

**Tech Stack:** Node.js 20+, ESM JavaScript, Acorn, Prettier, Node built-in `node:test`.

**Spec:** `docs/superpowers/specs/2026-12-09-embedded-js-analyzer-design.md`

## Global Constraints

- Never evaluate, import, execute, network-send, or shell-send submitted source.
- Default maximum source size is 2 MiB; static decoding is capped at 256 KiB per literal and 1 MiB total.
- Public report objects must be JSON serializable and avoid raw stack traces.
- Support Node.js 20+ and ESM imports.

## Review Focus

- Malformed JavaScript still produces text indicators and a parse diagnostic; test in Task 2.
- A WebSocket and `eval` in separate scopes do not yield a critical chain; test in Task 3.
- Oversized or invalid Base64 does not allocate or throw; test in Task 2.
- Source passed through stdin never becomes code execution; test in Task 4 with a side-effect-shaped fixture.
- CLI JSON remains parseable when analysis records diagnostics; test in Task 4.

### Task 1: Package foundation and report contract

**Files:**
- Create: `package.json`
- Create: `src/index.js`
- Create: `src/report.js`
- Create: `test/report.test.js`

**Interfaces:**
- Produces `createReport(source, metadata?)` and `addFinding(report, finding)`.
- Produces package exports to be extended by later tasks.

- [ ] **Step 1: Write failing report-contract tests**

Assert that a report has version `1`, JSON-safe default collections, source byte metadata, and deterministic finding insertion.

- [ ] **Step 2: Run the report tests to verify they fail**

Run: `node --test test/report.test.js`  
Expected: FAIL because package modules do not exist.

- [ ] **Step 3: Create ESM package metadata and implement report helpers**

Implement `createReport(source, metadata = {})` and `addFinding(report, finding)` in `src/report.js`; export them only as internal module dependencies from `src/index.js`.

- [ ] **Step 4: Run report tests to verify they pass**

Run: `node --test test/report.test.js`  
Expected: PASS.

### Task 2: Safe source handling, formatting, indicators, and decoding

**Files:**
- Create: `src/source.js`
- Create: `src/indicators.js`
- Create: `src/decode.js`
- Create: `test/source.test.js`
- Create: `test/decode.test.js`

**Interfaces:**
- Consumes report helpers from Task 1.
- Produces `validateSource(source, options)`, `beautify(source)`, `extractIndicators(source)`, and `decodeStaticStrings(source)`.

- [ ] **Step 1: Write failing source and decoder tests**

Cover the 2 MiB default source limit, URL/WebSocket/domain/IP extraction, valid printable Base64 decoding, invalid/oversized Base64 skipping with diagnostics, and malformed-source beautification fallback.

- [ ] **Step 2: Run source and decoder tests to verify they fail**

Run: `node --test test/source.test.js test/decode.test.js`  
Expected: FAIL because source modules do not exist.

- [ ] **Step 3: Implement bounded source utilities and static decoding**

Use Prettier only to format source text; use literal-text matching only for static indicators and Base64 candidate extraction. Apply the specified byte limits before decoding and never call executable JavaScript APIs on submitted source.

- [ ] **Step 4: Run source and decoder tests to verify they pass**

Run: `node --test test/source.test.js test/decode.test.js`  
Expected: PASS.

### Task 3: AST analysis and security rules

**Files:**
- Create: `src/analyze.js`
- Create: `src/rules.js`
- Create: `test/analyze.test.js`
- Create: `test/fixtures/websocket-backdoor.js`

**Interfaces:**
- Consumes `createReport`, source utilities, indicators, and decoder outputs.
- Produces `analyze(source, options?)` exported from `src/index.js`.

- [ ] **Step 1: Write failing AST-rule tests**

Cover dynamic execution, WebSocket endpoint extraction, network and sensitive-browser-data rules, script/Blob injection, obfuscation signals, malformed-input diagnostics, the supplied backdoor fixture yielding `critical`, and unrelated WebSocket/eval code not yielding the critical chain.

- [ ] **Step 2: Run AST-rule tests to verify they fail**

Run: `node --test test/analyze.test.js`  
Expected: FAIL because `analyze` is unavailable.

- [ ] **Step 3: Implement parser-backed detection and scoring**

Parse with Acorn and walk nodes without evaluating values. Have `rules.js` emit documented finding IDs. Detect the critical chain only by inspecting a `WebSocket` `message` listener callback for a direct dynamic-execution sink. Calculate an explainable, capped score and risk label.

- [ ] **Step 4: Run AST-rule tests to verify they pass**

Run: `node --test test/analyze.test.js`  
Expected: PASS.

### Task 4: CLI and end-to-end package validation

**Files:**
- Create: `bin/jsdecoder.js`
- Modify: `package.json`
- Create: `test/cli.test.js`
- Create: `README.md`

**Interfaces:**
- Consumes `analyze`, `beautify`, and `decodeStaticStrings` from `src/index.js`.
- Produces executable `jsdecoder` commands: `analyze`, `beautify`, and `decode`.

- [ ] **Step 1: Write failing CLI integration tests**

Use child processes only to invoke the package's own CLI with fixture files/stdin. Assert file and stdin analysis output, `--json` parseability, exit `2` on source limit breach, and no side-effect code execution.

- [ ] **Step 2: Run CLI tests to verify they fail**

Run: `node --test test/cli.test.js`  
Expected: FAIL because the CLI does not exist.

- [ ] **Step 3: Implement the CLI and usage documentation**

Parse only the documented commands and options, read source as UTF-8 text, render report output, send diagnostics to stderr, and set the documented exit codes. Add API, CLI, risk-label, and safety-boundary examples to `README.md`.

- [ ] **Step 4: Run CLI tests to verify they pass**

Run: `node --test test/cli.test.js`  
Expected: PASS.

- [ ] **Step 5: Run the complete verification suite**

Run: `npm test`  
Expected: PASS with all package, library, parser, and CLI tests.

## Self-review

- Spec coverage: Tasks 1–4 implement every public API, safety constraint, finding family, CLI behavior, and acceptance test from the design.
- Step scan: Each task names exact files, interfaces, test behavior, verification command, and implementation boundary.
- Type consistency: `analyze`, `beautify`, and `decodeStaticStrings` are library exports consumed by the CLI; report helpers remain internal.
- Review focus: Each listed risk has a named owning task and test.
- Proportion: The plan fixes interfaces and test cases without pre-writing implementations.
