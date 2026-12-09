# Task 4 Report

## Changes

- Added the `jsdecoder` CLI with `analyze`, `beautify`, and `decode` commands. It reads UTF-8 input from a file or stdin, enforces the 2 MiB limit while streaming, and never evaluates submitted source.
- Added JSON and human-readable analysis output, concise stderr diagnostics, and exit codes 0 (success), 1 (usage or read error), and 2 (input limit exceeded).
- Exported `beautify` and `decodeStaticStrings` through the package entry point and registered the CLI executable in `package.json`.
- Added API, CLI, risk label, and safety boundary examples in `README.md`.
- Added child-process integration tests for file/stdin analysis, JSON output, oversized source, execution safety, beautification, and decoding.

## TDD and verification

- `node --test test/cli.test.js` before implementation: failed because `bin/jsdecoder.js` did not exist (5 failing integration tests).
- `node --test test/cli.test.js` after implementation: passed (5/5).
- `npm test`: passed (34/34).
- `git diff --check`: passed.

## Commit

Implementation commit: `58077fb` (`Add static analysis CLI`).

## Concerns

- None identified. No package lockfile changes were needed; the existing lockfile remains unchanged.

## Review round 1/5 fix

### Files changed

- `src/source.js`: validate source against the default 2 MiB cap at the public `beautify` entry point.
- `src/decode.js`: validate source against the default 2 MiB cap at the public `decodeStaticStrings` entry point.
- `bin/jsdecoder.js`: route human analysis diagnostics to stderr, preserve JSON report output, and reject unknown or repeated flags as usage errors.
- `test/source.test.js`, `test/decode.test.js`, `test/cli.test.js`: cover oversized public API input, human versus JSON diagnostics, and unknown flags.

### Commands and results

- `node --test test/source.test.js test/decode.test.js test/cli.test.js`: passed (17/17).
- `npm test`: passed (38/38).
- `git diff --check`: passed.

### Commit

Implementation commit: `8f2878a` (`Enforce CLI and public API boundaries`).

### Concerns

- None identified.
