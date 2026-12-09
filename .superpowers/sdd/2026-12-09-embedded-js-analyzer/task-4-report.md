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

Implementation commit SHA will be recorded in the report follow-up commit.

## Concerns

- None identified. No package lockfile changes were needed; the existing lockfile remains unchanged.
