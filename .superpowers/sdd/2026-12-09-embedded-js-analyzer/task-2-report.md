# Task 2 implementation report

## Changed files

- `src/source.js`: UTF-8 byte-based source validation with a 2 MiB default and configurable byte limit; async Prettier formatting with malformed-source fallback.
- `src/indicators.js`: text-only extraction of URLs, WebSocket URLs, domains, and IPv4 addresses.
- `src/decode.js`: bounded Base64 candidate decoding, printable UTF-8 validation, source offsets, and diagnostics for invalid or over-limit candidates.
- `test/source.test.js`: source byte limits, indicator extraction, and malformed formatting fallback coverage.
- `test/decode.test.js`: printable decoding, invalid and per-literal limits, and 1 MiB aggregate cap coverage.
- `package.json`, `package-lock.json`: pinned runtime dependency `prettier@3.6.2`.

## TDD evidence

- Red: `node --test test/source.test.js test/decode.test.js` failed because `src/source.js` and `src/decode.js` did not exist. Both focused test files reported `ERR_MODULE_NOT_FOUND` as expected.
- Initial green attempt: 6 of 7 focused tests passed. The invalid Base64 fixture was below the candidate minimum and therefore correctly ignored; I adjusted it to an eight-character invalid candidate (`!!!!!!!!`) so the test exercises diagnostic behavior.
- Green: `node --test test/source.test.js test/decode.test.js` passed all 7 tests.
- Full suite: `node --test` passed all 11 tests, including Task 1 report tests.
- Formatting: `npm exec prettier -- --write src/source.js src/indicators.js src/decode.js test/source.test.js test/decode.test.js package.json` completed successfully.
- `git diff --check` completed without whitespace errors.

## Dependency installation evidence

`npm install --save-exact prettier@3.6.2` completed successfully: one package added, two packages audited, zero vulnerabilities. The resulting exact dependency is recorded in `package.json` and `package-lock.json`. `node_modules` was removed after verification and is not committed.

## Commit

Implementation commit: `87555188824ad20bcf73a69308513bdb62a1e2a8` (`Add bounded static source utilities`).

## Concerns

- Indicator extraction is deliberately text-based and can report domains or URLs found in comments and unrelated strings; it does not establish runtime use.
- Base64 decoding only considers simple quoted literals. Escaped literals and dynamically constructed candidates remain outside this static pass.
- The new helpers are module-level exports from their assigned files. Public `src/index.js` exports remain for the later API-wiring task in the plan.

## Fix round 1/5 — enforce decoded limits before allocation

### Changed files

- `src/decode.js`: validates Base64 syntax, calculates exact decoded byte length from the encoded length and padding, then checks both the 256 KiB per-literal and 1 MiB aggregate limits before `Buffer.from` is called.
- `test/decode.test.js`: instruments `Buffer.from` to prove an over-limit single literal is never decoded and aggregate overflow candidates are rejected before decoding.

### Test evidence

- Red: `node --test test/decode.test.js` failed as intended: the oversized literal caused one `Buffer.from(..., 'base64')` call (expected zero).
- Green: `node --test test/source.test.js test/decode.test.js` passed all 8 tests after the fix. The aggregate limit test confirms only five 200 KiB decoded values reach `Buffer.from`; the sixth exceeds the 1 MiB cap and is skipped.
- Dependency setup: `npm ci` completed successfully with one package added and zero vulnerabilities.
- Formatting: `npm exec prettier -- --write src/decode.js test/decode.test.js` completed; `git diff --check` passed.

### Fix commit

`e6383c50aeff255993afcf8eba7b780317b3422d` (`Check Base64 limits before decoding`).

### Concerns

None for this finding. The exact length calculation is performed only after strict Base64 syntax and padding validation.
