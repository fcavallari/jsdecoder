# Residual contract fixes

## Changes

- `analyze()` now passes its source-size options into static decoding. Direct `decodeStaticStrings()` calls still use the 2 MiB default.
- Static decoding accepts short printable Base64 literals such as `SGVsbG8=` while retaining the existing Base64-shape filter that excludes ordinary words and URLs from diagnostics.
- JSON report validation checks each array index is an own property, so sparse arrays remain rejected even if they also have a named enumerable property.

## Verification

- Added focused regressions and confirmed all three failed before implementation for the reported causes.
- Focused run: `node --test test/final-fix.test.js test/decode.test.js` — 16 passed.
- Full run: `npm test` — 50 passed.
- The analyzer continues treating submitted JavaScript as data; no code execution path was introduced.
