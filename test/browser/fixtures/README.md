# Browser regression fixtures

`mercado-pago-telemetry.txt` is the exact 72,910-byte obfuscated sample supplied by
the user and manually checked against the published decoder. It is retained as
text for static analysis, never imported or executed. Its SHA-256 is
`ffbc29219460fbe834c1623e4b03572bd653fa4bdb1bd6b2928c4ecb1f1abfa1`.

The sample resembles Mercado Pago/WooCommerce telemetry and a Hotjar loader.
The name records its reported origin; it does not authenticate the provider or
certify the sample as safe. Do not replace it with newly downloaded third-party
code or a rewritten/minified equivalent. The browser test checks its digest,
five findings, confidence, scoring evidence and original severity.

Attack regressions append synthetic code to this real sample. They must disable
the telemetry adjustment and preserve exfiltration, card capture and remote code
execution findings. Browser tests use Analyze and the downloaded JSON report;
they never click Emulate. Unexpected network requests are blocked and fail tests.

This directory is outside Vite's web root and is not included in the published
site bundle. CI retains reports and traces for diagnosis.

`original-obfuscated-script.txt` is the exact 76,618-byte attachment from the
earlier decoding/branch-cleanup failure. Its SHA-256 is
`669ae323eaa0b3df7865d4262aa86c38c49119cdab5c8b6849d78f98b7e27fe3`.
The test checks that resolved lookup helpers disappear, mutable queue checks
survive, 18 dead branches are pruned and 56 bindings receive reading names.
The analysis and editor must remain unchanged, and toggling simplification off
must restore the decoded view. These counts describe the current supported
transformations, not complete recovery of the original source.

`front-inc-copy-escapes.txt` preserves the earlier pasted `front_inc` case,
serialized with LF line endings and a final newline. The TURN credential and two
ICE passwords are replaced with explicit test markers of the same lengths so
that real credentials are not published and error offsets remain unchanged. Its SHA-256 is
`98ad0cfa7c886518ddd16c29e4dbfd76dfb3784dbfa018eb8329fc0c5116fdfa`.
`front-inc-cleaned.txt` is the reviewed expected text after removing 11 copy
escapes outside protected literals/comments. It deliberately retains the
structural syntax error at line 2, column 1960 (one-based UI column): the cleaner
does not complete braces or modify the sanitized SDP strings. Tests verify preview,
explicit apply, undo, exact caret/selection offsets and mapping of the remaining
comma from cleaned offset 1992 back to original offset 2000.
