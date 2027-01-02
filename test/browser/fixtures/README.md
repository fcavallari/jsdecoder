# Browser regression fixture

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
