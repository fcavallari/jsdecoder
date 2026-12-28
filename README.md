# Embedded JavaScript Analyzer

Analyze suspicious JavaScript without running it: deobfuscate it, find what it does, and list where it talks to. By default this package treats submitted code as data; it parses source text and does not evaluate, import, or execute it. An opt-in second mode runs the sample inside a sandboxed interpreter to see what static reading cannot ([Emulation](#emulation)).

Try it in the browser at <https://fcavallari.github.io/jsdecoder/>. The page analyzes in your browser and sends nothing anywhere.

## What it does

- **Reads what it is given.** A script, an HTML page (inline scripts, `on*` handlers, `javascript:` links, and the external scripts it loads), a `javascript:` URL, or a PHP file: the scripts between its PHP blocks and the ones it prints with `echo` as quoted text are read, and the PHP itself is not. A page with no script is still read as a page: a meta refresh to another site and a hidden remote frame are reported from the markup alone.
- **Unwraps text copied out of a database.** Script found in a WordPress database often comes out of a dump the way MySQL stores it: quotes and backslashes escaped (`\"`, `\'`, `\\`), line breaks written as `\r\n`, often inside PHP `serialize()` output such as a widget's `s:7:"content";s:1928:"<script …`. When the text does not parse as it is and shows an escaped quote or a written-out line break, those escapes (and JSON's `\/` and `\uXXXX`) are undone in one pass, up to three levels deep. The result is kept only if more of it then reads as script and every script that already read still does. The scripts inside are analysed as if they had been pasted plainly. A dump cut in the middle of a script still counts: text before a closing `</script>` with no opening tag is read as the end of a script, and a script still open at the end of the text is read to the end. The report says so in `input.unwrapped`, and positions still refer to the text as given.
- **Deobfuscates statically.** Constant expressions are folded by a small evaluator that models values instead of running code: joined strings, `atob`, `String.fromCharCode`, `String.fromCodePoint`, escapes, array tricks, obfuscator.io string arrays (plain, Base64 and RC4, with rotation and lookup wrappers, in both its current format and the one used before 2020) and its control-flow flattening (helper tables and dispatch loops), Dean Edwards' packer, JSFuck and JJEncode. Code passed to `eval`, `Function` or a string timer is decoded and analyzed again as a layer, up to five deep.
- **Finds sinks through disguises.** Aliases (`const e = eval`), indirect calls (`(0, eval)(x)`), computed names (`window['ev' + 'al']`), and `x.constructor.constructor`.
- **Follows data.** Cookies, storage, form values, keystrokes and clipboard text are tracked through lexical bindings to `fetch`, XHR, `sendBeacon`, WebSocket, image beacons and redirects.
- **Says how far to trust itself.** `report.verdict.confidence` is `low` when the code could not be parsed or stayed unreadable. Unreadable code raises an `opaque-code` finding. If parsing fails, `metadata.parsed` is `false` and `risk` is `unknown` when there are no findings. Markup script references, static imports and reexports, and statically resolved targets of `import()`, `importScripts()`, `Worker`, and `SharedWorker` appear in `input.externalScripts` and cap confidence at `medium` because the referenced contents are outside the analysis.

### Decoding limits

The static evaluator handles constant character arrays with spread or `.apply(null, [...])`, direct numeric maps such as `[65, 66].map(n => String.fromCharCode(n)).join("")`, and simple literal replacement patterns with optional `g`. It also handles direct `Buffer.from(text, "hex" | "base64" | "base64url").toString()` and `new TextDecoder().decode(new Uint8Array([...]))` conversions to UTF-8. It does not execute arbitrary callbacks or regular expressions.

The evaluator also reads a specific Base64URL and repeating-XOR decoder when its complete implementation and constant inputs match the modeled form. It does not execute arbitrary decoders. Checkout findings can correlate a Stripe iframe replacement with card fields passed to a send wrapper; an unresolved wrapper is not proof of a network destination.

Unresolved dynamic code and decoded layers that fail to parse add a diagnostic and limit confidence to medium. A lower confidence verdict still takes precedence. The outer script can still have `metadata.parsed: true`.

## Library API

```js
import { analyze, deobfuscate, beautify, formatReadable, decodeStaticStrings, extractIndicators, defang, RULES } from 'jsdecoder';

const report = await analyze("fetch('https://example.test/upload', { body: document.cookie });");
console.log(report.risk, report.verdict.confidence, report.findings);

const { code, layers } = deobfuscate('window["ev" + "al"](atob("YWxlcnQoMSk="))');
const formatted = await beautify('const value={answer:42};');
const readable = await formatReadable(report.deobfuscated, report.input.kind);
const decoded = decodeStaticStrings("const payload='SGVsbG8gZnJvbSBzdGF0aWMgZGF0YQ==';");
console.log(defang('https://evil.example/x')); // hxxps://evil[.]example/x
```

`await analyze(source, { maxSourceBytes })` returns a JSON-serializable report. The default source limit is 2 MiB measured as UTF-8 bytes. This API is asynchronous so it can use Web Crypto; `analyzeSync()` preserves synchronous analysis without embedded-string decryption.

| Field | Contents |
| --- | --- |
| `risk`, `score`, `scoreBreakdown` | One of `unknown`, `none`, `low`, `medium`, `high`, `critical`; a score capped at 100; the points each finding added. `unknown` means part of the source could not be parsed and nothing was found in the rest, so the source was not checked: it is never a clean result. |
| `verdict` | `{ confidence: 'high' \| 'medium' \| 'low', reasons }`. How much of the code the rules could read. |
| `coverage` | `{ state: 'parsed' \| 'partial', reasons, observedBytes }`. Stable reason codes for the same analysis in the API, CLI, and browser report. |
| `findings` | Each has a stable `id`, `severity`, `title`, `description`, a `location` (first occurrence) and `evidence.occurrences`: up to 50 places, each with `line`, `column`, `start`, `end`, a `snippet`, and for data flow a `detail` such as `cookies → https://… (fetch)`. Positions refer to the text you passed in, including for HTML. An occurrence inside decoded code points to the first known source location and carries the decoded depth in `layer` and a reference in `layerId`. |
| `deobfuscated` | `{ code, changed, layers }`. Each distinct decoded body has a report-local `id`, first-origin `depth`, `via` and `line`, the original decoded text in `originalCode`, the rewritten text in `code`, and its `origins`. |
| `indicators` | `urls`, `websocketUrls`, `domains`, `ipAddresses`, taken from the supplied and rewritten source and from the original and rewritten text of each decoded layer. |
| `input` | The source kind, script count, distinct `externalScripts`, and grouped `externalScriptReferences` with their origins. Stored database text adds `unwrapped: { rounds, serialized, cutAtStart, cutAtEnd }` and may limit confidence. |
| `decodedStrings` | Printable UTF-8 candidates from quoted Base64 (including unpadded and URL-safe forms), hexadecimal and fully percent-encoded strings. Each result has an `encoding`, original `value`, `decoded` text and `location`. Short or ambiguous strings may be skipped or misidentified. |
| `decryptedStrings` | Authenticated plaintext recovered from supported encrypted strings, with the property name and source offsets. |
| `metadata` | `sourceBytes`, `parsed` (`false` when any script could not be parsed, so no rules ran on it), `diagnostics`. |

Each layer origin names its `via`. Source origins point into the supplied text. Nested origins name a `parentLayer` ID and their offsets refer to that layer's `originalCode`. When following parent links, track visited IDs because a layer can produce itself. Approximate origins cover the enclosing source range or parent layer. Their `site` gives offsets within the observed code, with `pass: 0` for extracted code and later pass numbers for rewritten views. Top-level sites include a one-based extracted `script` index. A later view can rediscover the same call. PHP output and sandbox observations use an `outputIndex` when a source range is unavailable. The report retains up to 1,000 origins plus the first origin of any later layer and flags any omitted origins in the verdict.

`formatReadable(deobfuscated, inputKind)` formats the readable code and every layer for people to read and returns a new object; pass `report.deobfuscated` and `report.input.kind`. JavaScript and JavaScript URLs are formatted as a single program. For HTML and PHP reports, `deobfuscated.scripts` records each extracted script's `start`, exclusive `end` and handler flag `body` in the displayed code. Each script is formatted independently and the ranges are updated. Without these ranges the combined display is left alone. Each formatted piece is parsed again the way the analyzer reads it, and also as a classic script whenever the original is one (as a browser or `eval` would run it), and kept only if it means the same both ways; a piece that does not parse, or would read differently, is left as it was. The analysis is untouched. It formats in-process, and the formatter can take far longer than the analysis on crafted input, so for untrusted input run it in a worker you can end, as the CLI does.

`RULES` is the rule table itself (`severity`, `points`, `category`, `title`, `description`, `example`), exported so that documentation and interfaces can be generated from it.

`analyze()` automatically recovers authenticated embedded strings in the supported PBKDF2-SHA256 (100,000 iterations) and AES-256-GCM format without executing the input. It follows statically resolved object properties in JavaScript, HTML scripts and unwrapped stored text, and maps their positions back to the supplied input. Scripts are examined separately. Unsupported formats and strings whose authentication fails are omitted. Work is bounded to 16 candidates of at most 256 KiB each and 512 scripts per report; reaching a limit lowers confidence. `await decryptEmbeddedStrings(source)` and `jsdecoder decrypt sample.js --json` expose the JavaScript-only step separately.

When a WebSocket constructor combines constant URL pieces with an authenticated string passed to a recognized decryption method, `analyze()` also reconstructs the endpoint in `urls` and `websocketUrls`. Unresolved pieces or reassigned properties are not guessed.

### Finding IDs

| Category | IDs |
| --- | --- |
| Execution | `remote-code-execution-chain` (WebSocket handler reaches an execution sink), `webrtc-code-execution` (WebRTC message data reaches an execution sink), `dynamic-code-execution`, `script-nonce-reuse`, `script-injection`, `hidden-script-source`, `hidden-frame`, `dom-injection`, `remote-import`, `blob-code-execution` |
| Data theft | `payment-form-skimmer`, `data-exfiltration`, `form-capture`, `keystroke-capture`, `clipboard-access`, `clipboard-hijack`, `sensitive-browser-data` |
| Network | `websocket`, `webrtc`, `network-request`, `redirect`, `hidden-redirect`, `meta-refresh-redirect` |
| Abuse | `wallet-interaction`, `crypto-mining` |
| Evasion | `visitor-targeting`, `anti-debugging`, `fingerprinting`, `obfuscation`, `opaque-code` |

The WebRTC trace follows data-channel message data through variables, array buffers, selected transformations including Blob/Response streams, promise callbacks and function arguments. It is a bounded, flow-insensitive static approximation: it does not prove that callbacks execute or branches are reachable, and unsupported transformations or channel setup may be missed.

## Emulation

Some code cannot be read: the key comes from the page URL, the decoder is a custom loop, the calls run through a helper table the code rewrites as it goes. For that there is a second, opt-in mode that runs the sample and records what it tries to do.

```js
import { analyzeWithEmulation, emulate } from 'jsdecoder/emulate';

const report = await analyzeWithEmulation(source); // the static report, plus report.emulation
const { events, stopped } = await emulate(source);  // only the recorded actions
```

How it is kept safe:

- **A separate interpreter.** The sample runs in [QuickJS](https://bellard.org/quickjs/) compiled to WebAssembly (`quickjs-emscripten`), not in Node or the browser's engine. The guest has its own heap and no bindings to the host: no `process`, `require`, DOM, network, files or timers.
- **A pretend browser.** `window`, `document`, `location`, `navigator`, `fetch`, `XMLHttpRequest`, `WebSocket`, storage, timers and the rest are stand-ins written as guest code (`src/guest.js`). They record and return inert values. Nothing is ever sent anywhere.
- **Two narrow doors.** The guest can call two host functions, and both take and return only strings. One records an action: the host parses it as JSON data, keeps a fixed set of fields, and caps their size and number. The other takes code the sample is about to `eval` and returns it with the `eval` calls marked for recording: the host parses that text with acorn and never runs it, for at most 8 MiB per run. That parsing happens on the host, outside the interpreter's own deadline.
- **Recorded code is data.** Strings passed to `eval`, `Function` and timers are run inside the guest so the next layer shows itself, and handed to the static analyzer as text. The host never evaluates them.
- **Limits.** Two seconds of run time, 64 MiB of memory growth (the host refuses to enlarge the interpreter's memory past that), a bounded stack, 500 recorded actions. Every run gets a fresh interpreter instance.
- **A worker you can end.** The interpreter checks its deadline only between interpreted steps, so a single long native operation could overrun it. The ones tried (a backtracking regular expression, sorting a million numbers) were stopped on time, so this is a backstop that no test has triggered. The CLI runs the interpreter in a worker thread and the page in a Web Worker, and each ends that worker from outside if it stops answering (`emulation.stopped` is then `killed`). If you call `emulate()` from your own code, do the same.

`analyze()` remains purely static and now returns a promise; `analyzeSync()` retains the synchronous static API without decryption. `emulate` is not exported from the main entry point, so importing `jsdecoder` does not load the interpreter.

`emulation.stopped` is `completed`, `timeout`, `memory`, `limit` (callbacks were still queued, or had been dropped, when the run was ended), `error` (the sample threw; the message is in `diagnostics`) or `killed`. Anything but `completed` adds a reason to the verdict and means later behaviour was not seen.

The sandboxed visit claims to come from `https://www.google.com/`, because injected loaders often act only for visitors arriving from elsewhere. A sample that branches on which site that was shows one path per run: pass `{ referrer }` to `emulate` or `analyzeWithEmulation` (an http or https address, or `''` for none), use `--referrer` on the command line, or fill in the referrer field under Sandbox settings.

To supply values a loader needs, expand **Sandbox settings**, add one name and value per row, and select **Emulate**. For example, use `window.location.hostname` and `shop.example.test`. Values are strings; repeat the rows for multiple values. Direct properties of `location`, `document`, and `navigator` and ordinary global names or dotted properties are supported. In the API, pass `variables: [{ name: 'window.location.hostname', value: 'shop.example.test' }]` to `analyzeWithEmulation` or `emulate`. The emulator records generated code and analyzes it as additional layers; it observes only the execution path reached with those values. Location properties are independent, so supply `location.href` separately if a sample needs a matching URL.

To supply values a loader needs, expand **Sandbox variables**, add one name and value per row, and select **Emulate**. For example, use `window.location.hostname` and `shop.example.test`. Values are strings; repeat the rows for multiple values. Direct properties of `location`, `document`, and `navigator` and ordinary global names or dotted properties are supported. In the API, pass `variables: [{ name: 'window.location.hostname', value: 'shop.example.test' }]` to `analyzeWithEmulation` or `emulate`. The emulator records generated code and analyzes it as additional layers; it observes only the execution path reached with those values. Location properties are independent, so supply `location.href` separately if a sample needs a matching URL.

What emulation does not give you: it runs the code once, with made-up values for everything the page would supply, for two seconds. It calls every callback it is handed, including click, error and timer handlers, so it can show behaviour a real visit would not trigger, and it misses code behind a check that the fake environment fails. A name the page never defined is a stand-in that prints as `{unknown:name}`, so a recorded URL such as `https://{unknown:host}/x` means that part was not recovered. `eval` called directly keeps access to local variables; the calls are found by parsing, so `with`-scoped or shadowed tricks around `eval` can be missed. Code reached as `this["ev" + "al"](…)` or `Function("return this")().eval(…)` still runs in the sandbox and its requests are recorded, but its text is not listed as a layer. A sample that reads its own source back (`fn.toString()`) sees the marked `eval` calls and may behave differently. It is a WebAssembly sandbox, not a virtual machine: its safety rests on QuickJS and the WebAssembly runtime having no escape bug. For samples you believe are actively dangerous, still use an isolated machine.

## CLI

```sh
jsdecoder analyze suspicious.js --emulate
jsdecoder deobfuscate packed.js --emulate
jsdecoder analyze suspicious.js --emulate --referrer https://www.facebook.com/
jsdecoder analyze suspicious.js --emulate --referrer none
jsdecoder analyze suspicious.js --emulate --var window.location.hostname=shop.example.test --var custom.key=value
jsdecoder analyze suspicious.js
jsdecoder analyze suspicious.js --json
jsdecoder analyze suspicious.js --pretty
jsdecoder analyze suspicious.js --defang
jsdecoder analyze suspicious.js --max-bytes 1048576
cat suspicious.js | jsdecoder analyze - --json
jsdecoder deobfuscate packed.js
jsdecoder deobfuscate page.html --json
jsdecoder beautify input.js
jsdecoder decode input.js
jsdecoder decode input.js --json
```

Commands read a UTF-8 file or stdin (`-`, also the default). `analyze` prints a readable summary with the confidence, each finding's occurrences and the indicators, a line starting `Unwrapped:` when the input was stored database text, and `Risk: unknown` when part of the source could not be parsed and nothing was found; `--json` writes compact JSON and `--pretty` indented JSON; `--defang` rewrites indicators as `hxxp://` and `[.]` in either format. `--emulate` also runs the source in the sandbox and adds what it observed; without it nothing is ever run. `--emulate-ms <n>` changes the two-second run limit (50 to 60000). `deobfuscate` prints the readable source followed by each decoded layer, or the `deobfuscated` object with `--json`. In `analyze`, `--json` and `--pretty` carry the same `deobfuscated` code; findings, positions and indicators come from the original source and are not affected, and the human summary is unchanged. That readable code is formatted as `formatReadable` does it: plain JavaScript, extracted scripts and decoded layers are formatted independently. Formatting runs in a worker thread with a memory cap and a deadline of a few seconds; whatever is not formatted by then is shown unformatted, stderr says `formatting stopped (timeout)` or `(error)`, and the command still succeeds. `beautify` checks the same syntax trees before accepting formatting. For simple HTML it edits only complete inline JavaScript bodies, preserving the markup. PHP and ambiguous pages with raw text elements are left alone. Use `deobfuscate` to see their extracted scripts. `decode` writes each printable decoded string to stdout; `decode --json` writes a JSON object with `decodedStrings` and `diagnostics`. Diagnostics go to stderr, including in JSON modes, and never include stack traces. A source larger than its configured limit is rejected with exit code 2; usage and read errors exit with code 1; successful commands exit with code 0.

## What it misses, and what it over-reports

These are static signals for review, not proof that code is malicious or safe.

**Misses.**
- Anything that depends on a value known only at run time: a key fetched from a server, the page URL, the date, user input.
- Custom decoding routines. The evaluator knows the standard library and the encoders listed above; it does not interpret arbitrary functions or loops. obfuscator.io's control-flow flattening is undone only in its standard shape: a helper table is written out when the code provably never changes it (declared once, every use a plain read of one key, no `eval` or `with` in its scope), and a dispatch loop is straightened when it is exactly `while (true) { switch (order[i++]) { … } break; }`. A table that is passed around, changed or shadowed is left alone, calls through it are not followed, and the report says so. AAEncode is recognised by its signature but not decoded, and a JJEncode blob that departs from the standard table is left unread. When this happens the report says so (`opaque-code`, low confidence).
- Virtual-machine obfuscation, WebAssembly, and code loaded from another URL. External scripts are listed, never fetched.
- Data that flows through arbitrary object properties or across separate scripts. A network receiver passed to a helper is followed when its resolved calls use the same argument binding and neither that binding nor the parameter is overwritten.

**Over-reports.**
- Flow tracking is not path-sensitive: a variable that ever held a cookie is treated as holding it everywhere, so a request may be flagged although the sensitive value was not in it.
- Any `.value` read counts as a form value, and it is reported only when it leaves for an absolute URL.
- `dynamic-code-execution`, `network-request` and `sensitive-browser-data` are common in legitimate code. Read them with the destinations and the rest of the report.
- Bare domains are taken only from string literals and only for well-known top-level domains, so unusual ones are missed unless they appear in a URL.

The test suite keeps both sides honest: `test/corpus.test.js` holds hostile snippets that must be caught, real encoder output under `test/fixtures/encoded/` that must be unpacked, and benign code that must not raise a high finding.

## Safety boundary

Unless emulation is asked for, source is read as text and passed to a parser. The deobfuscator never calls `eval`, `Function`, `vm`, a DOM parser, or any host function chosen by the source: it works on its own model of strings, numbers and arrays, with limits on steps, depth, string size and layer count. Analysis that runs out of budget stops and lowers the confidence instead of failing. Input is capped at 2 MiB. Decoded literals are capped at 256 KiB each and 1 MiB total. Original layer text and additional rewritten layer text each have a separate budget of 1,048,576 UTF-16 code units.

The web page is served with a Content Security Policy that allows only its own files and forbids every network connection (`connect-src 'none'`). It allows WebAssembly compilation (`'wasm-unsafe-eval'`) for the sandbox interpreter, which is not permission to use `eval`. The policy is a second line of defence for the page; the sandbox does not depend on it, since the guest has no network API to call. A shared link carries the source in the URL fragment, which browsers do not send to servers. Do not treat static-analysis results as a sandbox or as a substitute for reviewing code in a controlled environment.

### CLI analysis coverage

The API report, `analyze - --json`, and the downloaded browser report include `coverage` independently of risk. `parsed` means the supplied input was parsed with high confidence. `partial` preserves findings while flagging incomplete parsing, a fragment, or a specific analysis limit. The CLI also reports invalid UTF-8 and the byte count read from the input stream. When `input.externalScripts` lists references left outside the analysis, `coverage.reasons` includes `external_scripts_not_analyzed`, even if `metadata.parsed` is `true`. Sandbox observations retain their own status under `emulation`.

The report applies a shared budget of 1 Mi UTF-16 code units to distinct external specifiers from input HTML, PHP print output, module imports and reexports, browser loaders, generated markup, and recognized DOM insertions. A specifier that exceeds the remaining budget sets `input.externalScriptsTruncated` and adds `external_script_limit` to coverage. The flat `input.externalScripts` list preserves the first-discovery order of retained specifiers.

Each entry in `input.externalScriptReferences` has a `specifier` and an `origins` array. An origin identifies the operation or attribute in `via` and gives an original source range or a `parentLayer` and offsets into that layer's `originalCode`. Approximate origins identify decoded or generated content, with `site` or `markupSite` available when the occurrence can be located within that view. The report retains up to 1,000 distinct origins. If more are found, `input.externalScriptOriginsTruncated` is `true` and coverage adds `external_script_origin_limit`. A retained destination can have an empty origin list when the origin budget is used up. The CLI and browser can defang the destination and indicator fields while keeping original source and layer text available for review.
Worker constructors, Service Worker registrations, Worklet module loads, DOM script sources, `import()`, and `importScripts()` recognize native `new URL()` with a static absolute URL or a static string base, including stable object aliases and reads of their `.href`. With `new URL(specifier, import.meta.url)`, the report keeps the specifier as written because the module's URL may be unknown. Invalid URLs, opaque arguments, and detected writes to a traceable URL object or its query parameters leave the destination unresolved. Mutation checks are conservative across the analyzed script, including for aliases that captured `.href` earlier.

If analysis cannot resolve an `import()` destination to a string, `input.unresolvedDynamicImports` is `true`, the verdict caps confidence at `medium`, and CLI JSON coverage reports `unresolved_dynamic_import`.
If an `importScripts()` destination remains unresolved after analysis, `input.unresolvedImportScripts` is `true` and CLI JSON coverage reports `unresolved_import_scripts`. Known arguments still appear in `input.externalScripts` and the verdict caps confidence at `medium`.
If analysis cannot resolve the script argument to a browser `Worker` or `SharedWorker` constructor or to `navigator.serviceWorker.register()`, `input.unresolvedWorkerScripts` is `true`, the verdict caps confidence at `medium`, and CLI JSON coverage reports `unresolved_worker_script`.
Coverage for these browser APIs and `importScripts()` also follows stable aliases from one-level destructuring declarations with statically resolved keys. The analysis uses the same conservative ordering checks as ordinary aliases, with limited inference inside loops and opaque callbacks.
Worker and SharedWorker constructors, Service Worker registrations, and `importScripts()` support bounded expansion of literal array spreads. Workers and registrations use the first expanded position, while `importScripts()` collects every resolved argument. An array hole still occupies a position, and an unexpanded spread can leave a destination unresolved. Array aliases and other iterables are outside this expansion.
Worklet module coverage recognizes `addModule()` on `audioWorklet` from native `AudioContext` and `OfflineAudioContext` instances and on `CSS.paintWorklet`. It follows stable lexical aliases, including one-level destructuring, and resolves the first argument using the same literal spread and module-relative URL support as other loaders. An unresolved module destination sets `input.unresolvedWorkletModules` to `true`, caps verdict confidence at `medium`, and adds `unresolved_worklet_module` to CLI JSON coverage. Indirect property and method replacements and the success of the call at runtime are outside this check.
DOM coverage follows script elements created with `document.createElement()` and inserted under a recognizable document node, such as `document.head` or a `document.querySelector()` result. A destination set through `src` or `setAttribute('src', ...)` that cannot be resolved sets `input.unresolvedDOMScripts` to `true`, caps confidence at `medium`, and adds `unresolved_dom_script` to CLI JSON coverage. This check relies on statically traceable element references and insertion calls.
Script and iframe creation through `createElementNS()` is also recognized for a statically resolved HTML namespace and the exact unprefixed names `script` and `iframe`.
For an unprefixed `script` created in the SVG namespace, coverage recognizes attributes written or removed by name or namespace. A present unnamespaced `href` takes precedence over XLink `href` when attribute changes can be ordered, even with an empty or unresolved value. XLink prefixes use a bounded ASCII name check. SVG script types, writes through `href.baseVal`, and prefixed element names are outside this check.
It also follows one direct assignment after an uninitialized declaration in the same block, and stable positional parameters for the script element or tag in directly invoked synchronous functions. Spread arguments and ordinary functions that use `arguments` are outside this parameter tracking.
Recognized calls include `replaceChildren()`, `replaceChild()`, `before()`, `after()`, `replaceWith()`, and `insertAdjacentElement()` with a statically resolved valid position.
Insertion targets can also come from bounded chains of `querySelector()` calls and collection lookups on a recognizable document-backed root. The `HTMLCollection` sources recognized here are `getElementsByTagName()`, `getElementsByClassName()`, `Element.children`, and `document.scripts`. They support bracket indexing and `.item()` with a static nonnegative index, and `.namedItem()` with a static nonempty name. The `NodeList` returned by `querySelectorAll()` supports the index lookups. `firstElementChild`, `lastElementChild`, `nextElementSibling`, `previousElementSibling`, and `parentElement` can extend a chain from a traceable element for DOM node insertions. The analyzer preserves the identity of a statically recognizable document root, which has no element parent or siblings. HTML fragment scanning uses narrower context checks. The analysis cannot establish whether the requested element exists at runtime.
The analyzer expands bounded literal array spreads before choosing which arguments are inserted. Array aliases and other iterables stay unresolved, and a spread of unknown length can leave a positional argument ambiguous.
Coverage scans `document.write()` and `document.writeln()` when all arguments in a single call resolve to primitive values. Bounded literal array spreads are expanded, with array holes contributing `undefined` before string conversion. Each call can contribute external references and complete inline scripts. When a recognized call still has an unresolved argument, `input.unresolvedDocumentWrite` is `true`, the verdict caps confidence at `medium`, and CLI JSON coverage includes `unresolved_document_write`. The scanner can retain external references in template contents. Markup assembled across calls is outside this check.
Static HTML assigned with `innerHTML` or `outerHTML`, or passed to `insertAdjacentHTML()` at a recognized position, contributes external references and inline scripts from active `iframe srcdoc` on traceable document elements. It skips direct fragment scripts, template content, foreign iframe markup, and iframes sandboxed without `allow-scripts`. Lookup paths can use statically recognized HTML containers and simple ID or class selectors. The analysis cannot verify the runtime element type or simulate HTML parsing and browser policy.
On a traceable iframe with a recognized insertion, static `srcdoc` writes contribute both kinds of scripts through the same scanner. Coverage follows the property, attribute methods, `setAttributeNS()` and `removeAttributeNS()` with a null or empty namespace, and `toggleAttribute('srcdoc', false)` removals. A write or removal by qualified name can leave an earlier value active when another namespace has the same attribute name. Coverage follows `+=`, `||=`, and `&&=` using the attribute's text when writes can be ordered. `??=` leaves the reflected string unchanged. If a `srcdoc` value that may apply remains unknown, `input.unresolvedIframeSrcdoc` is `true`, the verdict caps confidence at `medium`, and CLI JSON coverage includes `unresolved_iframe_srcdoc`. For inline layers, a provably restrictive `sandbox` attribute prevents analysis of the body as an active script.
Generated HTML shares a budget of 1 Mi UTF-16 code units per report and a limit on nested `srcdoc` pages. Eligible inline bodies enter the static layer queue as classic scripts or modules, with their origin at the generating operation. A present `src`, including an empty one, takes precedence. Unresolved HTML at a recognized fragment insertion, incomplete or unsupported markup, and exhausted markup limits set `input.incompleteGeneratedHTML`, cap confidence at `medium`, and add `incomplete_generated_html` to CLI JSON coverage.
When creation, source changes, and insertion can be ordered in the same straight-line block, coverage omits destinations overwritten or removed before the first insertion. It retains earlier candidates when a direct call receives the element and could have inserted it sooner.
Source changes include `setAttributeNS()` and `removeAttributeNS()` for `src` with a known null or empty namespace and removal through `toggleAttribute('src', false)`. A possible same-named attribute in another namespace makes removal by name uncertain.
Compound `src` writes preserve candidates when short-circuiting is uncertain. The scanner can read `+=` from a provably absent source. With an existing source, the reflected URL can depend on the document base, so the new destination is reported as unresolved. Indirect mutations through attribute objects are outside the tracked source state.
DOM coverage also uses the last provably ordered `type` write before insertion. It omits sources for a known inert type when that type still applies, and retains possible destinations when type changes cannot be ordered or resolved. This tracks direct property and named attribute changes. Indirect edits through attribute objects are outside this model.
For a traceable HTML script with creation and recognized insertion in the same straight-line block, the analyzer applies `.text` and `.textContent` writes and native `append()`, `prepend()`, and `replaceChildren()` in order before the first insertion. It accepts static strings and traceable native `Text` and `Comment` nodes, including stable aliases. `appendChild()`, `insertBefore()`, `replaceChild()`, and `removeChild()` use traceable node identities. Moving an existing child preserves one instance, and comments contribute no text. `replaceChildren()` with no arguments clears the text. Classic script or module text with no `src` attribute enters the bounded static layer queue with its matching grammar and an origin at the last text operation. The queue deduplicates by text and parsing mode. Indeterminate inline content sets `input.unresolvedDOMInlineScripts`, caps confidence at `medium`, and adds `unresolved_dom_inline_script` to CLI JSON coverage. Detected mutations of a node's contents or ambiguous ownership can leave it indeterminate. The analyzer assumes standard DOM methods and limits tracking to operations before insertion.
DOM coverage also follows direct script and iframe children of a traceable native `document.createDocumentFragment()` in a single straight-line block. It accounts for direct additions, removals and clears, including `insertBefore()` with a traceable direct reference child or `null`, and `replaceChild()` with a traceable direct child to replace. Traceable text and comment nodes can appear as siblings and serve as reference children. A recognized document-element insertion transfers the remaining children and empties the fragment. The connection is the insertion point for the existing `src`, inline script and `srcdoc` checks. As with direct insertion, later external-source writes may remain as candidates. Nested fragments, cross-block transfers and detected fragment escapes are outside this check.

With `analyze - --json --coverage` a size refusal also emits JSON with only a coverage object, state `unread` and reason `source_limit`. Exit code 2 still means a size refusal. The number of bytes observed through the first overflowing chunk is a lower bound. Without this option, stdout stays empty on refusal. Check the exit status before consuming a report.

### Script review signals

`socket-execution-review` and `checkout-review` group related signals within a single parsed script. They carry zero additional points. Use their locations to check the surrounding code. Co-occurrence alone is insufficient to establish data flow, unauthorized activity or payment data theft. A direct socket execution finding takes priority in the same analysis pass.
