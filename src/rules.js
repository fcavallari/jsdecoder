import { decodeLiteralArrayEval } from './literal-array-eval.js';
import { isPrimitive, UNKNOWN } from './fold.js';
import { ancestor } from 'acorn-walk';
import { bindingKeys, patternIdentifiers } from './scope.js';
import { collectFlows } from './flow.js';
import { cardDataToWrapper } from './card-wrapper.js';
import { checkoutReplacement } from './checkout-replacement.js';
import { collectRtcExecution } from './rtc-flow.js';
import { hostedPaymentReplacement } from './payment-skimmer.js';
import { allowsFrameScripts, isJavaScriptType } from './html.js';

const HTML_FRAGMENT_CONTAINERS = new Set(['body', 'div', 'main', 'section', 'article', 'aside', 'nav', 'header',
  'footer', 'address', 'blockquote', 'details', 'dialog', 'figure', 'figcaption', 'form', 'fieldset', 'ul', 'ol', 'li', 'p', 'span']);
const MAX_ASSEMBLED_INLINE_CHARS = 1024 * 1024;
const MAX_TRACKED_PASSIVE_USES = 64;
const INLINE_CHILD_METHODS = new Set(['append', 'prepend', 'replaceChildren', 'appendChild', 'insertBefore', 'replaceChild', 'removeChild']);

// Nodes that always run the expressions inside them, unlike &&, ?: or an optional chain.
const UNCONDITIONAL = new Set(['ExpressionStatement', 'VariableDeclaration', 'VariableDeclarator', 'AssignmentExpression',
  'MemberExpression', 'CallExpression', 'NewExpression', 'UnaryExpression', 'BinaryExpression']);

// Every rule the analyzer can report. `points` feed the score; the page's rule list is generated from this.
export const RULES = {
  'hosted-payment-form-replacement': { severity: 'critical', points: 80, category: 'Data theft', title: 'Hosted payment form replacement and card capture', description: 'A hosted payment widget is hidden while replacement fields are inserted and card values are passed to a function. Review the surrounding code and destination.', example: 'hideStripe(); insertCardFields(); send({number, exp, cvv})' },
  'stripe-checkout-replacement': { severity: 'critical', points: 80, category: 'Data theft', title: 'Stripe checkout replacement with card capture', description: 'A Stripe iframe is replaced, card fields are inserted, and their values are passed to a send wrapper. Review the receiving function and destination.', example: 'iframe.replaceBy(); replacement.writeHTML(form); runner(\"send\", cardData)' },
  'card-data-to-wrapper': { severity: 'high', points: 40, category: 'Data theft', title: 'Card data passed to a send wrapper', description: 'Card number, expiry and security code read from fields are passed together to a send operation. Review the receiving function and destination.', example: 'runner(\"send\", {card_number: number.getValue(), card_expiry: expiry.getValue(), card_cvc: cvc.getValue()})' },
  'socket-execution-review': { severity: 'medium', points: 0, category: 'Network', title: 'Review socket and execution together', description: 'The same script handles socket messages and uses dynamic execution. Check whether they are related. No data flow was established by this finding.', example: 'socket.onmessage = show; new Function(code)()' },
  'checkout-review': { severity: 'medium', points: 0, category: 'Data theft', title: 'Review payment field access', description: 'Payment field references coincide with browser data access and concealed or dynamic code in one script. Verify the payment integration and its approved version.', example: 'find("cc-number"); find("cc-csc"); document.cookie; atob(code)' },
  'remote-code-execution-chain': { severity: 'critical', points: 70, category: 'Execution', title: 'Remote code execution chain', description: 'A WebSocket message callback invokes a code execution sink, itself or through a function it calls.', example: 'socket.onmessage = (e) => eval(e.data)' },
  'webrtc-code-execution': { severity: 'critical', points: 70, category: 'Execution', title: 'WebRTC message reaches code execution', description: 'Data received by a WebRTC data channel can reach a JavaScript execution sink. The static trace follows buffers, supported transformations and function arguments; review control flow and runtime behavior.', example: 'channel.onmessage = e => eval(e.data)' },
  'payment-form-skimmer': { severity: 'critical', points: 80, category: 'Data theft', title: 'Payment form replacement and card capture', description: 'A recovered payment form sends card fields to its parent, while the surrounding script hides an iframe, supplies iframe content and sends WebSocket data. Review the static evidence and runtime behavior.', example: 'iframe.srcdoc = decryptedForm; original.style.display = "none"' },
  'dynamic-code-execution': { severity: 'high', points: 25, category: 'Execution', title: 'Dynamic code execution', description: 'Review code passed to a JavaScript execution sink.', example: 'eval(x) · new Function(x) · (0, eval)(x) · window["ev" + "al"](x)' },
  'hidden-script-source': { severity: 'high', points: 30, category: 'Execution', title: 'Script loaded from a concealed address', description: 'A script element is pointed at a remote address that is not written in the source and only appears once the code is decoded. Ordinary loaders have no reason to hide where they load from.', example: 's.src = lookup(0x1f)  // decodes to "https://…"' },
  'meta-refresh-redirect': { severity: 'medium', points: 15, category: 'Network', title: 'Page redirects to another site', description: 'A meta refresh tag sends the visitor to a remote address without any script. Doorway and hacked pages use it; so do some "this page has moved" notices.', example: '<meta http-equiv="refresh" content="0; url=https://…">' },
  'hidden-frame': { severity: 'medium', points: 20, category: 'Execution', title: 'Hidden remote frame', description: 'A frame loads a remote page while being kept out of sight: zero-sized, not displayed or moved off screen. Injected frames look like this; so do some trackers and the hidden players that defaced pages use for music.', example: '<iframe src="https://…" width="0" height="0">' },
  'hidden-redirect': { severity: 'high', points: 30, category: 'Network', title: 'Redirect to a concealed address', description: 'The page is sent to a remote address that is not written in the source and only appears once the code is decoded.', example: 'location.href = lookup(0x2a)  // decodes to "https://…"' },
  'script-injection': { severity: 'high', points: 15, category: 'Execution', title: 'Dynamic script source', description: 'Review the source assigned to a script element.', example: 'script.src = computedUrl' },
  'dom-injection': { severity: 'high', points: 20, category: 'Execution', title: 'Markup that runs code', description: 'Markup written into the page contains a script, a frame or an inline event handler.', example: 'document.write("<script src=…>")' },
  'remote-import': { severity: 'high', points: 20, category: 'Execution', title: 'Remote dynamic import', description: 'A module is imported at run time from an absolute, data: or blob: URL.', example: 'import("https://…/x.js")' },
  'blob-code-execution': { severity: 'high', points: 20, category: 'Execution', title: 'Code run from a blob or data URL', description: 'A worker, import or script is started from a URL built in memory.', example: 'new Worker(URL.createObjectURL(new Blob([code])))' },
  'data-exfiltration': { severity: 'high', points: 40, category: 'Data theft', title: 'Sensitive data sent out', description: 'Cookies, storage, form values, keystrokes or clipboard contents flow into a network request, beacon or redirect.', example: 'fetch("https://…", { body: document.cookie })' },
  'form-capture': { severity: 'medium', points: 15, category: 'Data theft', title: 'Form field capture', description: 'Form field values are collected and sent to another origin, the shape of a card skimmer.', example: 'new Image().src = "https://…?d=" + btoa(input.value)' },
  'keystroke-capture': { severity: 'medium', points: 15, category: 'Data theft', title: 'Keystroke capture', description: 'Key presses are recorded and sent over the network.', example: 'onkeydown → sendBeacon(url, e.key)' },
  'clipboard-access': { severity: 'medium', points: 10, category: 'Data theft', title: 'Clipboard read', description: 'The script reads what the visitor has copied.', example: 'navigator.clipboard.readText()' },
  'clipboard-hijack': { severity: 'high', points: 30, category: 'Data theft', title: 'Clipboard replacement', description: 'Copied text is replaced with a wallet address, or matched against address patterns before being rewritten.', example: 'oncopy → clipboardData.setData("text/plain", "0x…")' },
  'sensitive-browser-data': { severity: 'medium', points: 15, category: 'Data theft', title: 'Browser data access', description: 'Review access to cookies or browser storage.', example: 'document.cookie · localStorage' },
  websocket: { severity: 'medium', points: 15, category: 'Network', title: 'WebSocket connection', description: 'Review the WebSocket endpoint and incoming messages.', example: 'new WebSocket("wss://…")' },
  webrtc: { severity: 'medium', points: 15, category: 'Network', title: 'WebRTC connection', description: 'A peer connection can exchange data with remote peers, including through configured STUN or TURN servers. Review its data channels and destinations.', example: 'new RTCPeerConnection({ iceServers: […] })' },
  'script-nonce-reuse': { severity: 'medium', points: 15, category: 'Execution', title: 'Script nonce copied', description: 'A dynamically created script receives a nonce read from another element. Review the script content and the page’s content security policy.', example: 'script.nonce = existingScript.nonce' },
  'network-request': { severity: 'medium', points: 10, category: 'Network', title: 'Network request', description: 'Review network destinations and transmitted data.', example: 'fetch · XMLHttpRequest · sendBeacon' },
  redirect: { severity: 'medium', points: 10, category: 'Network', title: 'Scripted redirect', description: 'The page is sent to a destination that is assembled at run time or carries visitor data.', example: 'location.href = "https://…/" + document.cookie' },
  'wallet-interaction': { severity: 'medium', points: 15, category: 'Abuse', title: 'Wallet transaction request', description: 'The script asks a crypto wallet to sign, send or approve. Review what is being authorised.', example: 'ethereum.request({ method: "eth_sendTransaction" })' },
  'crypto-mining': { severity: 'high', points: 40, category: 'Abuse', title: 'Cryptocurrency miner', description: 'Names or endpoints of a known in-browser miner are present.', example: 'new CoinHive.Anonymous(key).start()' },
  'visitor-targeting': { severity: 'high', points: 30, category: 'Evasion', title: 'Acts only for selected visitors', description: 'A redirect or injected content is shown only to visitors who arrive from a search engine or another chosen site. The site owner, who visits directly, sees nothing.', example: 'if (document.referrer.indexOf("google") > 0) location.href = "https://…"' },
  'anti-debugging': { severity: 'medium', points: 15, category: 'Evasion', title: 'Anti-debugging', description: 'The script traps or detects developer tools.', example: 'setInterval(() => { debugger }, 100)' },
  fingerprinting: { severity: 'low', points: 5, category: 'Evasion', title: 'Device fingerprinting', description: 'Several device and browser traits are collected together.', example: 'userAgent + hardwareConcurrency + canvas.toDataURL()' },
  obfuscation: { severity: 'low', points: 10, category: 'Evasion', title: 'Obfuscated content', description: 'Review encoded or reconstructed strings.', example: 'atob("…") · String.fromCharCode(…) · "\\x65\\x76"' },
  'opaque-code': { severity: 'medium', points: 30, category: 'Evasion', title: 'Obfuscated beyond static reach', description: 'The code hides its names and strings in ways this analyzer could not resolve, so missing findings do not mean it is safe.', example: 'var _0xa1 = _0xb2(0x1f); _0xd4[_0xa1](…)' },
};

const MAX_OCCURRENCES = 50;
const MARKUP_THAT_RUNS = /<\s*script\b|<\s*iframe\b|javascript:|\bon[a-z]{3,}\s*=/i;
const WALLET_METHODS = new Set(['eth_sendTransaction', 'eth_sign', 'personal_sign', 'eth_signTypedData', 'eth_signTypedData_v3', 'eth_signTypedData_v4', 'setApprovalForAll', 'signAndSendTransaction', 'signAllTransactions']);
const MINER = /coin-?hive|cryptonight|crypto-?loot|jsecoin|webminepool|deepminer|coinimp|stratum\+tcp/i;
const WALLET_ADDRESS = /\b0x[a-fA-F0-9]{40}\b|\bbc1[a-z0-9]{25,59}\b|\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/;
const ADDRESS_PATTERN = /\[a-fA-F0-9\]\{40\}|\[0-9a-fA-F\]\{40\}|\[13\]\[a-km-z|bc1\[/;
const FINGERPRINT_NAVIGATOR = new Set(['userAgent', 'hardwareConcurrency', 'deviceMemory', 'plugins', 'languages', 'platform', 'maxTouchPoints', 'webdriver']);
const FINGERPRINT_SCREEN = new Set(['width', 'height', 'colorDepth', 'pixelDepth', 'availWidth', 'availHeight']);

const name = (node) => (node?.type === 'Identifier' ? node.name : undefined);
const literal = (node, value) => node?.type === 'Literal' && node.value === value;
const isFunction = (node) => ['FunctionExpression', 'ArrowFunctionExpression', 'FunctionDeclaration'].includes(node?.type);
const entropy = (value) => {
  const counts = new Map();
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1);
  return [...counts.values()].reduce((sum, count) => {
    const probability = count / value.length;
    return sum - probability * Math.log2(probability);
  }, 0);
};

/** Shared syntax helpers bound to one evaluator, so computed and folded names read like plain ones. */
export function createHelpers(evaluator, bindingKey) {
  const property = (node) => (node?.type !== 'MemberExpression' ? undefined
    : node.computed ? (typeof node.property?.value === 'string' ? node.property.value : evaluator.string(node.property)) : name(node.property));
  const globalObject = (node) => ['window', 'globalThis', 'self', 'top', 'parent', 'frames'].includes(name(node));
  // Uses of another name for the document: var d = document, or the parameter of a function called
  // on the spot with it. Filled once the names in scope are known, before any rule is applied.
  const documentAliases = new WeakSet();
  const browserObject = (node, target) => name(node) === target || (property(node) === target && globalObject(node.object));
  const documentObject = (node) => documentAliases.has(node) || (name(node) === 'document' && !bindingKey.isBound(node)) ||
    (property(node) === 'document' && globalObject(node.object) && !bindingKey.isBound(node.object));
  const locationProperty = (node) => (name(node) === 'location' && !bindingKey.isBound(node)) ||
    (property(node) === 'location' && (evaluator.isGlobalObject(node.object) || documentObject(node.object)));
  const locationObject = (node, depth = 0) => {
    if (!node || depth >= 16) return false;
    if (locationProperty(node)) return true;
    const source = node.type === 'ChainExpression' ? node.expression : evaluator.definitionAt(node);
    return locationObject(source, depth + 1);
  };
  const isLocationCall = (callee) => ['replace', 'assign'].includes(property(callee)) && locationObject(callee.object);
  // Rebinding an alias does not write to the browser's location property.
  const isLocationWrite = (left) => locationProperty(left) || (property(left) === 'href' && locationObject(left.object));
  const clipboardObject = (node, depth = 0) => {
    if (!node || depth >= 16) return false;
    if (property(node) === 'clipboard') return evaluator.isNavigator(node.object);
    const source = node.type === 'ChainExpression' ? node.expression : evaluator.definitionAt(node);
    return clipboardObject(source, depth + 1);
  };
  const isClipboardRead = (callee) => ['readText', 'read'].includes(property(callee)) && clipboardObject(callee.object);
  const isCall = (node, target) => node?.type === 'CallExpression' && name(node.callee) === target;
  const isNew = (node, target) => node?.type === 'NewExpression' &&
    (name(node.callee) === target || (property(node.callee) === target && globalObject(node.callee.object)));
  const isNewBrowser = (node, target) => node?.type === 'NewExpression' && evaluator.isBrowserGlobal(node.callee, target);
  // String pieces that are visible in an expression: literals, template text and anything that folds.
  const stringPieces = (node, out = [], state = { follows: 0 }) => {
    if (!node || typeof node.type !== 'string' || isFunction(node)) return out;
    const folded = evaluator.string(node);
    if (folded !== undefined) { out.push(folded); return out; }
    if (node.type === 'TemplateLiteral') for (const quasi of node.quasis) out.push(quasi.value.cooked ?? '');
    // var html = '<i' + tag + ' src="' + url + '">'; el.innerHTML += html;
    // A name that does not fold whole, because one part of it is unknown, still has readable parts.
    if (node.type === 'Identifier') {
      const definition = state.follows++ < 16 ? evaluator.definitionOf(node) : undefined;
      if (definition && definition !== node) stringPieces(definition, out, state);
      return out;
    }
    for (const [key, child] of Object.entries(node)) {
      if (key === 'loc' || key === 'type') continue;
      if (Array.isArray(child)) for (const item of child) stringPieces(item, out, state);
      else if (child && typeof child.type === 'string') stringPieces(child, out, state);
    }
    return out;
  };
  /** The constant text an expression starts with: "https://x/?d=" for "https://x/?d=" + value. */
  const prefix = (node) => {
    const folded = evaluator.string(node);
    if (folded !== undefined) return folded;
    if (node?.type === 'BinaryExpression' && node.operator === '+') return prefix(node.left);
    if (node?.type === 'TemplateLiteral') return node.quasis[0].value.cooked ?? undefined;
    return undefined;
  };
  return { property, globalObject, browserObject, documentObject, isLocationCall, isLocationWrite, clipboardObject, isClipboardRead, isCall, isNew, isNewBrowser, stringPieces, prefix, documentAliases };
}

/**
 * options.concealed(text) says whether a text is absent from the source as it was given, so that it
 * only came to light through decoding.
 */
export function collectFindings(ast, source, evaluator, locate, options = {}) {
  const bindingKey = bindingKeys(ast);
  const helpers = createHelpers(evaluator, bindingKey);
  const { property, globalObject, browserObject, documentObject, isLocationCall, isLocationWrite, clipboardObject, isClipboardRead, isCall, isNew, isNewBrowser, stringPieces, documentAliases } = helpers;
  const found = new Map();
  const layers = [];
  const externalScriptReferences = [];
  let unresolvedDynamicImports = false;
  let unresolvedImportScripts = false;
  let unresolvedWorkerScripts = false;
  let unresolvedWorkletModules = false;
  let unresolvedDOMScripts = false;
  let unresolvedDOMInlineScripts = false;
  let remainingAssembledInlineChars = MAX_ASSEMBLED_INLINE_CHARS;
  let unresolvedIframeSrcdoc = false;
  let unresolvedDocumentWrite = false;
  const definitionMatching = (node, matches, readDefinition = evaluator.definitionAt) => {
    for (let depth = 0; node && depth < 16; depth++) {
      if (matches(node)) return node;
      node = node.type === 'ChainExpression' ? node.expression : readDefinition(node);
    }
    return undefined;
  };
  const isURLConstruction = (node) => node.type === 'NewExpression' && evaluator.isURLConstructor(node.callee);
  const urlConstruction = (node) => definitionMatching(node, isURLConstruction);
  const isModuleURL = (node) => property(node) === 'url' && node.object.type === 'MetaProperty' &&
    name(node.object.meta) === 'import' && name(node.object.property) === 'meta';
  const mutatedURLs = new WeakSet();
  const resolvedURLs = new WeakMap();
  const markURLWrite = (target) => {
    if (target.type !== 'MemberExpression') return;
    while (target.type === 'MemberExpression') target = target.object;
    const url = urlConstruction(target);
    if (url) mutatedURLs.add(url);
  };
  const resolveURLSpecifier = (url) => {
    const args = expandLiteralSpreads(url.arguments);
    const specifier = evaluator.string(args[0]);
    if (specifier === undefined) return undefined;
    const baseNode = args[1];
    const relativeToModule = isModuleURL(baseNode);
    let base;
    if (relativeToModule) {
      // Same-scheme references like http:worker.js can be relative to a module using that scheme.
      const scheme = /^(https?|file|ftp|wss?):/i.exec(specifier.replace(/[\t\n\r]/g, '').trimStart())?.[1] ?? 'https';
      base = `${scheme}://module.invalid/`;
    } else if (baseNode) {
      base = evaluator.value(baseNode);
      if (base !== undefined && typeof base !== 'string') return undefined;
    }
    try {
      const parsed = new URL(specifier, base);
      // Validate relative specifiers against a hierarchical base but keep the input when the module URL is unknown.
      return relativeToModule ? specifier : parsed.href;
    } catch {
      return undefined;
    }
  };
  const urlReference = (expression) => {
    const reference = definitionMatching(expression, (node) => isURLConstruction(node) || property(node) === 'href');
    return property(reference) === 'href' ? urlConstruction(reference.object) : reference;
  };
  const resolvedURL = (url) => {
    if (!url || mutatedURLs.has(url)) return undefined;
    if (!resolvedURLs.has(url)) resolvedURLs.set(url, resolveURLSpecifier(url));
    return resolvedURLs.get(url);
  };
  const scriptSpecifier = (expression) => {
    const url = urlReference(expression);
    return url ? resolvedURL(url) : evaluator.string(expression);
  };
  const resolveNetworkURL = (expression) => {
    const specifier = resolvedURL(urlReference(expression))?.replace(/[\t\n\r]/g, '')
      .replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '');
    // Module-relative references retain the source text, so only an explicit network URL proves the destination.
    if (specifier && /^(?:https?|wss?):\/\/[^/?#]/i.test(specifier)) return specifier;
    return undefined;
  };
  const recordExternalScript = (expression, node, via) => {
    const specifier = scriptSpecifier(expression);
    if (specifier !== undefined) externalScriptReferences.push({ specifier, via, node });
    return specifier;
  };
  const recordWorkerScript = (args, node, via) => {
    if (args.length && recordExternalScript(args[0], node, via) === undefined) unresolvedWorkerScripts = true;
  };
  const recordDOMScript = ({ value, node }, via) => {
    const specifier = scriptSpecifier(value);
    if (specifier === undefined) unresolvedDOMScripts = true;
    else if (specifier) externalScriptReferences.push({ specifier, via, node });
  };
  const stats = { calls: 0, opaqueCalls: 0, tableCalls: 0, unreadDynamicCode: false, identifiers: new Set(), hexIdentifiers: new Set() };
  const bindings = new WeakMap();
  const assignments = [];
  const firstReassignment = new WeakMap();
  const fingerprints = new Map();
  let clipboardWrite;
  let socketMessage;
  let paymentNumber;
  let paymentCode;
  let addressPattern = false;

  const add = (id, node, detail) => {
    const place = locate(node, id);
    const snippet = source.slice(node.start, node.end).replace(/\s+/g, ' ').slice(0, 160);
    const occurrence = { ...place, snippet, ...(detail ? { detail } : {}) };
    if (!found.has(id)) {
      const { severity, title, description } = RULES[id];
      found.set(id, { id, severity, title, description, location: { line: place.line, column: place.column }, evidence: { snippet, occurrences: [] } });
    }
    const { occurrences } = found.get(id).evidence;
    if (occurrences.some((item) => item.start === occurrence.start && item.end === occurrence.end && item.snippet === snippet &&
      item.site?.start === occurrence.site?.start && item.site?.end === occurrence.site?.end)) return;
    if (occurrences.length < MAX_OCCURRENCES) occurrences.push(occurrence);
  };

  // With the chain of enclosing nodes, a second name for the document counts too: var d = document, or
  // the parameter of a function called on the spot with it, which is how packed loaders receive it.
  const svgScriptTag = Symbol('SVG script');
  const xlinkNamespace = 'http://www.w3.org/1999/xlink';
  const isElementCreationMethod = (method) => method === 'createElement' || method === 'createElementNS';
  const creationTag = (node, ancestors, readArgument = evaluator.string) => {
    const method = node?.type === 'CallExpression' ? property(node.callee) : undefined;
    if (!isElementCreationMethod(method) ||
        !(documentObject(node.callee.object) || (ancestors && boundDocument(node.callee.object, ancestors)))) return undefined;
    const [first, second] = node.arguments;
    // Unlike createElement in HTML, createElementNS preserves the supplied name.
    if (method === 'createElementNS') {
      const namespace = readArgument(first);
      if (namespace === 'http://www.w3.org/1999/xhtml') return readArgument(second);
      if (namespace === 'http://www.w3.org/2000/svg' && readArgument(second) === 'script') return svgScriptTag;
      return undefined;
    }
    // Immediately invoked functions can receive the tag name as a parameter.
    const tag = readArgument(first) ?? (ancestors && boundText(first, ancestors));
    return tag?.toLowerCase();
  };
  const scriptCreation = (node, ancestors) => creationTag(node, ancestors) === 'script';
  const domElements = new Map();
  const fragmentDeclarations = new Map();
  const domFragments = new Map();
  const fragmentByChild = new WeakMap();
  const passiveNodeUses = new WeakMap();
  const removeSourceByName = Symbol('removeSourceByName');
  const directIifeBindings = new Map();
  const iifesUsingArguments = new WeakSet();
  const lateScriptUses = new WeakMap();
  const scriptCreationBlocks = new WeakMap();
  const directArgument = (node) => {
    if (node?.type !== 'Identifier' || !bindingKey.isBound(node)) return undefined;
    return directIifeBindings.get(bindingKey(node));
  };
  const coverageElementTag = (node) => creationTag(node, undefined,
    (tag) => evaluator.string(tag) ?? evaluator.string(directArgument(tag)));
  const trackedTag = (tag) => tag === 'script' || tag === svgScriptTag || tag === 'iframe';
  const elementIdentity = (node, expectedTag, ancestors) => {
    const element = definitionMatching(node, (source) => {
      const tag = coverageElementTag(source);
      return expectedTag ? tag === expectedTag : trackedTag(tag);
    }, (reference) => lateScriptUses.get(reference) ?? directArgument(reference) ?? evaluator.definitionAt(reference));
    if (element || (expectedTag && expectedTag !== 'script')) return element;
    return certainlyAssignedScript(node, ancestors);
  };
  const elementRecord = (element) => {
    if (!domElements.has(element)) domElements.set(element, { insertions: [], sources: [], types: [], handoffs: [] });
    return domElements.get(element);
  };
  const recordInlineScriptText = (receiver, node, key, ancestors, args) => {
    const element = elementIdentity(receiver, 'script', ancestors);
    if (!element) return;
    const record = elementRecord(element);
    const creationIndex = ancestors.lastIndexOf(record.creationBlock);
    const inCreationBlock = creationIndex >= 0 && !ancestors.slice(creationIndex + 1).some(isFunction);
    (record.texts ??= []).push({ node, key, args, start: node.start, block: statementBlock(ancestors), inCreationBlock });
    return element;
  };
  const statementBlock = (ancestors) => {
    const block = ancestors.at(-3);
    if (ancestors.at(-2)?.type === 'ExpressionStatement' && ['Program', 'BlockStatement'].includes(block?.type)) return block;
    return undefined;
  };
  const fragmentIdentity = (node) => domFragments.size
    ? domFragments.get(definitionMatching(node, (target) => domFragments.has(target))) : undefined;
  const passiveNodeKind = (node) => property(node.callee) === 'createTextNode' ? 'text' : 'comment';
  const passiveNodeIdentity = (node) => definitionMatching(node, (target) =>
    target.type === 'CallExpression' && ['createTextNode', 'createComment'].includes(property(target.callee)) &&
    documentObject(target.callee.object));
  const recordPassiveUse = (child, site, owner) => {
    if (!passiveNodeUses.has(child)) passiveNodeUses.set(child, []);
    const uses = passiveNodeUses.get(child);
    if (uses.length <= MAX_TRACKED_PASSIVE_USES) uses.push({ ...site, owner });
  };
  // Ordinary elements can serve as reference children without contributing script coverage.
  const ordinaryElementIdentity = (node) => definitionMatching(node, (target) => {
    const tag = coverageElementTag(target);
    return tag && !trackedTag(tag);
  });
  const fragmentChildIdentity = (node, ancestors) => elementIdentity(node, undefined, ancestors) ??
    ordinaryElementIdentity(node) ?? passiveNodeIdentity(node);
  /** The block, or else the innermost sequence, in which an expression runs whatever the conditions around it are. */
  const alwaysRunsIn = (ancestors) => {
    let sequence;
    for (let index = ancestors.length - 2; index >= 0; index--) {
      const { type, operator, optional } = ancestors[index];
      if (type === 'Program' || type === 'BlockStatement') return ancestors[index];
      if (type === 'SequenceExpression') sequence ??= ancestors[index];
      // (el = document.createElement('script')).type = 'text/javascript', el.src = address
      else if (optional || (type === 'AssignmentExpression' && operator !== '=') || !UNCONDITIONAL.has(type)) break;
    }
    return sequence;
  };
  const recordElementCreation = (node, ancestors) => {
    const declaration = ancestors.at(-2);
    const declarationBlock = declaration?.type === 'VariableDeclarator' && declaration.init === node ? ancestors.at(-4) : undefined;
    const block = scriptCreationBlocks.get(node) ?? declarationBlock;
    if (['Program', 'BlockStatement'].includes(block?.type) && trackedTag(coverageElementTag(node))) {
      elementRecord(node).creationBlock = block;
    }
  };
  const recordElementProperty = (receiver, key, value, node, ancestors, operator = '=') => {
    if (key === 'sandbox') {
      const frame = elementIdentity(receiver, 'iframe', ancestors);
      if (frame) (elementRecord(frame).sandboxChanges ??= []).push({
        value: operator === '=' ? value : undefined, start: node.start, block: statementBlock(ancestors),
      });
      return;
    }
    if (key !== 'src' && key !== 'type' && key !== 'srcdoc' && key !== undefined) return;
    if (key === undefined) {
      markUncertainSource(receiver, 'iframe', ancestors);
      recordElementProperty(receiver, 'sandbox', undefined, node, ancestors);
    }
    const element = elementIdentity(receiver, key === 'srcdoc' ? 'iframe' : 'script', ancestors);
    if (!element) return;
    const record = elementRecord(element);
    if (key === undefined) record.sourceOrderUncertain = true;
    // A null AST value represents removal rather than an unreadable source expression.
    const change = { value, node, start: node.start, block: statementBlock(ancestors) };
    if (key === 'srcdoc') {
      const byName = node.type === 'CallExpression' && property(node.callee) === 'setAttribute';
      record.sources.push({ ...change, operator, byName });
    } else if (key === 'src') record.sources.push({ ...change, operator });
    else record.types.push({ ...change, byName: node.type === 'CallExpression' &&
      ['setAttribute', 'removeAttribute', 'toggleAttribute'].includes(property(node.callee)) });
  };
  const markUncertainSource = (receiver, tag, ancestors) => {
    const element = elementIdentity(receiver, tag, ancestors);
    if (element) elementRecord(element).sourceOrderUncertain = true;
  };
  const attributeRemoved = (value) => value === null || value === removeSourceByName;
  const inlineTextWrite = ({ node, key }) => {
    const value = node.operator === '=' ? evaluator.value(node.right) : UNKNOWN;
    return isPrimitive(value) ? (key === 'textContent' && value == null ? '' : String(value)) : undefined;
  };
  const assembleInlineText = (texts, element, connection) => {
    const latest = texts.at(-1);
    if (!latest.args) return inlineTextWrite(latest);

    const reset = texts.findLastIndex(({ args, key }) => !args || key === 'replaceChildren');
    const children = new Map();
    // A sentinel makes prepends and moves constant time even with many small pieces.
    const end = {};
    end.next = end.previous = end;
    const placementKnown = (identity, placedAt, until) => {
      const uses = passiveNodeUses.get(identity) ?? [];
      return uses.length <= MAX_TRACKED_PASSIVE_USES && !uses.some(({ owner, block, start }) =>
        owner !== element && (block !== connection.block || (start < until && (!owner || start >= placedAt))));
    };
    let length = 0;
    const remove = (piece) => {
      piece.previous.next = piece.next;
      piece.next.previous = piece.previous;
      children.delete(piece.identity);
      length -= piece.text?.length ?? 0;
    };
    for (const change of texts.slice(Math.max(0, reset))) {
      const { args, key } = change;
      const positional = key === 'insertBefore' || key === 'replaceChild';
      const singleNode = positional || key === 'appendChild';
      let reference;
      if (positional || key === 'removeChild') {
        if (!args?.[0] || (positional && !args[1])) return undefined;
        if (key !== 'insertBefore' || evaluator.value(args[1]) !== null) {
          reference = children.get(passiveNodeIdentity(args[positional ? 1 : 0]));
          if (!reference || !placementKnown(reference.identity, reference.start, change.start)) return undefined;
        }
        if (key === 'removeChild') {
          remove(reference);
          continue;
        }
      }
      const additions = new Map();
      let addedLength = 0;
      const count = singleNode ? 1 : args?.length ?? 1;
      for (let index = 0; index < count; index++) {
        const arg = args?.[index];
        const identity = passiveNodeIdentity(arg);
        if (singleNode && !identity) return undefined;
        let text;
        if (identity) {
          if (positional && identity === reference?.identity) continue;
          text = passiveNodeKind(identity) === 'comment' ? '' : evaluator.string(identity.arguments[0]);
          const existing = children.get(identity);
          if (existing) remove(existing);
          if (additions.has(identity)) {
            addedLength -= additions.get(identity).text?.length ?? 0;
            additions.delete(identity);
          }
        } else {
          text = args ? evaluator.string(arg) : inlineTextWrite(change);
          if (text === undefined) return undefined;
        }
        // An identified Text node may be removed even when its contents are unknown.
        addedLength += text?.length ?? 0;
        if (length + addedLength > remainingAssembledInlineChars) return undefined;
        const piece = { identity, text, start: change.start };
        additions.set(identity ?? piece, piece);
      }
      const before = reference ?? (key === 'prepend' ? end.next : end);
      for (const piece of additions.values()) {
        if (piece.identity) children.set(piece.identity, piece);
        piece.next = before;
        piece.previous = before.previous;
        before.previous.next = piece;
        before.previous = piece;
      }
      if (key === 'replaceChild' && additions.size) remove(reference);
      length += addedLength;
    }
    const parts = [];
    for (let piece = end.next; piece !== end; piece = piece.next) {
      if (piece.text === undefined || (piece.identity && !placementKnown(piece.identity, piece.start, connection.start))) return undefined;
      parts.push(piece.text);
    }
    remainingAssembledInlineChars -= length;
    return parts.join('');
  };
  const recordInlineScript = (element, record) => {
    if (!record.texts?.length || !record.creationBlock) return;
    const { creationBlock, insertions, sources, types, handoffs, sourceOrderUncertain, competingSourceName, competingTypeName } = record;
    const first = insertions.find(({ block }) => block === creationBlock);
    if (!first) return;
    const firstInsertion = first.start;
    const beforeInsertion = ({ block, start }) => block !== creationBlock || start < firstInsertion;
    const texts = record.texts.filter((change) => beforeInsertion(change) &&
      !(change.inCreationBlock && change.start >= first.end));
    if (!texts.length) return;
    const ordered = (changes) => changes.every(({ block }) => block === creationBlock);
    const earlierInsertion = insertions.some((site) => site !== first &&
      (site.start < first.start || (site.block !== creationBlock && !(site.inCreationBlock && site.start >= first.end))));
    const opaque = sourceOrderUncertain || earlierInsertion || handoffs.some(beforeInsertion);
    const typeChanges = types.filter(beforeInsertion);
    const typeKnown = !opaque && ordered(typeChanges) && !(competingTypeName && typeChanges.some(({ byName }) => byName));
    const lastType = typeChanges.at(-1);
    const type = !lastType || attributeRemoved(lastType.value) ? '' : evaluator.value(lastType.value);
    const typeText = isPrimitive(type) ? String(type).toLowerCase() : undefined;
    const mode = typeText === 'module' ? 'module' : 'script';
    // The module keyword matches exactly, while classic JavaScript MIME types allow surrounding whitespace.
    if (typeKnown && typeText !== undefined && mode === 'script' &&
        (!isJavaScriptType(typeText) || typeText.trim() === 'module')) return;

    const sourceChanges = sources.filter(beforeInsertion);
    const sourceKnown = !opaque && ordered(sourceChanges) && !competingSourceName;
    if (sourceKnown) {
      let present = false;
      for (const { value, operator } of sourceChanges) {
        if (attributeRemoved(value)) present = false;
        else if (operator !== '??=' && (operator !== '&&=' || present)) present = true;
      }
      if (present) return;
    }

    const { node, key } = texts.at(-1);
    const code = !opaque && ordered(texts) ? assembleInlineText(texts, element, first) : undefined;
    if (code !== undefined && !code.trim()) return;
    if (sourceKnown && typeKnown && typeText !== undefined && code !== undefined) {
      layers.push({ code, node, via: `script.${key}`, mode });
    } else unresolvedDOMInlineScripts = true;
  };
  const recordSvgAttribute = (node, method, ancestors) => {
    const namespaced = method.endsWith('NS');
    const setting = method.startsWith('set');
    const nameIndex = namespaced ? 1 : 0;
    if (node.arguments.length < nameIndex + (setting ? 2 : 1)) return;
    const key = evaluator.string(node.arguments[nameIndex]);
    if (key !== undefined && key !== 'href' && !/^[A-Za-z_][\w.-]*:href$/.test(key)) return;
    const rawNamespace = namespaced ? evaluator.value(node.arguments[0]) : null;
    const namespace = rawNamespace === '' ? null : rawNamespace ?? null;
    if (namespaced && !setting && key !== undefined && key !== 'href') return;
    if (namespaced && namespace === null && key !== undefined && key !== 'href') return;
    if (namespace === xlinkNamespace && /^(?:xml|xmlns):/.test(key)) return;
    const element = elementIdentity(node.callee.object, svgScriptTag, ancestors);
    if (!element) return;
    const record = elementRecord(element);
    if (key === undefined || !isPrimitive(namespace)) {
      record.sourceOrderUncertain = true;
      return;
    }
    if (namespace !== null && namespace !== xlinkNamespace) {
      // A foreign attribute can intercept a later write by qualified name.
      if (setting) record.competingSourceName = true;
      return;
    }
    record.sources.push({
      key, namespace, node, byName: !namespaced, value: setting ? node.arguments[nameIndex + 1] : null,
      start: node.start, block: statementBlock(ancestors),
    });
  };
  const effectiveSvgSources = (sources, firstInsertion, ordered) => {
    if (!ordered) {
      const xlinkNames = new Set(sources.filter(({ namespace, value }) => namespace === xlinkNamespace && value).map(({ key }) => key));
      return sources.filter(({ namespace, key }) => namespace === xlinkNamespace || key === 'href' || xlinkNames.has(key));
    }
    const local = new Map();
    let xlink;
    // A present href shadows XLink, including empty and unresolved values.
    const effectiveSource = () => (local.get('href') ?? xlink)?.source;
    const candidates = new Set();
    for (const source of sources) {
      const { key, namespace, byName, value, start } = source;
      if (start >= firstInsertion) candidates.add(effectiveSource());
      const ordinary = local.get(key);
      // Operations by qualified name select the first matching attribute regardless of namespace.
      if (namespace === xlinkNamespace || (byName && xlink?.key === key && (!ordinary || xlink.start < ordinary.start))) {
        xlink = value ? { key: xlink?.key ?? key, start: xlink?.start ?? start, source } : undefined;
      } else if (value) local.set(key, { start: ordinary?.start ?? start, source });
      else local.delete(key);
    }
    candidates.add(effectiveSource());
    return candidates;
  };
  const resolveCompoundSourceChanges = (changes, ordered) => {
    // The src getter returns an empty string when the attribute is absent. For a present
    // attribute it can resolve against a document base that the analyzer does not know.
    let hasSource = ordered ? false : undefined;
    const writes = [];
    for (const change of changes) {
      const { operator } = change;
      if (operator === '??=') continue; // The reflected getter returns a string.
      let { value } = change;
      let possible = false;
      if (operator === '||=' || operator === '&&=') {
        if (hasSource === (operator === '||=')) continue;
        possible = hasSource === undefined;
      } else if (operator !== '=' && (operator !== '+=' || hasSource !== false)) {
        value = undefined;
      }
      writes.push({ ...change, value, possible });
      if (ordered) {
        const staysNonempty = operator === '+=' && hasSource === true;
        if (value === null || value === removeSourceByName) hasSource = false;
        else if (staysNonempty || ((!possible || operator === '||=') && scriptSpecifier(value))) hasSource = true;
        else hasSource = undefined;
      }
    }
    return writes;
  };
  const iframeMarkup = (expression) => {
    const value = evaluator.value(expression);
    return isPrimitive(value) ? String(value) : undefined;
  };
  const iframeScriptsAllowed = (record, source, firstInsertion) => {
    const { sandboxChanges, creationBlock, handoffs } = record;
    if (!sandboxChanges?.length) return true;
    if (firstInsertion === undefined || source.block !== creationBlock || handoffs.length ||
      sandboxChanges.some(({ block }) => block !== creationBlock)) return undefined;
    const navigation = Math.max(source.start, firstInsertion);
    const sandbox = sandboxChanges.findLast(({ start }) => start < navigation);
    if (!sandbox || attributeRemoved(sandbox.value)) return true;
    const value = iframeMarkup(sandbox.value);
    return value === undefined ? undefined : allowsFrameScripts(value);
  };
  const resolveCompoundSrcdocChanges = (changes, ordered) => {
    // The getter returns the literal attribute text, or an empty string when absent.
    let current = ordered ? '' : undefined;
    const truthiness = (html) => html === undefined ? undefined : Boolean(html);
    let nonempty = truthiness(current);
    // Several known alternatives can lack a single current string without leaving unknown markup.
    let unknownMarkup = !ordered;
    const writes = [];
    for (const change of changes) {
      const { operator, value } = change;
      if (operator === '=') {
        if (ordered) {
          current = value === null || value === removeSourceByName ? '' : iframeMarkup(value);
          nonempty = truthiness(current);
          unknownMarkup = current === undefined;
        }
        writes.push(change);
        continue;
      }
      if (operator === '??=' || (operator !== '+=' && nonempty === (operator === '||='))) continue;
      const right = iframeMarkup(value);
      if (ordered && operator === '+=' && right === '') continue;
      const conditional = nonempty === undefined;
      let html = right;
      // An ordered &&= can only leave the old value in place when it is empty.
      let possible = conditional && (!ordered || operator === '||=');
      if (operator === '+=') {
        html = current !== undefined && right !== undefined &&
          current.length + right.length <= options.maxWrittenMarkupChars ? current + right : undefined;
        // Even if the complete document is unknown, a known prefix can contain script references.
        possible = html === undefined;
        if (ordered) nonempty = nonempty === true || Boolean(right) ? true : truthiness(html);
      } else if (ordered && (!conditional || truthiness(right) === (operator === '||='))) {
        nonempty = truthiness(right);
      }
      const unknownFallback = conditional && operator === '||=' && unknownMarkup;
      if (ordered) {
        current = nonempty === false ? '' : conditional && operator !== '+=' ? undefined : html;
        unknownMarkup = html === undefined || unknownFallback;
      }
      writes.push({ ...change, html, possible, unknownFallback });
    }
    return writes;
  };
  const staticCollectionIndex = (node) => {
    const key = evaluator.value(node);
    return (typeof key === 'number' || typeof key === 'string') && /^(?:0|[1-9]\d*)$/.test(key);
  };
  const htmlFragmentLookup = (method, value) => {
    const selector = value?.trim();
    if (!selector) return false;
    if (method === 'getElementById' || method === 'getElementsByClassName') return true;
    if (method === 'getElementsByTagName') return HTML_FRAGMENT_CONTAINERS.has(selector.toLowerCase());
    // The parser context for a complex selector may be a template, text element, or foreign element.
    const simple = /^(?:([a-z][\w-]*))?(?:[.#][\w-]+)*$/i.exec(selector);
    return Boolean(simple && (!simple[1] || HTML_FRAGMENT_CONTAINERS.has(simple[1].toLowerCase())));
  };
  const relativeElement = (steps, rootDistance) => {
    if (rootDistance === undefined) return 'element';
    for (let index = steps.length - 1; index >= 0; index--) {
      const step = steps[index];
      if (step === 'descendant') return 'element';
      if (step === 'child') rootDistance++;
      else if (rootDistance === 0) return null; // The root has no element parent or sibling.
      else if (step === 'parentElement') rootDistance--;
    }
    return rootDistance === 0 ? 'root' : 'element';
  };
  // null means a proven absent element; undefined leaves the call as a possible handoff.
  const insertionElement = (node, fragment = false) => {
    const steps = [];
    let collectionAccess;
    // Spend the same depth budget on both lexical aliases and DOM lookup steps.
    for (let depth = 0; node && depth < 16; depth++) {
      if (node.type === 'ChainExpression' || node.type === 'Identifier') {
        node = node.type === 'ChainExpression' ? node.expression : evaluator.definitionAt(node);
        continue;
      }
      if (node.type === 'MemberExpression') {
        const key = property(node);
        if (collectionAccess) {
          if (key === 'scripts' && documentObject(node.object)) return fragment ? undefined : relativeElement(steps);
          if (key !== 'children') return undefined;
          steps.push('child');
          collectionAccess = undefined;
        } else {
          if (['head', 'body', 'documentElement', 'currentScript'].includes(key) && documentObject(node.object)) {
            if (fragment && key === 'currentScript') return undefined;
            const rootDistance = key === 'documentElement' ? 0 : key === 'currentScript' ? undefined : 1;
            return relativeElement(steps, rootDistance);
          }
          if (node.computed && staticCollectionIndex(node.property)) {
            collectionAccess = 'item';
          } else if (key === 'firstElementChild' || key === 'lastElementChild') {
            steps.push('child');
          } else if ((!fragment && ['nextElementSibling', 'previousElementSibling', 'parentElement'].includes(key)) ||
                     (fragment && key === 'parentElement' && !steps.length)) {
            steps.push(key);
          } else return undefined;
        }
        node = node.object;
        continue;
      }
      if (node.type !== 'CallExpression' || !node.arguments.length) return undefined;
      const method = property(node.callee);
      const receiver = node.callee.object;
      if (!collectionAccess && (method === 'item' || method === 'namedItem')) {
        const key = node.arguments[0];
        if (!(method === 'item' ? staticCollectionIndex(key) : evaluator.string(key))) return undefined;
        node = receiver;
        collectionAccess = method;
        continue;
      }
      const onDocument = documentObject(receiver);
      const lookup = collectionAccess
        ? method === 'getElementsByTagName' || method === 'getElementsByClassName' ||
          (method === 'querySelectorAll' && collectionAccess === 'item')
        : method === 'querySelector' || (onDocument && method === 'getElementById');
      if (!lookup) return undefined;
      const query = method === 'querySelector' || method === 'querySelectorAll';
      const selector = fragment || query || method === 'getElementsByTagName' ? evaluator.string(node.arguments[0]) : undefined;
      const tag = method === 'getElementsByTagName' ? selector?.toLowerCase() :
        query ? /^(html|head|body)(?:[.#][\w-]+)*$/i.exec(selector?.trim())?.[1].toLowerCase() : undefined;
      if (tag === 'html') return onDocument ? relativeElement(steps, 0) : undefined;
      if (fragment && !htmlFragmentLookup(method, selector)) return undefined;
      if (onDocument && (tag === 'head' || tag === 'body')) return relativeElement(steps, 1);
      if (onDocument) return relativeElement(steps);
      steps.push('descendant');
      node = receiver;
      collectionAccess = undefined;
    }
    return undefined;
  };
  const insertionTarget = (node) => {
    const element = insertionElement(node);
    if (element !== undefined) return element;
    return definitionMatching(node, (target) => documentObject(target) ||
      (property(target) === 'parentNode' && insertionElement(target.object)));
  };
  const expandLiteralSpreads = (args, resolveArray = (spread) => spread.argument) => {
    if (!args.some((argument) => argument?.type === 'SpreadElement')) return args;
    const expanded = [];
    let remaining = 256;
    const append = (items, depth) => {
      for (const item of items) {
        const array = item?.type === 'SpreadElement' ? resolveArray(item) : undefined;
        if (array?.type === 'ArrayExpression' && depth < 8 && array.elements.length < remaining) {
          remaining -= array.elements.length + 1;
          append(array.elements, depth + 1);
        } else {
          // Keep holes as positional placeholders and unresolved spreads as unknown-length arguments.
          expanded.push(item);
        }
      }
    };
    append(args, 0);
    return expanded;
  };
  const hasUnknownSpread = (args, count) => args.slice(0, count).some((arg) => arg?.type === 'SpreadElement');
  const insertionArguments = (node, method, args) => {
    const receiver = node.callee.object;
    if (method === 'insertAdjacentElement') {
      const element = insertionElement(receiver);
      if (element === null) return [];
      if (!element) return undefined;
      if (hasUnknownSpread(args, 2)) return undefined;
      if (args.length < 2) return [];
      const position = evaluator.string(args[0])?.toLowerCase();
      if (position === undefined) return undefined;
      if (position === 'afterbegin' || position === 'beforeend') return args.slice(1, 2);
      if ((position === 'beforebegin' || position === 'afterend') && element !== 'root') {
        return args.slice(1, 2);
      }
      return [];
    }
    if (['before', 'after', 'replaceWith'].includes(method)) {
      const element = insertionElement(receiver);
      if (element === null || (element === 'root' && method !== 'replaceWith')) return [];
      if (!element) return undefined;
      return args;
    }
    const variadic = ['append', 'prepend', 'replaceChildren'].includes(method);
    if (variadic || ['appendChild', 'insertBefore', 'replaceChild'].includes(method)) {
      const target = insertionTarget(receiver);
      if (target === null) return [];
      if (!target) return undefined;
      if (variadic) return args;
      const required = method === 'appendChild' ? 1 : 2;
      if (hasUnknownSpread(args, 1)) return undefined;
      if (args.length < required) return [];
      if (required === 2) {
        const reference = args[1] === null ? undefined : evaluator.value(args[1]);
        if (isPrimitive(reference) && (method === 'replaceChild' || (reference !== null && reference !== undefined))) return [];
      }
      return args.slice(0, 1);
    }
    return undefined;
  };
  const detachFragmentChild = (element) => {
    fragmentByChild.get(element)?.children.delete(element);
    fragmentByChild.delete(element);
  };
  const clearFragment = (fragment, site, event) => {
    for (const element of fragment.children) {
      fragmentByChild.delete(element);
      if (event) domElements.get(element)?.[event].push(site);
    }
    fragment.children.clear();
  };
  const escapeFragment = (fragment, site) => {
    fragment.escaped = true;
    if (site.block !== fragment.block) fragment.uncertainOrder = true;
    clearFragment(fragment, site, 'handoffs');
  };
  const recordOpaqueChildUse = (expression, node, ancestors) => {
    const site = { start: node.start, block: statementBlock(ancestors) };
    const passive = passiveNodeIdentity(expression);
    if (passive) {
      recordPassiveUse(passive, site);
      detachFragmentChild(passive);
    }
    const fragment = fragmentIdentity(expression);
    if (fragment) escapeFragment(fragment, site);
  };
  const recordFragmentTextWrite = (target, key, node, ancestors) => {
    if (target.type !== 'MemberExpression' || (key !== 'textContent' && key !== undefined)) return;
    const fragment = fragmentIdentity(target.object);
    if (!fragment) return;
    const block = statementBlock(ancestors);
    if (key === 'textContent' && node.operator === '=' && block === fragment.block) clearFragment(fragment);
    else escapeFragment(fragment, { start: node.start, block });
  };
  const recordFragmentMutation = (fragment, method, args, site, ancestors) => {
    if (fragment.escaped || site.block !== fragment.block) return false;
    if (method === 'removeChild') {
      const element = fragmentChildIdentity(args[0], ancestors);
      if (element && fragmentByChild.get(element) === fragment) {
        detachFragmentChild(element);
        return true;
      }
      return false;
    }
    const positional = method === 'insertBefore' || method === 'replaceChild';
    if (!positional && !['append', 'prepend', 'appendChild', 'replaceChildren'].includes(method)) return false;
    let reference;
    if (positional) {
      if (hasUnknownSpread(args, 2) || !args[0] || !args[1]) return false;
      if (method !== 'insertBefore' || evaluator.value(args[1]) !== null) {
        reference = fragmentChildIdentity(args[1], ancestors);
        if (!reference || fragmentByChild.get(reference) !== fragment) return false;
        const structuralBlocks = domElements.get(reference)?.fragmentStructuralBlocks;
        if (structuralBlocks && [...structuralBlocks].some((block) => block !== site.block)) return false;
      }
    }
    const singleNode = positional || method === 'appendChild';
    const children = [];
    for (const argument of singleNode ? args.slice(0, 1) : args) {
      const element = fragmentChildIdentity(argument, ancestors);
      if (element && (!trackedTag(coverageElementTag(element)) || domElements.get(element)?.creationBlock === site.block)) {
        children.push(element);
      } else if (singleNode || (argument && !isPrimitive(evaluator.value(argument)))) return false;
    }
    if (method === 'replaceChildren') clearFragment(fragment);
    if (method === 'replaceChild') detachFragmentChild(reference);
    for (const child of children) {
      detachFragmentChild(child);
      fragment.children.add(child);
      fragmentByChild.set(child, fragment);
      if (passiveNodeIdentity(child)) recordPassiveUse(child, site, fragment);
    }
    return true;
  };
  const recordElementArguments = (node, method, args, ancestors, inlineTextElement) => {
    const receiver = node.callee.object;
    const site = { start: node.start, end: node.end, block: statementBlock(ancestors) };
    const passiveReceiver = passiveNodeIdentity(receiver);
    if (passiveReceiver && ['remove', 'before', 'after', 'replaceWith', 'appendData', 'deleteData', 'insertData', 'replaceData', 'splitText'].includes(method)) {
      recordPassiveUse(passiveReceiver, site);
    }
    const fragmentReceiver = fragmentIdentity(receiver);
    if (fragmentReceiver) {
      if (recordFragmentMutation(fragmentReceiver, method, args, site, ancestors)) return;
      escapeFragment(fragmentReceiver, site);
    }
    if (domFragments.size && ['remove', 'before', 'after', 'replaceWith'].includes(method)) {
      const element = fragmentChildIdentity(receiver, ancestors);
      const parent = element && fragmentByChild.get(element);
      if (element) (elementRecord(element).fragmentStructuralBlocks ??= new Set()).add(site.block);
      if (parent && (!trackedTag(coverageElementTag(element)) || (method === 'remove' && site.block === parent.block))) {
        detachFragmentChild(element);
      } else if (parent) escapeFragment(parent, site);
    }
    // An empty list is a known call that cannot insert a script. Unknown calls may hand it off.
    const inserted = insertionArguments(node, method, args);
    const childArgs = inlineTextElement
      ? args.slice(0, method === 'removeChild' ? 0 : ['append', 'prepend', 'replaceChildren'].includes(method) ? args.length : 1)
      : inserted ?? args;
    let dynamicSpread;
    for (const argument of childArgs) {
      if (!argument) continue;
      const passive = passiveNodeIdentity(argument);
      if (passive) {
        recordPassiveUse(passive, site, inlineTextElement ?? (inserted ? receiver : undefined));
        detachFragmentChild(passive);
        continue;
      }
      if (!inserted && argument.type !== 'Identifier') continue;
      const fragment = fragmentIdentity(argument);
      if (fragment) {
        if (method === 'insertAdjacentElement' && inserted) continue;
        const target = inserted && insertionElement(receiver);
        dynamicSpread ??= args.some((arg) => arg?.type === 'SpreadElement');
        if (target && !(target === 'root' && method === 'replaceWith') &&
            site.block === fragment.block && !fragment.escaped && !dynamicSpread) {
          // Inserting a fragment moves its children to the destination and leaves it empty.
          clearFragment(fragment, { ...site, inCreationBlock: true, fragment }, 'insertions');
        } else escapeFragment(fragment, site);
        continue;
      }
      const element = elementIdentity(argument, undefined, ancestors);
      const child = element ?? (domFragments.size ? ordinaryElementIdentity(argument) : undefined);
      const parent = child && fragmentByChild.get(child);
      // Losing track of an ordinary reference does not change the known script children.
      if (parent && (!element || (inserted && site.block === parent.block))) detachFragmentChild(child);
      else if (parent) escapeFragment(parent, site);
      if (element) {
        const record = elementRecord(element);
        const elementSite = { ...site };
        if (inserted && record.creationBlock) {
          const creationIndex = ancestors.lastIndexOf(record.creationBlock);
          elementSite.inCreationBlock = creationIndex >= 0 && !ancestors.slice(creationIndex + 1).some(isFunction);
        }
        (inserted ? record.insertions : record.handoffs).push(elementSite);
      }
    }
  };
  const nativeCallee = (node) => name(node) ?? undefined;
  const sinkName = (callee) => {
    const direct = nativeCallee(callee);
    const resolved = evaluator.nativeName(callee);
    if (resolved) return resolved;
    const sinks = ['eval', 'Function', 'setTimeout', 'setInterval'];
    if (sinks.includes(direct)) return direct;
    // const { eval: run } = window
    return direct && bindingKey.isBound(callee) ? sinks.find((sink) => evaluator.isBrowserGlobal(callee, sink)) : undefined;
  };

  // A string operand makes the whole + chain a string even when the other side is unknown.
  function stringExpression(node) {
    if (node?.type === 'TemplateLiteral' || evaluator.string(node) !== undefined) return true;
    return node?.type === 'BinaryExpression' && node.operator === '+' &&
      (stringExpression(node.left) || stringExpression(node.right));
  }

  const literalArrayEval = decodeLiteralArrayEval(ast, evaluator);

  /** Which execution sink a call is, with the code it runs when that code is readable. */
  function sinkOf(node) {
    if (node?.type !== 'CallExpression' && node?.type !== 'NewExpression') return undefined;
    const target = sinkName(node.callee);
    if (target === 'eval' && node.type === 'CallExpression') {
      const literalArrayCode = literalArrayEval?.node === node ? literalArrayEval.code : undefined;
      return { via: 'eval', code: evaluator.string(node.arguments[0]) ?? literalArrayCode };
    }
    if (target === 'Function') return { via: 'Function', code: node.arguments.length ? evaluator.string(node.arguments.at(-1)) : undefined };
    if ((target === 'setTimeout' || target === 'setInterval') && node.type === 'CallExpression') {
      const code = node.arguments[0];
      if (stringExpression(code)) return { via: target, code: evaluator.string(code) };
    }
    return undefined;
  }

  const sinkCache = new WeakMap(); // one handler is often registered at many sites
  function directSink(callback) {
    if (!isFunction(callback)) return false;
    if (!sinkCache.has(callback)) sinkCache.set(callback, walkForSink(callback));
    return sinkCache.get(callback);
  }
  // A sink in the callback, or in a function of the script it hands something to by name:
  // onmessage = (e) => run(e.data). In such a function only a sink whose code is not a constant counts,
  // so a helper that runs Function('return this')() does not make every handler that calls it a backdoor.
  function walkForSink(callback, depth = 0, seen = new Set([callback])) {
    let hit = false;
    const visit = (node) => {
      if (!node || hit) return;
      if (node !== callback && isFunction(node)) return;
      const sink = sinkOf(node);
      if (sink && (depth === 0 || sink.code === undefined)) hit = true;
      if (!hit && depth < 3 && node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.arguments.length &&
          !evaluator.isAccessor(node.callee)) {
        const called = evaluator.functionNode(node.callee);
        if (called && !seen.has(called)) { seen.add(called); hit = walkForSink(called, depth + 1, seen); }
      }
      for (const [key, value] of Object.entries(node)) {
        if (key === 'loc' || key === 'range' || key === 'start' || key === 'end') continue;
        if (Array.isArray(value)) value.forEach((child) => child?.type && visit(child));
        else if (value?.type) visit(value);
      }
    };
    visit(callback.body);
    return hit;
  }
  const handler = (node) => (isFunction(node) ? node : evaluator.functionNode(node));

  const isScope = (node) => ['Program', 'BlockStatement', 'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node.type);
  const isExecutionScope = (node) => ['Program', 'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node.type);
  const bind = (scope, identifier, value) => {
    if (!name(identifier)) return;
    if (!bindings.has(scope)) bindings.set(scope, new Map());
    bindings.get(scope).set(identifier.name, { value, identifier });
  };
  const scopeOf = (ancestors, blockScoped) => [...ancestors].reverse().find((node) =>
    (blockScoped ? isScope(node) : isExecutionScope(node)));
  const resolveBinding = (identifier, ancestors) => {
    for (const scope of [...ancestors].reverse().filter(isScope)) {
      const values = bindings.get(scope);
      if (values?.has(identifier)) return { scope, binding: values.get(identifier) };
    }
    return undefined;
  };
  const boundAs = (kind) => (node, ancestors) => {
    const identifier = name(node);
    if (!identifier) return false;
    const resolved = resolveBinding(identifier, ancestors);
    if (!resolved?.binding.value?.[kind]) return false;
    if ((kind === 'document' || kind === 'websocket') && bindingKey(node) !== bindingKey(resolved.binding.identifier)) return false;
    const changes = firstReassignment.get(resolved.scope)?.get(identifier);
    return !ancestors.filter(isExecutionScope).some((scope) => (changes?.get(scope) ?? Infinity) < node.start);
  };
  const assignmentsTo = new Map();
  const assignmentsByScope = new Map();
  const functionBindings = new Set();
  const lateScriptDeclarations = new Map();
  const lateScriptAssignments = new Map();
  let aliasesDocument = false;
  // (function (d) { ... })(document): the parameter is the document inside the function.
  const bindParameters = (node, _state, ancestors) => {
    const call = ancestors.at(-2);
    const immediate = call?.type === 'CallExpression' && call.callee === node;
    const direct = immediate && !call.optional && !node.async && !node.generator && !iifesUsingArguments.has(node) &&
      call.arguments.every((argument) => argument.type !== 'SpreadElement');
    node.params.forEach((param, index) => {
      const argument = immediate ? call.arguments[index] : undefined;
      const isDocument = param.type === 'Identifier' && !functionBindings.has(bindingKey(param)) && documentObject(argument);
      const text = argument ? evaluator.string(argument) : undefined;
      if (isDocument) aliasesDocument = true;
      bind(node, param, isDocument || text !== undefined ? { document: isDocument, text } : false);
      if (direct && argument && param.type === 'Identifier' && evaluator.bindingDefinitionCount(param) === 1) {
        directIifeBindings.set(bindingKey(param), argument);
        if (argument.type === 'CallExpression' && node.body.type === 'BlockStatement') {
          scriptCreationBlocks.set(argument, node.body);
        }
      }
    });
  };
  const boundSocket = boundAs('websocket');
  const boundScript = boundAs('script');
  const boundDocument = boundAs('document');
  /** The text a parameter was given by the call that runs its function on the spot, if it still holds it. */
  const boundText = (node, ancestors) => (boundAs('text')(node, ancestors) ? resolveBinding(name(node), ancestors).binding.value.text : undefined);
  // element = document.createElement('script') with no declaration: a parameter or a global reused as
  // the variable. The name holds a script element when the last value assigned to it before this
  // point, in the same scope, is one.
  const assignedScript = (node, ancestors) => {
    const identifier = name(node);
    if (!identifier || !assignmentsTo.has(identifier)) return undefined;
    // Grouped by scope and in order of position, so that a name reused thousands of times stays cheap.
    if (!assignmentsByScope.has(identifier)) {
      const byScope = new Map();
      for (const assignment of assignmentsTo.get(identifier) ?? []) {
        const scope = resolveBinding(identifier, assignment.ancestors)?.scope;
        if (!byScope.has(scope)) byScope.set(scope, []);
        byScope.get(scope).push(assignment);
      }
      for (const list of byScope.values()) list.sort((a, b) => a.start - b.start);
      assignmentsByScope.set(identifier, byScope);
    }
    const list = assignmentsByScope.get(identifier).get(resolveBinding(identifier, ancestors)?.scope) ?? [];
    let low = 0;
    let high = list.length; // how many of them start before this point
    while (low < high) { const middle = (low + high) >> 1; if (list[middle].start < node.start) low = middle + 1; else high = middle; }
    return low > 0 && scriptCreation(list[low - 1].right, list[low - 1].ancestors) ? list[low - 1] : undefined;
  };
  const patternWrites = new Set(); // bindings written by ({ element } = object), which assignments do not list
  /** The same, when no condition stands between the assignment and this use. */
  const certainlyAssignedScript = (node, ancestors) => {
    const assignment = assignedScript(node, ancestors);
    return assignment?.within && ancestors.includes(assignment.within) && !patternWrites.has(bindingKey(node)) ? assignment.right : undefined;
  };
  const websocketReceiver = (node, ancestors) => isNewBrowser(node, 'WebSocket') || boundSocket(node, ancestors);
  const scriptReceiver = (node, ancestors) => scriptCreation(node, ancestors) || boundScript(node, ancestors) || assignedScript(node, ancestors);

  const blobUrl = (node, depth = 0) => {
    if (!node || depth > 3) return false;
    const folded = evaluator.string(node);
    if (folded !== undefined) return /^(blob:|data:(text|application)\/(javascript|ecmascript))/i.test(folded.trim());
    if (node.type === 'CallExpression' && property(node.callee) === 'createObjectURL') return true;
    if (node.type === 'Identifier') return blobUrl(evaluator.definitionOf(node), depth + 1);
    return false;
  };
  const markup = (node) => MARKUP_THAT_RUNS.test(stringPieces(node).join(''));
  const recordMarkupScripts = (parts, length, mode, node, via, scriptsAllowed = true) => {
    const result = options.generatedMarkup?.(parts, length, mode);
    if (!result) return;
    for (const { specifier, via: attribute, start, end, approximate, site } of result.externalScriptReferences ?? []) {
      const markupSite = { via: attribute, start, end, ...(approximate && { approximate }), ...(site && { path: site }) };
      externalScriptReferences.push({ specifier, via, node, markupSite });
    }
    if (scriptsAllowed) {
      for (const script of result.scripts) layers.push({ ...script, node, via });
    } else if (scriptsAllowed === null && result.scripts.length) {
      options.generatedMarkup(undefined, 0, mode);
    }
  };
  const recordFragmentScripts = (expression, node, via) => {
    const value = evaluator.value(expression);
    if (!isPrimitive(value)) options.generatedMarkup?.(undefined, 0, 'fragment');
    else if (typeof value === 'string' && value) recordMarkupScripts([value], value.length, 'fragment', node, via);
  };
  const recordWrittenScripts = (method, args, node) => {
    if (!args.length || !options.generatedMarkup) return;
    const parts = [];
    let length = 0;
    for (const argument of args) {
      // A hole in a spread array contributes undefined. A literal null is an AST node.
      const value = argument === null ? undefined : evaluator.value(argument);
      if (!isPrimitive(value)) {
        unresolvedDocumentWrite = true;
        return;
      }
      const part = String(value);
      parts.push(part);
      length += part.length;
    }
    if (method === 'writeln') {
      parts.push('\n');
      length++;
    }
    recordMarkupScripts(parts, length, 'written', node, `document.${method}`);
  };

  // Whether an expression looks at where the visitor came from: document.referrer itself, a variable
  // set from it, or a parameter named for it.
  const readsReferrer = (node, depth = 0, follows = 0) => {
    if (!node || typeof node.type !== 'string' || isFunction(node) || depth > 24) return false;
    if (node.type === 'MemberExpression' && property(node) === 'referrer') return true;
    if (node.type === 'Identifier') {
      if (/^_*refer+er\w{0,3}$/i.test(node.name)) return true;
      const definition = follows < 2 ? evaluator.definitionOf(node) : undefined;
      return Boolean(definition) && definition !== node && readsReferrer(definition, depth + 1, follows + 1);
    }
    return Object.entries(node).some(([key, child]) => key !== 'type' && key !== 'loc' &&
      (Array.isArray(child) ? child.some((item) => readsReferrer(item, depth + 1, follows)) : readsReferrer(child, depth + 1, follows)));
  };
  /** Reports an action that only happens on a branch chosen by the visitor's referrer. */
  const targeted = (node, ancestors) => {
    for (let index = ancestors.length - 2; index >= 0; index--) {
      const outer = ancestors[index];
      const inner = ancestors[index + 1];
      const test = (outer.type === 'IfStatement' || outer.type === 'ConditionalExpression') && inner !== outer.test ? outer.test
        : outer.type === 'LogicalExpression' && inner === outer.right ? outer.left : undefined;
      if (test && readsReferrer(test)) { add('visitor-targeting', node); return; }
    }
  };
  // A fixed remote address that is not written in the source as given: it took decoding to see it.
  const hiddenAddress = (node) => node?.type === 'Literal' && typeof node.value === 'string' &&
    /^(?:https?:)?\/\/[^/\s]/i.test(node.value) && Boolean(options.concealed?.(node.value));
  /** script.src = address, or script.setAttribute('src', address). */
  const scriptAddress = (receiver, address, node, ancestors) => {
    if (!scriptReceiver(receiver, ancestors)) return;
    if (address.type !== 'Literal') add(blobUrl(address) ? 'blob-code-execution' : 'script-injection', node);
    // A fixed address is how ordinary loaders are written, unless it took decoding to see it.
    else if (hiddenAddress(address)) add('hidden-script-source', node);
  };
  const fingerprint = (key, node) => { if (!fingerprints.has(key)) fingerprints.set(key, node); };

  ancestor(ast, {
    Identifier(node, _state, ancestors) {
      if (node.name !== 'arguments') return;
      // In classic scripts, the arguments object can alias a function's parameters.
      const fn = ancestors.findLast((parent) => isFunction(parent) && parent.type !== 'ArrowFunctionExpression');
      if (fn) iifesUsingArguments.add(fn);
    },
    VariableDeclarator(node, _state, ancestors) {
      const declaration = ancestors.at(-2);
      const chain = ancestors.slice(0, -1);
      // Whether it is a script element is asked later: the names in scope are not all bound yet.
      const isDocument = Boolean(node.init) && documentObject(node.init);
      if (isDocument) aliasesDocument = true;
      bind(scopeOf(ancestors.slice(0, -2), declaration.kind !== 'var'), node.id,
        { websocket: isNewBrowser(node.init, 'WebSocket'), document: isDocument, get script() { return scriptCreation(node.init, chain); } });
      const block = ancestors.at(-3);
      if (node.init?.type === 'CallExpression' && property(node.init.callee) === 'createDocumentFragment' &&
          ['Program', 'BlockStatement'].includes(block?.type)) fragmentDeclarations.set(node.init, block);
      if (!node.init && node.id.type === 'Identifier' && ['Program', 'BlockStatement'].includes(block?.type)) {
        lateScriptDeclarations.set(bindingKey(node.id), { block, end: node.end });
      }
    },
    AssignmentExpression(node, _state, ancestors) {
      markURLWrite(node.left);
      if (node.left.type.endsWith('Pattern')) for (const written of patternIdentifiers(node.left)) patternWrites.add(bindingKey(written));
      if (!name(node.left)) return;
      const assignment = { identifier: node.left.name, start: node.start, right: node.right, ancestors: ancestors.slice(0, -1), within: alwaysRunsIn(ancestors) };
      assignments.push(assignment);
      if (!assignmentsTo.has(assignment.identifier)) assignmentsTo.set(assignment.identifier, []);
      assignmentsTo.get(assignment.identifier).push(assignment);
      const block = statementBlock(ancestors);
      if (block && node.operator === '=' && node.right.type === 'CallExpression' && isElementCreationMethod(property(node.right.callee)) &&
          evaluator.bindingDefinitionCount(node.left) === 2) {
        lateScriptAssignments.set(bindingKey(node.left), { node, block });
      }
    },
    UpdateExpression(node) { markURLWrite(node.argument); },
    UnaryExpression(node) { if (node.operator === 'delete') markURLWrite(node.argument); },
    CallExpression(node) {
      const callee = node.callee;
      if (['append', 'delete', 'set', 'sort'].includes(property(callee))) {
        const params = definitionMatching(callee.object, (target) => property(target) === 'searchParams');
        if (params) markURLWrite(params);
      }
    },
    FunctionDeclaration(node) {
      if (node.id) functionBindings.add(bindingKey(node.id));
      for (const param of node.params) bind(node, param, false);
    },
    FunctionExpression: bindParameters,
    ArrowFunctionExpression: bindParameters,
  });

  for (const assignment of assignments) {
    const resolved = resolveBinding(assignment.identifier, assignment.ancestors);
    if (!resolved || assignment.start <= resolved.binding.identifier.start) continue;
    if (!firstReassignment.has(resolved.scope)) firstReassignment.set(resolved.scope, new Map());
    const byName = firstReassignment.get(resolved.scope);
    if (!byName.has(assignment.identifier)) byName.set(assignment.identifier, new Map());
    const byExecutionScope = byName.get(assignment.identifier);
    const executionScope = scopeOf(assignment.ancestors, false);
    byExecutionScope.set(executionScope, Math.min(byExecutionScope.get(executionScope) ?? Infinity, assignment.start));
  }
  for (const [key, { node, block }] of lateScriptAssignments) {
    const declaration = lateScriptDeclarations.get(key);
    if (declaration?.block === block && declaration.end < node.start) scriptCreationBlocks.set(node.right, block);
    else lateScriptAssignments.delete(key);
  }
  if (aliasesDocument || lateScriptAssignments.size) {
    ancestor(ast, {
      Identifier(node, _state, ancestors) {
        if (aliasesDocument && boundDocument(node, ancestors)) documentAliases.add(node);
        const assignment = lateScriptAssignments.get(bindingKey(node));
        if (!assignment) return;
        if (scopeOf(ancestors, true) !== assignment.block) {
          // A use outside the tracked block may mutate or insert the element.
          elementRecord(assignment.node.right).handoffs.push({ start: node.start });
        } else if (node.start >= assignment.node.end) lateScriptUses.set(node, assignment.node.right);
      },
    });
  }
  // Register fragments before reading operations, including uses in earlier function declarations.
  for (const [creation, block] of fragmentDeclarations) {
    if (documentObject(creation.callee.object)) domFragments.set(creation, { block, children: new Set(), escaped: false });
  }

  const recordSink = (node) => {
    const sink = sinkOf(node);
    if (!sink) return;
    add('dynamic-code-execution', node);
    // eval ignores non-strings. Function coerces its body to text.
    if (sink.code === undefined && node.arguments.length &&
        (sink.via !== 'eval' || evaluator.value(node.arguments[0]) === UNKNOWN)) {
      stats.unresolvedCode = true;
      stats.unreadDynamicCode = true;
    }
    if (sink.code !== undefined && sink.code.trim()) layers.push({ via: sink.via, code: sink.code, node });
    if (sink.code !== undefined && /\bdebugger\b/.test(sink.code)) add('anti-debugging', node);
  };

  ancestor(ast, {
    Identifier(node) {
      stats.identifiers.add(node.name);
      if (/^_0x[0-9a-f]{2,}$/i.test(node.name)) stats.hexIdentifiers.add(node.name);
      if (MINER.test(node.name)) add('crypto-mining', node);
    },
    VariableDeclarator(node, _state, ancestors) {
      const fragment = fragmentIdentity(node.init);
      if (fragment && (node.id.type !== 'Identifier' || evaluator.bindingDefinitionCount(node.id) !== 1)) {
        escapeFragment(fragment, { start: node.start, block: statementBlock(ancestors) });
      }
    },
    Property(node, _state, ancestors) {
      recordOpaqueChildUse(node.value, node, ancestors);
    },
    ArrayExpression(node, _state, ancestors) {
      // Only nested literal spreads that flow straight into a call are handled by argument expansion.
      for (let index = ancestors.length - 2; ancestors[index]?.type === 'SpreadElement'; index -= 2) {
        const consumer = ancestors[index - 1]?.type;
        if (consumer === 'CallExpression' || consumer === 'NewExpression') return;
        if (consumer !== 'ArrayExpression') break;
      }
      for (const item of node.elements) recordOpaqueChildUse(item, node, ancestors);
    },
    ReturnStatement(node, _state, ancestors) {
      recordOpaqueChildUse(node.argument, node, ancestors);
    },
    NewExpression(node, _state, ancestors) {
      if (isNewBrowser(node, 'WebSocket')) add('websocket', node);
      if (isNew(node, 'RTCPeerConnection')) add('webrtc', node);
      recordSink(node);
      const args = expandLiteralSpreads(node.arguments);
      recordElementArguments(node, undefined, args, ancestors);
      const browserWorker = evaluator.isWorkerConstructor(node.callee);
      if (browserWorker) {
        const via = evaluator.isBrowserGlobal(node.callee, 'SharedWorker') ? 'SharedWorker' : 'Worker';
        recordWorkerScript(args, node, via);
      }
      const source = (browserWorker ? args : node.arguments)[0];
      if ((browserWorker || isNew(node, 'Worker') || isNew(node, 'SharedWorker')) && blobUrl(source)) add('blob-code-execution', node);
      if (isNew(node, 'AudioContext') || isNew(node, 'OfflineAudioContext')) fingerprint('audio', node);
    },
    ImportExpression(node) {
      const target = recordExternalScript(node.source, node, 'import()');
      if (target === undefined) unresolvedDynamicImports = true;
      if (blobUrl(node.source)) add('blob-code-execution', node);
      else if (target !== undefined && /^(https?:)?\/\//i.test(target.trim())) add('remote-import', node);
    },
    DebuggerStatement(node, _state, ancestors) {
      const repeated = ancestors.some((parent, index) => ['WhileStatement', 'DoWhileStatement', 'ForStatement'].includes(parent.type) ||
        (isFunction(parent) && ['setInterval', 'setTimeout'].includes(sinkName(ancestors[index - 1]?.callee ?? {})) && ancestors[index - 1].arguments?.[0] === parent));
      if (repeated) add('anti-debugging', node);
    },
    ObjectExpression(node) {
      // { QkZoN: function (a, b, c) { return a(b, c); }, aBTEN: function (a, b) { return a + b; } }
      // Control-flow flattening routes every call and operator through a table like this one, as
      // table.QkZoN(fetch, url, options). The call that really happens is an argument, which the
      // rules do not follow, so the table's presence is counted and lowers the verdict's confidence.
      const proxies = node.properties.filter((entry) => {
        const key = entry.key?.type === 'Literal' ? entry.key.value : name(entry.key);
        const fn = entry.value;
        if (typeof key !== 'string' || !/^[A-Za-z]{5}$/.test(key) || !isFunction(fn) || fn.body.type !== 'BlockStatement' || !fn.body.body.length) return false;
        // The return may follow the encoder's own lookup wrappers, which are function declarations.
        const last = fn.body.body[fn.body.body.length - 1];
        const returned = last.type === 'ReturnStatement' && fn.body.body.slice(0, -1).every((statement) => statement.type === 'FunctionDeclaration') ? last.argument : undefined;
        const params = fn.params.map(name);
        // Hand-written code has small helper objects too. The encoder's are told apart by its machine-made
        // parameter names or, when it was set to emit short names, by keys that are random letters
        // (QkZoN) where a person writes a word (total, getId, Apply).
        if (!params.length || params.some((param) => typeof param !== 'string')) return false;
        if (!params.every((param) => /^_0x[0-9a-f]+$/i.test(param)) && /^[A-Z]?[a-z]+(?:[A-Z][a-z]+)?$/.test(key)) return false;
        const own = (item) => item?.type === 'Identifier' && params.includes(item.name);
        if (returned?.type === 'CallExpression') return own(returned.callee) && returned.arguments.every(own);
        return (returned?.type === 'BinaryExpression' || returned?.type === 'LogicalExpression') && own(returned.left) && own(returned.right);
      });
      if (proxies.length >= 2) stats.tableCalls++;
    },
    BinaryExpression(node, _state, ancestors) {
      if (node.operator !== '-' || node.left.type !== 'MemberExpression' || node.right.type !== 'MemberExpression') return;
      const leftObject = node.left.object, rightObject = node.right.object;
      if (leftObject.type !== 'Identifier' || rightObject.type !== 'Identifier' ||
          !['window', 'globalThis'].includes(leftObject.name) || bindingKey(leftObject) !== bindingKey(rightObject) || evaluator.definitionOf(leftObject)) return;
      const shadows = pattern => {
        if (!pattern) return false;
        if (pattern.type === 'Identifier') return pattern.name === leftObject.name;
        if (pattern.type === 'AssignmentPattern') return shadows(pattern.left);
        if (pattern.type === 'RestElement') return shadows(pattern.argument);
        if (pattern.type === 'ArrayPattern') return pattern.elements.some(shadows);
        if (pattern.type === 'ObjectPattern') return pattern.properties.some(p => shadows(p.type === 'RestElement' ? p.argument : p.value));
        return false;
      };
      if (ancestors.some(n => isFunction(n) && n.params.some(shadows))) return;
      const comparison = ancestors.at(-2);
      if (comparison?.type !== 'BinaryExpression' || !['>', '>=', '<', '<='].includes(comparison.operator)) return;
      if (comparison.left === node ? !['>', '>='].includes(comparison.operator) : !['<', '<='].includes(comparison.operator)) return;
      const thresholdNode = comparison.left === node ? comparison.right : comparison.left;
      const threshold = evaluator.value(thresholdNode);
      if (typeof threshold !== 'number' || threshold <= 0) return;
      const dimension = member => {
        const direct = property(member);
        if (direct !== undefined) return direct;
        const call = member.property;
        if (call?.type !== 'CallExpression' || call.callee.type !== 'Identifier') return;
        for (const seq of [...ancestors].reverse()) {
          if (seq.type !== 'SequenceExpression') continue;
          const position = seq.expressions.findIndex(expr => node.start >= expr.start && node.end <= expr.end);
          if (position < 0) continue;
          const preceding = seq.expressions.slice(0, position).filter(expr => expr.type === 'AssignmentExpression' && expr.operator === '=' &&
            expr.left.type === 'Identifier' && bindingKey(expr.left) === bindingKey(call.callee));
          if (preceding.length !== 1 || preceding[0].right.type !== 'Identifier') return;
          return evaluator.string({ ...call, callee: preceding[0].right });
        }
      };
      const pair = [dimension(node.left), dimension(node.right)].join(',');
      if (pair === 'outerWidth,innerWidth' || pair === 'outerHeight,innerHeight') add('anti-debugging', node);
    },
    CallExpression(node, _state, ancestors) {
      stats.calls++;
      const callee = node.callee;
      const method = property(callee);
      const args = expandLiteralSpreads(node.arguments);
      if (callee.type === 'MemberExpression' && callee.computed && method === undefined &&
          !(callee.property.type === 'Literal' && typeof callee.property.value === 'number')) stats.opaqueCalls++;
      recordSink(node);
      if (isCall(node, 'atob') || (method === 'fromCharCode' && browserObject(callee.object, 'String') &&
          node.arguments.length >= 3 && node.arguments.every((arg) => arg.type === 'Literal' && Number.isInteger(arg.value)))) {
        add('obfuscation', node);
      }
      if (callee.type === 'FunctionExpression' && /^p,a,c,k,e,[dr]$/.test(callee.params.map(name).join(','))) add('obfuscation', node);
      if (method === 'addEventListener' && websocketReceiver(callee.object, ancestors) &&
          (literal(node.arguments[0], 'message') || evaluator.string(node.arguments[0]) === 'message')) {
        socketMessage ??= node;
        if (directSink(handler(node.arguments[1]))) add('remote-code-execution-chain', node);
      }
      if ((method === 'write' || method === 'writeln') && documentObject(callee.object)) {
        if (node.arguments.some(markup)) { add('dom-injection', node); targeted(node, ancestors); }
        recordWrittenScripts(method, args, node);
      }
      if (method === 'insertAdjacentHTML') {
        if (markup(node.arguments[1])) { add('dom-injection', node); targeted(node, ancestors); }
        if (!hasUnknownSpread(args, 2)) {
          const position = evaluator.string(args[0])?.toLowerCase();
          const element = insertionElement(callee.object, true);
          const inside = position === 'afterbegin' || position === 'beforeend';
          const beside = position === 'beforebegin' || position === 'afterend';
          if (args.length >= 2 && element && (inside || (beside && element !== 'root'))) recordFragmentScripts(args[1], node, method);
        }
      }
      if (isLocationCall(callee)) {
        targeted(node, ancestors);
        if (hiddenAddress(node.arguments[0])) add('hidden-redirect', node);
      }
      if (method === 'open' && globalObject(callee.object) && node.arguments.length) targeted(node, ancestors);
      if (method === 'register' && args.length && evaluator.isServiceWorkerContainer(callee.object)) {
        recordWorkerScript(args, node, 'navigator.serviceWorker.register');
      }
      if (method === 'addModule' && args.length && evaluator.isWorklet(callee.object)) {
        if (recordExternalScript(args[0], node, 'Worklet.addModule') === undefined) unresolvedWorkletModules = true;
      }
      if (isElementCreationMethod(method)) recordElementCreation(node, ancestors);
      if (['setAttribute', 'removeAttribute', 'setAttributeNS', 'removeAttributeNS'].includes(method)) {
        recordSvgAttribute(node, method, ancestors);
      }
      if (method === 'setAttribute' && node.arguments.length >= 2) {
        const key = evaluator.string(node.arguments[0])?.toLowerCase();
        recordElementProperty(callee.object, key, key === undefined ? undefined : node.arguments[1], node, ancestors);
        if (key === 'src') scriptAddress(callee.object, node.arguments[1], node, ancestors);
      }
      if (['add', 'remove', 'replace', 'toggle'].includes(method) && property(callee.object) === 'sandbox') {
        recordElementProperty(callee.object.object, 'sandbox', undefined, node, ancestors);
      }
      if (method === 'removeAttribute' || method === 'toggleAttribute') {
        const key = evaluator.string(node.arguments[0])?.toLowerCase();
        const source = key === 'src' || key === 'srcdoc';
        const force = (source || key === 'type') && method === 'toggleAttribute' ? evaluator.value(node.arguments[1]) : undefined;
        const removesSource = source && (method === 'removeAttribute' || force === false);
        const removesType = key === 'type' && (method === 'removeAttribute' || force === false);
        if (key === 'sandbox') {
          const removesSandbox = method === 'removeAttribute' || evaluator.value(node.arguments[1]) === false;
          recordElementProperty(callee.object, key, removesSandbox ? null : undefined, node, ancestors);
        } else if (key === undefined || key === 'type' || removesSource) {
          recordElementProperty(callee.object, key, removesSource || removesType ? removeSourceByName : undefined, node, ancestors);
        } else if (key === 'src' || (key === 'srcdoc' && force !== true)) {
          markUncertainSource(callee.object, key === 'src' ? 'script' : 'iframe', ancestors);
        }
      }
      if ((method === 'setAttributeNS' && node.arguments.length >= 3) ||
          (method === 'removeAttributeNS' && node.arguments.length >= 2)) {
        const namespace = evaluator.value(node.arguments[0]);
        const noNamespace = namespace === null || namespace === undefined || namespace === '';
        const key = evaluator.string(node.arguments[1]);
        if (noNamespace && (key === 'src' || key === 'srcdoc')) {
          recordElementProperty(callee.object, key, method === 'setAttributeNS' ? node.arguments[2] : null, node, ancestors);
          if (key === 'src' && method === 'setAttributeNS') scriptAddress(callee.object, node.arguments[2], node, ancestors);
        } else if ((noNamespace || !isPrimitive(namespace)) && (key === undefined || key === 'type' || key === 'sandbox')) {
          const value = noNamespace && key !== undefined ? (method === 'setAttributeNS' ? node.arguments[2] : null) : undefined;
          recordElementProperty(callee.object, key, value, node, ancestors);
        }
        if (!noNamespace && method === 'setAttributeNS' && (key === undefined || key === 'src' || key === 'srcdoc')) {
          const tag = key === 'srcdoc' ? 'iframe' : key === 'src' ? 'script' : undefined;
          const element = elementIdentity(callee.object, tag, ancestors);
          if (element) elementRecord(element).competingSourceName = true;
        }
        if (!noNamespace && method === 'setAttributeNS' && key === 'type') {
          const script = elementIdentity(callee.object, 'script', ancestors);
          if (script) elementRecord(script).competingTypeName = true;
        }
        if (!isPrimitive(namespace) && method === 'setAttributeNS' && key === 'srcdoc') {
          markUncertainSource(callee.object, 'iframe', ancestors);
        }
        if (!isPrimitive(namespace) && method === 'removeAttributeNS') {
          if (key === undefined || key === 'src') markUncertainSource(callee.object, 'script', ancestors);
          if (key === undefined || key === 'srcdoc') markUncertainSource(callee.object, 'iframe', ancestors);
        }
      }
      const inlineTextElement = INLINE_CHILD_METHODS.has(method) &&
        (args.length || (method !== 'append' && method !== 'prepend'))
        ? recordInlineScriptText(callee.object, node, method, ancestors, args) : undefined;
      recordElementArguments(node, method, args, ancestors, inlineTextElement);
      if (evaluator.isImportScripts(callee)) {
        for (const argument of args) {
          if (recordExternalScript(argument, argument, 'importScripts') === undefined) unresolvedImportScripts = true;
        }
        if (args.some((argument) => blobUrl(argument))) add('blob-code-execution', node);
      }
      if (isClipboardRead(callee)) add('clipboard-access', node);
      if ((method === 'writeText' && clipboardObject(callee.object)) || (method === 'setData' && property(callee.object) === 'clipboardData')) {
        clipboardWrite ??= node;
        if (WALLET_ADDRESS.test(stringPieces(node.arguments.at(-1)).join(' '))) add('clipboard-hijack', node);
      }
      if (WALLET_METHODS.has(method)) add('wallet-interaction', node);
      if (method === 'toDataURL' || method === 'getImageData') fingerprint('canvas', node);
      if (method === 'getTimezoneOffset' || method === 'resolvedOptions') fingerprint('timezone', node);
    },
    MemberExpression(node) {
      const key = property(node);
      if ((documentObject(node.object) && key === 'cookie') ||
          evaluator.isBrowserStorage(node) || evaluator.isBrowserStorage(node.object)) {
        add('sensitive-browser-data', node);
      }
      if (browserObject(node.object, 'navigator') && FINGERPRINT_NAVIGATOR.has(key)) fingerprint(`navigator.${key}`, node);
      if (browserObject(node.object, 'screen') && FINGERPRINT_SCREEN.has(key)) fingerprint(`screen.${key}`, node);
    },
    Literal(node) {
      if (node.regex) { if (ADDRESS_PATTERN.test(node.regex.pattern)) addressPattern = true; return; }
      if (typeof node.value !== 'string') return;
      // Restrict to short literal labels/selectors in this AST. Never join
      // payment fields from another script tag or inspect comment text.
      if (node.value.length <= 256) {
        if (/(?:card|cc)[-_. ]?(?:no|num(?:ber)?)\b/i.test(node.value)) paymentNumber ??= node;
        if (/(?:\b|[_-])(?:cv[vc]2?|cc-csc|card[-_. ]?security[-_. ]?code)\b/i.test(node.value)) paymentCode ??= node;
      }
      if (WALLET_METHODS.has(node.value) && (node.value.startsWith('eth_') || node.value === 'personal_sign')) add('wallet-interaction', node);
      if (MINER.test(node.value)) add('crypto-mining', node);
      if (node.value === 'WEBGL_debug_renderer_info') fingerprint('webgl', node);
      const escapes = node.raw.match(/\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})/g) ?? [];
      if (escapes.length >= 4 && escapes.join('').length / node.raw.length >= 0.5) add('obfuscation', node);
      const value = node.value;
      if (value.length >= 40 && /^[A-Za-z0-9+/]+={0,2}$/.test(value) &&
          /[A-Z]/.test(value) && /[a-z]/.test(value) && /[0-9+/]/.test(value) &&
          entropy(value.replace(/=+$/, '')) >= 4.2) add('obfuscation', node);
    },
    AssignmentExpression(node, _state, ancestors) {
      const key = property(node.left);
      const passive = passiveNodeIdentity(node.left.object);
      if (passive) recordPassiveUse(passive, { start: node.start, block: statementBlock(ancestors) });
      recordOpaqueChildUse(node.right, node, ancestors);
      recordFragmentTextWrite(node.left, key, node, ancestors);
      if (key === 'value' && property(node.left.object) === 'sandbox') {
        recordElementProperty(node.left.object.object, 'sandbox', node.right, node, ancestors, node.operator);
      }
      if (key === 'text' || key === 'textContent') recordInlineScriptText(node.left.object, node, key, ancestors);
      if (key === 'sandbox') recordElementProperty(node.left.object, key, node.right, node, ancestors, node.operator);
      else if (key === 'src' || key === 'srcdoc') {
        if (key === 'src' || ['=', '+=', '||=', '&&=', '??='].includes(node.operator)) {
          recordElementProperty(node.left.object, key, node.right, node, ancestors, node.operator);
        } else markUncertainSource(node.left.object, 'iframe', ancestors);
      } else if (node.left.type === 'MemberExpression' && key === undefined) {
        recordElementProperty(node.left.object, key, undefined, node, ancestors);
      } else if (node.operator === '=') recordElementProperty(node.left.object, key, node.right, node, ancestors);
      else if (key === 'type') recordElementProperty(node.left.object, key, undefined, node, ancestors);
      if (key === 'nonce' && property(node.right) === 'nonce' && scriptReceiver(node.left.object, ancestors)) add('script-nonce-reuse', node);
      if (key === 'onmessage' && websocketReceiver(node.left.object, ancestors)) {
        socketMessage ??= node;
        if (directSink(handler(node.right))) add('remote-code-execution-chain', node);
      }
      if (key === 'src') scriptAddress(node.left.object, node.right, node, ancestors);
      if ((key === 'innerHTML' || key === 'outerHTML' || key === 'srcdoc') && markup(node.right)) { add('dom-injection', node); targeted(node, ancestors); }
      if ((key === 'innerHTML' || key === 'outerHTML') && node.operator === '=') {
        const element = insertionElement(node.left.object, true);
        if (element && (key === 'innerHTML' || element !== 'root')) recordFragmentScripts(node.right, node, key);
      }
      if (isLocationWrite(node.left)) {
        targeted(node, ancestors);
        if (hiddenAddress(node.right)) add('hidden-redirect', node);
      }
    },
    UpdateExpression(node, _state, ancestors) {
      if (node.argument.type !== 'MemberExpression') return;
      const key = property(node.argument);
      const passive = passiveNodeIdentity(node.argument.object);
      if (passive) recordPassiveUse(passive, { start: node.start, block: statementBlock(ancestors) });
      recordFragmentTextWrite(node.argument, key, node, ancestors);
      if (key === 'text' || key === 'textContent') recordInlineScriptText(node.argument.object, node, key, ancestors);
      if (key === undefined || key === 'type') recordElementProperty(node.argument.object, key, undefined, node, ancestors);
      else if (key === 'src') markUncertainSource(node.argument.object, 'script', ancestors);
      else if (key === 'srcdoc') markUncertainSource(node.argument.object, 'iframe', ancestors);
    },
  });

  for (const [element, record] of domElements) {
    if (domFragments.size) {
      const structuralBlocks = record.fragmentStructuralBlocks;
      const outsideCreationBlock = ({ block }) => block !== record.creationBlock;
      const externalChildUse = record.handoffs.some(outsideCreationBlock) || record.insertions.some(outsideCreationBlock);
      record.insertions = record.insertions.filter((site) => {
        const { fragment } = site;
        if (!fragment) return true;
        const sameBlock = !structuralBlocks?.size || (structuralBlocks.size === 1 && structuralBlocks.has(fragment.block));
        if (sameBlock && !externalChildUse && !fragment.uncertainOrder) return true;
        // An out-of-block use can invalidate a transfer seen earlier in source order.
        record.handoffs.push(site);
        return false;
      });
    }
    const { insertions, sources, types, handoffs, creationBlock, competingSourceName, sourceOrderUncertain } = record;
    if (!insertions.length || (!sources.length && !record.texts?.length)) continue;
    const tag = coverageElementTag(element);
    const firstInsertion = creationBlock && insertions.every(({ block }) => block === creationBlock)
      ? insertions.reduce((first, { start }) => Math.min(first, start), Infinity) : undefined;
    if (tag === 'script') recordInlineScript(element, record);
    if (!sources.length) continue;
    if (tag === svgScriptTag) {
      const ordered = firstInsertion !== undefined && !handoffs.length && !sourceOrderUncertain &&
        !(competingSourceName && sources.some(({ byName }) => byName)) &&
        sources.every(({ block }) => block === creationBlock);
      for (const source of effectiveSvgSources(sources, firstInsertion, ordered)) {
        if (!source?.value) continue;
        recordDOMScript(source, source.key === 'href' && source.namespace !== xlinkNamespace ? 'script.href' : 'script.xlink:href');
      }
      continue;
    }
    const isIframe = tag === 'iframe';
    // A removal by name can select a same-named attribute from another namespace.
    let sourceChanges = competingSourceName ? sources.filter(({ value }) => value !== removeSourceByName) : sources;
    if (firstInsertion !== undefined) {
      // Only discard sources if the last type is known to be inert and still applies at insertion and later writes.
      if (types.length && !handoffs.length && types.every(({ block, start }) => block === creationBlock && start < firstInsertion)) {
        const lastType = types.reduce((last, change) => change.start > last.start ? change : last);
        const type = attributeRemoved(lastType.value) ? '' : evaluator.value(lastType.value);
        if (isPrimitive(type) && !isJavaScriptType(String(type))) continue;
      }
    }
    if (sourceChanges.some(({ operator }) => operator !== '=')) {
      const lastRelevant = isIframe ? Math.max(
        insertions.reduce((last, { start }) => Math.max(last, start), 0),
        sources.reduce((last, { start }) => Math.max(last, start), 0),
      ) : Infinity;
      const mayWriteThroughHandoff = handoffs.some(({ block, start }) => block !== creationBlock || start <= lastRelevant);
      const namespaceConflict = competingSourceName && (!isIframe || sources.some(({ byName, value }) => byName || value === removeSourceByName));
      const ordered = firstInsertion !== undefined && !mayWriteThroughHandoff && !namespaceConflict && !sourceOrderUncertain &&
        sourceChanges.every(({ block }) => block === creationBlock);
      sourceChanges = isIframe ? resolveCompoundSrcdocChanges(sourceChanges, ordered) : resolveCompoundSourceChanges(sourceChanges, ordered);
    }
    // Only a definite write can supersede an earlier candidate before the first insertion.
    let lastBeforeInsertion = -1;
    if (firstInsertion !== undefined && handoffs.every(({ block, start }) => block === creationBlock && start > firstInsertion)) {
      for (const { block, start, possible, byName } of sourceChanges) {
        // A write by qualified name can update a foreign attribute, leaving the earlier page active.
        if (!possible && !(competingSourceName && byName) && block === creationBlock && start < firstInsertion) {
          lastBeforeInsertion = Math.max(lastBeforeInsertion, start);
        }
      }
    }
    for (const source of sourceChanges) {
      const { value, start, block, node, operator, html, unknownFallback } = source;
      if (value === null || value === removeSourceByName || (block === creationBlock && start < lastBeforeInsertion)) continue;
      if (isIframe) {
        const markup = operator === '=' ? iframeMarkup(value) : html;
        if (markup === undefined || unknownFallback) unresolvedIframeSrcdoc = true;
        if (markup) {
          const allowed = iframeScriptsAllowed(record, source, firstInsertion);
          recordMarkupScripts([markup], markup.length, 'srcdoc', node, 'iframe.srcdoc', allowed ?? null);
        }
        continue;
      }
      recordDOMScript(source, 'script.src');
    }
  }

  if (evaluator.hasStringArray) add('obfuscation', evaluator.plumbing[0] ?? ast);
  if (clipboardWrite && addressPattern) add('clipboard-hijack', clipboardWrite);
  if (fingerprints.size >= 4) for (const node of fingerprints.values()) add('fingerprinting', node);

  const paymentCapture = hostedPaymentReplacement(ast, evaluator, property);
  if (paymentCapture) add('hosted-payment-form-replacement', paymentCapture, 'Hosted payment widget hidden; card values passed to a function.');
  const cardCaptures = cardDataToWrapper(ast, evaluator, property);
  for (const capture of cardCaptures) add('card-data-to-wrapper', capture, 'Card field values passed to a send wrapper; destination not established.');
  for (const capture of checkoutReplacement(ast, evaluator, property, cardCaptures)) add('stripe-checkout-replacement', capture, 'Stripe iframe replacement and card-field capture in connected callbacks; destination not established.');
  const isDocumentElement = (node) => insertionElement(node) != null;
  for (const flow of collectFlows(ast, evaluator, {
    ...helpers, resolveNetworkURL, urlConstruction, isDocumentElement, expandLiteralSpreads,
  }, bindingKey)) {
    add(flow.id, flow.node, flow.detail);
  }
  for (const node of collectRtcExecution(ast, evaluator, helpers, sinkOf)) add('webrtc-code-execution', node, 'WebRTC message data → JavaScript execution (static trace)');

  // Triage signals, never additional risk points. Preserve the stronger
  // direct-flow finding where one was actually established.
  if (socketMessage && found.has('dynamic-code-execution') && !found.has('remote-code-execution-chain')) {
    add('socket-execution-review', socketMessage, 'Co-occurrence in one script. Verify the handler and execution sites independently.');
  }
  if (paymentNumber && paymentCode && found.has('sensitive-browser-data') &&
      (found.has('obfuscation') || found.has('dynamic-code-execution'))) {
    add('checkout-review', paymentNumber, 'Payment field labels and sensitive browser data in one script.');
  }
  const findings = [...found.values()];
  return { findings, layers, externalScriptReferences, unresolvedDynamicImports, unresolvedImportScripts, unresolvedWorkerScripts, unresolvedWorkletModules, unresolvedDOMScripts, unresolvedDOMInlineScripts, unresolvedIframeSrcdoc, unresolvedDocumentWrite, stats: { unresolvedCode: Boolean(stats.unresolvedCode), unreadDynamicCode: stats.unreadDynamicCode, calls: stats.calls, opaqueCalls: stats.opaqueCalls, tableCalls: stats.tableCalls, identifiers: stats.identifiers.size, hexIdentifiers: stats.hexIdentifiers.size } };
}
