const URL_RE = /\b(?:https?|wss?):\/\/[^\s"'`<>\\]+/gi;
// //host/path, as written in src= attributes and string literals.
const RELATIVE_URL_RE = /(?<=["'`=(])\/\/((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?=[/:"'`?#\s>)]|$)/gi;
const DOMAIN_RE = /(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}/gi;
const NAME_RUN_RE = /[a-z0-9.-]+/gi;
const MAX_NAME_RUN = 253; // the longest a host name can be

/**
 * The quoted strings in a text, each with the offset of its first character. A string ends at the same
 * quote on the same line. Once a quote is known to have no partner before the line ends, the same kind
 * of quote is not tried again on that line, so text full of unpaired quotes is read once.
 */
function stringLiterals(source) {
  const literals = [];
  const dead = { '"': -1, "'": -1, '`': -1 };
  for (let index = 0; index < source.length; index++) {
    const quote = source[index];
    if (quote !== '"' && quote !== "'" && quote !== '`') continue;
    if (index < dead[quote]) continue;
    let cursor = index + 1;
    while (cursor < source.length && source[cursor] !== quote && source[cursor] !== '\n') cursor += source[cursor] === '\\' ? 2 : 1;
    if (source[cursor] !== quote) { dead[quote] = cursor; continue; }
    literals.push({ start: index + 1, text: source.slice(index + 1, cursor) });
    index = cursor;
  }
  return literals;
}
const IPV4_RE =
  /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;

// Outside a URL, a dotted name only counts as a domain when it sits in a string and ends in a TLD that is
// not also a common file extension or property name. Hosts of real URLs are always reported.
const TLDS = new Set(('com net org io co info biz xyz top site online club shop store live icu cyou vip pro fun tech ' +
  'space website host cloud app dev page link click work life world today win bid loan men stream gdn cc tv ws ' +
  'pw su tk ml ga cf gq ru cn de uk fr jp br in it nl es pl ua kz eu us ca au ch se no fi dk be at cz gr pt ro ' +
  'hu tr ir vn th sg hk tw kr il za mx ar cl nz ie li lt lv ee ai gg im onion example test').split(' '));
const NOT_HOSTS = new Set(['window', 'document', 'self', 'this', 'navigator', 'location', 'console', 'math', 'json',
  'object', 'array', 'string', 'event', 'module', 'exports', 'process', 'jquery', 'screen', 'history']);

function unique(values) {
  return [...new Set(values)];
}

function hostOf(url) {
  const host = url.replace(/^[a-z]+:\/\//i, '').split(/[/?#]/)[0].split('@').pop().replace(/:\d+$/, '').toLowerCase();
  return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host) ? host : undefined;
}

export function extractIndicators(source) {
  if (typeof source !== "string") {
    throw new TypeError("source must be a string");
  }
  const urlMatches = [...source.matchAll(URL_RE)].map((match) => ({ index: match.index, url: match[0].replace(/[),.;!?]+$/, "") }));
  const urls = unique(urlMatches.map((match) => match.url));
  const websocketUrls = urls.filter((url) => /^wss?:\/\//i.test(url));

  const found = [];
  const covered = [];
  for (const { index, url } of urlMatches) {
    covered.push([index, index + url.length]);
    const host = hostOf(url);
    if (host) found.push({ index, host });
  }
  for (const match of source.matchAll(RELATIVE_URL_RE)) {
    covered.push([match.index, match.index + match[0].length]);
    found.push({ index: match.index, host: match[1].toLowerCase() });
  }
  covered.sort((a, b) => a[0] - b[0]);
  const isCovered = (index) => {
    let low = 0;
    let high = covered.length - 1;
    while (low <= high) {
      const mid = (low + high) >> 1;
      if (covered[mid][0] > index) high = mid - 1; else low = mid + 1;
    }
    return high >= 0 && index < covered[high][1];
  };
  for (const { start, text } of stringLiterals(source)) {
    // STUN and TURN use URI schemes without // (for example turn:relay.example.com:443).
    for (const match of text.matchAll(/\b(?:stun|stuns|turn|turns):((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?=[:/?#\s]|$)/gi)) {
      found.push({ index: start + match.index, host: match[1].toLowerCase() });
    }
    // A name is searched for inside each run of name characters, so a long dotted run is read once.
    for (const run of text.matchAll(NAME_RUN_RE)) {
      if (run[0].length > MAX_NAME_RUN) continue;
      for (const match of run[0].matchAll(DOMAIN_RE)) {
        const at = run.index + match.index;
        const index = start + at;
        if (isCovered(index)) continue;
        const before = text[at - 1];
        const after = text[at + match[0].length];
        if ((before !== undefined && !/[\s/@,;=(<>|]/.test(before)) || (after !== undefined && !/[\s/:?#,;)<>|]/.test(after))) continue;
        const host = match[0].toLowerCase();
        const labels = host.split('.');
        if (!TLDS.has(labels.at(-1)) || NOT_HOSTS.has(labels[0])) continue;
        found.push({ index, host });
      }
    }
  }
  const domains = unique(found.sort((a, b) => a.index - b.index).map((item) => item.host));

  const ipAddresses = unique(
    [...source.matchAll(IPV4_RE)].map((match) => match[0]),
  );
  return { urls, websocketUrls, domains, ipAddresses };
}

/** Rewrites a URL, domain or address so it cannot be clicked or resolved by accident. */
export function defang(value) {
  const text = String(value);
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(text);
  if (!scheme) return text.replace(/\./g, '[.]');
  const rest = text.slice(scheme[0].length);
  const end = rest.search(/[/?#]/);
  const host = end < 0 ? rest : rest.slice(0, end);
  const safeScheme = scheme[1].toLowerCase().replace(/^http/, 'hxxp').replace(/^wss$/, 'wxx').replace(/^ws$/, 'wx');
  return `${safeScheme}://${host.replace(/\./g, '[.]')}${end < 0 ? '' : rest.slice(end)}`;
}
