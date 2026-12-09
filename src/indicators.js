const URL_RE = /\b(?:https?|wss?):\/\/[^\s"'`<>\\]+/gi;
// //host/path, as written in src= attributes and string literals.
const RELATIVE_URL_RE = /(?<=["'`=(])\/\/((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?=[/:"'`?#\s>)]|$)/gi;
const DOMAIN_RE = /(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}/gi;
const STRING_RE = /(["'`])((?:\\.|(?!\1)[^\\\n])*?)\1/g;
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
  for (const literal of source.matchAll(STRING_RE)) {
    const offset = literal.index + 1;
    for (const match of literal[2].matchAll(DOMAIN_RE)) {
      const index = offset + match.index;
      if (covered.some(([start, end]) => index >= start && index < end)) continue;
      const before = literal[2][match.index - 1];
      const after = literal[2][match.index + match[0].length];
      if ((before !== undefined && !/[\s/@,;=(<>|]/.test(before)) || (after !== undefined && !/[\s/:?#,;)<>|]/.test(after))) continue;
      const host = match[0].toLowerCase();
      const labels = host.split('.');
      if (!TLDS.has(labels.at(-1)) || NOT_HOSTS.has(labels[0])) continue;
      found.push({ index, host });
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
