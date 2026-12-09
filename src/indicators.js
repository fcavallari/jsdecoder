const URL_RE = /\b(?:https?|wss?):\/\/[^\s"'`<>\\]+/gi;
const DOMAIN_RE =
  /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/gi;
const IPV4_RE =
  /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;

function unique(values) {
  return [...new Set(values)];
}

export function extractIndicators(source) {
  if (typeof source !== "string") {
    throw new TypeError("source must be a string");
  }
  const urls = unique(
    [...source.matchAll(URL_RE)].map((match) =>
      match[0].replace(/[),.;!?]+$/, ""),
    ),
  );
  const websocketUrls = urls.filter((url) => /^wss?:\/\//i.test(url));
  const domains = unique(
    [...source.matchAll(DOMAIN_RE)].map((match) => match[0].toLowerCase()),
  );
  const ipAddresses = unique(
    [...source.matchAll(IPV4_RE)].map((match) => match[0]),
  );
  return { urls, websocketUrls, domains, ipAddresses };
}
