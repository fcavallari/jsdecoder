import { defang } from './indicators.js';

const INDICATOR_GROUPS = [
  ['urls', 'URLs'],
  ['websocketUrls', 'WebSocket endpoints'],
  ['domains', 'Domains'],
  ['ipAddresses', 'IPv4 addresses'],
];

export const EXTERNAL_SCRIPT_GROUP = 'Scripts outside the analysis';

export function defangScriptSpecifier(specifier) {
  const leading = /^[\u0000-\u0020]*/.exec(specifier)[0];
  const target = specifier.slice(leading.length).replace(/[\t\n\r]/g, '');
  if (target.startsWith('//')) {
    const safe = defang(`https:${target}`).slice('hxxps:'.length);
    return leading + (safe === target ? `[//]${target.slice(2)}` : safe);
  }
  if (/^(?:https?|wss?):/i.test(target)) {
    const withAuthority = target.replace(/^(https?|wss?):(?!\/\/)/i, '$1://');
    const safe = defang(withAuthority);
    return leading + (target === withAuthority ? safe : safe.replace('://', ':'));
  }
  // Other explicit URLs use a neutralized colon. Leave module names and relative paths as written.
  if (/^(?:[a-z][a-z0-9+.-]*:\/\/|(?:blob|data|javascript):)/i.test(target)) {
    return leading + target.replace(':', '[:]');
  }
  return specifier;
}

export function defangedReport(report) {
  const input = { ...report.input, externalScripts: report.input.externalScripts.map(defangScriptSpecifier) };
  if (report.input.externalScriptReferences) {
    input.externalScriptReferences = report.input.externalScriptReferences.map((reference) => ({
      ...reference, specifier: defangScriptSpecifier(reference.specifier),
    }));
  }
  const indicators = Object.fromEntries(Object.entries(report.indicators).map(([key, values]) => [key, values.map(defang)]));
  const scoring = report.scoring?.evidence?.endpointBases ? {
    ...report.scoring, evidence: {...report.scoring.evidence, endpointBases: report.scoring.evidence.endpointBases.map(defang)},
  } : report.scoring;
  return { ...report, input, indicators, ...(scoring && {scoring}) };
}

export function originLabel({ via, line, column, parentLayer, start, site, approximate, outputIndex }) {
  if (parentLayer !== undefined) {
    const offset = start ?? site?.start;
    const view = start === undefined && site?.pass > 0 ? `rewrite ${site.pass}, ` : '';
    return `${via} · decoded layer ${parentLayer}${offset === undefined ? '' : `, ${view}${approximate ? 'near ' : ''}offset ${offset}`}`;
  }
  if (line !== undefined) {
    return `${via} · ${approximate ? 'near ' : ''}line ${line}${column === undefined || approximate ? '' : `, column ${column + 1}`}`;
  }
  return `${via}${outputIndex === undefined ? '' : ` · output ${outputIndex}`}`;
}

export function reportExternalScripts({ input }, safe) {
  const origins = new Map(input.externalScriptReferences?.map((reference) => [reference.specifier, reference.origins]));
  return input.externalScripts.map((specifier) => ({
    value: safe ? defangScriptSpecifier(specifier) : specifier, origins: origins.get(specifier),
  }));
}

export function reportIndicatorGroups(report, safe) {
  const groups = INDICATOR_GROUPS.map(([key, label]) => ({
    label, items: (report.indicators[key] ?? []).map((value) => ({ value: safe ? defang(value) : value })),
  }));
  if (report.input.externalScripts.length) {
    groups.push({ label: EXTERNAL_SCRIPT_GROUP, items: reportExternalScripts(report, safe) });
  }
  return groups;
}
