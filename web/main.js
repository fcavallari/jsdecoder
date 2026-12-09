import '@fontsource/league-spartan/latin-700.css';
import '@fontsource/figtree/latin-400.css';
import '@fontsource/figtree/latin-600.css';
import './style.css';
import { analyze } from '../src/index.js';
import sample from './sample.txt?raw';

const $ = (selector) => document.querySelector(selector);
const source = $('#source');
const status = $('#status');
const riskTile = $('.risk');
const risk = $('#risk');
const score = $('#score');
const scoreNote = $('#score-note');
const findings = $('#findings');
const indicators = $('#indicators');
const decoded = $('#decoded');
const editor = $('.editor');

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];
const INDICATOR_GROUPS = [
  ['urls', 'URLs'],
  ['websocketUrls', 'WebSocket endpoints'],
  ['domains', 'Domain-shaped strings'],
  ['ipAddresses', 'IPv4 addresses'],
];

// Everything derived from pasted source is written with textContent only.
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
const formatBytes = (bytes) => bytes < 1024 ? `${plural(bytes, 'byte')}` : `${(bytes / 1024).toFixed(1)} KiB`;
const empty = (text) => el('p', 'empty', text);

function renderFindings(report) {
  const points = new Map(report.scoreBreakdown.map((item) => [item.id, item.points]));
  const open = [...report.findings].sort((a, b) =>
    SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))[0];
  const rows = report.findings.map((item, index) => {
    const row = el('li', 'row');
    const button = el('button', 'row-head');
    button.type = 'button';
    button.setAttribute('aria-expanded', String(item === open));
    button.setAttribute('aria-controls', `finding-${index}`);
    const where = item.location ? `line ${item.location.line}:${item.location.column}` : '';
    button.append(
      el('span', 'row-title', item.title),
      el('span', 'row-where num', where),
      el('span', 'row-points num', `+${points.get(item.id) ?? 0}`),
    );
    const severity = el('span', 'sev', item.severity);
    severity.dataset.level = item.severity;
    button.append(severity);
    const detail = el('p', 'row-detail', item.description);
    detail.id = `finding-${index}`;
    detail.dataset.where = `${where} · +${points.get(item.id) ?? 0} points`;
    row.append(button, detail);
    row.style.setProperty('--i', index);
    return row;
  });
  findings.replaceChildren(...rows);
  if (!rows.length) {
    findings.replaceChildren(el('li', 'empty', report.metadata.parsed
      ? 'No rule matched this source.'
      : 'The source could not be parsed, so no rules ran.'));
  }
  $('#findings-count').textContent = rows.length ? String(rows.length) : '';
}

findings.addEventListener('click', (event) => {
  const button = event.target.closest('.row-head');
  if (!button) return;
  const wasOpen = button.getAttribute('aria-expanded') === 'true';
  for (const other of findings.querySelectorAll('.row-head')) other.setAttribute('aria-expanded', 'false');
  button.setAttribute('aria-expanded', String(!wasOpen));
});

function renderIndicators(report) {
  let total = 0;
  const groups = INDICATOR_GROUPS.map(([key, label]) => {
    const values = report.indicators[key] ?? [];
    total += values.length;
    const group = el('div', 'group');
    const head = el('h4');
    head.append(label, el('span', 'num', String(values.length)));
    group.append(head);
    if (values.length) {
      const list = el('ul');
      list.append(...values.map((value) => {
        const item = el('li');
        item.append(el('code', '', value));
        return item;
      }));
      group.append(list);
    }
    return group;
  });
  indicators.replaceChildren(...groups);
  $('#indicators-count').textContent = String(total);
}

function renderDecoded(report) {
  const items = report.decodedStrings.map((item) => {
    const block = el('div', 'pair');
    block.append(el('code', 'from', item.value), el('code', 'to', item.decoded));
    return block;
  });
  decoded.replaceChildren(...items);
  if (!items.length) decoded.replaceChildren(empty('No printable Base64 literals in this source.'));
  $('#decoded-count').textContent = items.length ? String(items.length) : '';
}

function renderRisk(report) {
  const raw = report.scoreBreakdown.reduce((sum, item) => sum + item.points, 0);
  risk.textContent = report.risk;
  risk.dataset.level = report.risk;
  riskTile.dataset.level = report.risk;
  score.textContent = `${report.score}/100`;
  scoreNote.textContent = raw > 100 ? ` · ${raw} points, capped at 100`
    : report.findings.length ? ` · from ${plural(report.findings.length, 'finding')}` : '';
}

function showEmpty() {
  risk.textContent = 'No report yet';
  delete risk.dataset.level;
  riskTile.dataset.level = 'none';
  score.textContent = '';
  scoreNote.textContent = '';
  findings.replaceChildren(el('li', 'empty', 'Nothing analyzed yet. Paste a script and press Analyze.'));
  indicators.replaceChildren(empty('URLs, endpoints and addresses found in the text are listed here.'));
  decoded.replaceChildren(empty('Printable Base64 literals are decoded here.'));
  for (const id of ['findings-count', 'indicators-count', 'decoded-count']) $(`#${id}`).textContent = '';
}

function run() {
  if (!source.value.trim()) {
    showEmpty();
    status.textContent = 'Nothing to analyze yet';
    delete status.dataset.state;
    return;
  }
  try {
    const report = analyze(source.value);
    renderRisk(report);
    renderFindings(report);
    renderIndicators(report);
    renderDecoded(report);
    const parsed = report.metadata.parsed ? 'Parsed' : report.metadata.diagnostics.at(-1) ?? 'Not parsed';
    status.textContent = `${parsed} · ${formatBytes(report.metadata.sourceBytes)} · ${plural(report.findings.length, 'finding')}`;
    status.dataset.state = report.metadata.parsed ? 'ok' : 'error';
    editor.classList.remove('scanning');
    void editor.offsetWidth;
    editor.classList.add('scanning');
  } catch (error) {
    // Never leave a previous script's report beside a failed run.
    showEmpty();
    status.textContent = error.message;
    status.dataset.state = 'error';
  }
}

$('#analyze-button').addEventListener('click', run);
$('#sample-button').addEventListener('click', () => { source.value = sample; run(); });
$('#clear-button').addEventListener('click', () => {
  source.value = '';
  showEmpty();
  status.textContent = 'Ready';
  delete status.dataset.state;
  source.focus();
});
source.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) run();
});

// The board opens on a real report: the bundled sample, analyzed in this browser.
source.value = sample;
run();

// Motion is switched on from here, so nothing is ever hidden if this script fails.
document.documentElement.classList.add('motion');
const seen = new IntersectionObserver((entries) => {
  for (const entry of entries) {
    if (!entry.isIntersecting) continue;
    entry.target.classList.add('is-in');
    seen.unobserve(entry.target);
  }
}, { rootMargin: '0px 0px -8% 0px' });
document.querySelectorAll('.rise, .shutter').forEach((node, index) => {
  node.style.setProperty('--d', `${(index % 4) * 70}ms`);
  seen.observe(node);
});
