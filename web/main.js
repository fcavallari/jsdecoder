import '@fontsource/figtree/latin-400.css';
import '@fontsource/figtree/latin-600.css';
import './style.css';
import { defangedReport, originLabel, reportIndicatorGroups } from '../src/report-view.js';
import { RULES } from '../src/rules.js';
import { startAnalysisRun, startSandboxRun, startFormatRun, editorFormatter, editorCleaner, referrerOption, watchSandboxSettings } from './runs.js';
import { frameText } from '../src/syntax-diagnostics.js';
import backdoor from './samples/websocket-backdoor.txt?raw';
import skimmer from './samples/skimmer.txt?raw';
import stringArray from './samples/string-array.txt?raw';
import injectedPage from './samples/injected-page.txt?raw';
import clipper from './samples/clipper.txt?raw';
import runtimeKey from './samples/runtime-key.txt?raw';

const SAMPLES = { backdoor, skimmer, 'string-array': stringArray, 'injected-page': injectedPage, clipper, 'runtime-key': runtimeKey };
const MAX_BYTES = 2 * 1024 * 1024;
const MAX_SHARE = 24000;

const $ = (selector) => document.querySelector(selector);
const source = $('#source');
const status = $('#status');
const analyzeButton = $('#analyze-button');
const cancelAnalysisButton = $('#cancel-analysis');
const riskTile = $('.risk');
const risk = $('#risk');
const score = $('#score');
const scoreNote = $('#score-note');
const confidence = $('#confidence');
const findings = $('#findings');
const indicators = $('#indicators');
const decoded = $('#decoded');
const readable = $('#readable');
const editor = $('.editor');
const reportActions = $('#report-actions');

function addVariable(focus = false) {
  const row = document.createElement('div');
  row.className = 'variable-row';
  const nameLabel = document.createElement('label');
  nameLabel.textContent = 'Variable name';
  const name = document.createElement('input');
  name.placeholder = 'e.g. window.location.hostname';
  name.autocomplete = 'off';
  name.spellcheck = false;
  nameLabel.append(name);
  const valueLabel = document.createElement('label');
  valueLabel.textContent = 'Value';
  const value = document.createElement('input');
  value.placeholder = 'e.g. example.com';
  value.autocomplete = 'off';
  value.spellcheck = false;
  valueLabel.append(value);
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.textContent = 'Remove';
  remove.addEventListener('click', () => {
    const next = row.nextElementSibling ?? row.previousElementSibling;
    row.remove();
    (next?.querySelector('input') ?? $('#add-variable')).focus();
  });
  row.append(nameLabel, valueLabel, remove);
  $('#variable-rows').append(row);
  if (focus) name.focus();
}
$('#add-variable').addEventListener('click', () => addVariable(true));
addVariable();

function sandboxVariables() {
  return [...document.querySelectorAll('.variable-row')].map((row) => {
    const [name, value] = row.querySelectorAll('input');
    return { name: name.value.trim(), value: value.value };
  }).filter((entry) => entry.name || entry.value);
}

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];
const CONFIDENCE = {
  high: 'The analyzer could read this code.',
  medium: 'Part of this code was not evaluated.',
  low: 'Low confidence: much of this code could not be read.',
};

let current; // the report on screen, and the exact text it was made from
let analyzedText = '';
const formattedMain = new WeakSet(); // reports whose main code has been replaced by its formatted text
const readableSources = new WeakMap(); // keep the analysis output available when the reading option is toggled
let cleanupPreview;
let cleanupUndo;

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

function say(text, state) {
  status.textContent = text;
  if (state) status.dataset.state = state;
  else delete status.dataset.state;
}

function renderFindings(report) {
  const points = new Map(report.scoreBreakdown.map((item) => [item.id, item.points]));
  // The page lists the worst first; the report itself, like the CLI, stays in source order.
  const ordered = [...report.findings].sort((a, b) =>
    SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
    || (points.get(b.id) ?? 0) - (points.get(a.id) ?? 0));
  const [open] = ordered;
  const rows = ordered.map((item, index) => {
    const row = el('li', 'row');
    const button = el('button', 'row-head');
    button.type = 'button';
    button.setAttribute('aria-expanded', String(item === open));
    button.setAttribute('aria-controls', `finding-${index}`);
    const occurrences = item.evidence?.occurrences ?? [];
    const where = occurrences.length > 1 ? `${occurrences.length} places` : item.location ? `line ${item.location.line}` : '';
    button.append(
      el('span', 'row-title', item.title),
      el('span', 'row-where num', where),
      el('span', 'row-points num', `+${points.get(item.id) ?? 0}`),
    );
    const severity = el('span', 'sev', item.severity);
    severity.dataset.level = item.severity;
    button.append(severity);
    const detail = el('div', 'row-detail');
    detail.id = `finding-${index}`;
    const text = el('p', '', item.description);
    if (item.originalSeverity) detail.append(el('p', 'flow', `Rated ${item.severity} in this telemetry context; default severity: ${item.originalSeverity}.`));
    // A narrow screen hides the row's line number; with no places listed below, the text carries it.
    if (where && !occurrences.length) text.dataset.where = where;
    detail.append(text);
    if (occurrences.length) {
      const list = el('ul', 'places');
      for (const occurrence of occurrences) {
        const place = el('button', 'place');
        place.type = 'button';
        place.dataset.start = occurrence.start;
        place.dataset.end = occurrence.end;
        place.title = occurrence.approximate ? 'Select the source containing this evidence' : 'Select this code in the source';
        const line = occurrence.approximate ? `near line ${occurrence.line}, deobfuscated` : `line ${occurrence.line}`;
        const label = occurrence.layer ? `${line}, decoded layer` : line;
        place.append(el('span', 'num', label), el('code', '', occurrence.snippet));
        const entry = el('li');
        entry.append(place);
        if (occurrence.detail) entry.append(el('span', 'flow', occurrence.detail));
        list.append(entry);
      }
      detail.append(list);
    }
    row.append(button, detail);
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
  const place = event.target.closest('.place');
  if (place) {
    // Offsets belong to the text that was analyzed; if it was edited since, analyze again first.
    if (source.value !== analyzedText) { run(); return; }
    const start = Number(place.dataset.start);
    source.focus({ preventScroll: true });
    source.setSelectionRange(start, Number(place.dataset.end));
    const line = source.value.slice(0, start).split('\n').length;
    source.scrollTop = Math.max(0, (line - 4) * parseFloat(getComputedStyle(source).lineHeight));
    if (source.getBoundingClientRect().top < 0 || source.getBoundingClientRect().bottom > innerHeight) {
      source.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }
    return;
  }
  const button = event.target.closest('.row-head');
  if (!button) return;
  const wasOpen = button.getAttribute('aria-expanded') === 'true';
  for (const other of findings.querySelectorAll('.row-head')) other.setAttribute('aria-expanded', 'false');
  button.setAttribute('aria-expanded', String(!wasOpen));
});

function renderOrigins(origins) {
  if (origins.length === 1) return el('p', 'empty', originLabel(origins[0]));
  const details = el('details');
  const list = el('ul');
  for (const origin of origins) list.append(el('li', 'empty', originLabel(origin)));
  details.append(el('summary', '', plural(origins.length, 'origin')), list);
  return details;
}

function renderIndicators(report) {
  const entries = reportIndicatorGroups(report, $('#defang').checked);
  const groups = entries.map(({ label, items }) => {
    const group = el('div', 'group');
    const head = el('h3');
    head.append(label, el('span', 'num', String(items.length)));
    group.append(head);
    if (items.length) {
      const list = el('ul');
      for (const { value, origins } of items) {
        const item = el('li');
        item.append(el('code', '', value));
        if (origins?.length) item.append(renderOrigins(origins));
        list.append(item);
      }
      group.append(list);
    }
    return group;
  });
  const total = entries.reduce((count, { items }) => count + items.length, 0);
  indicators.replaceChildren(...groups);
  $('#indicators-count').textContent = String(total);
  $('#indicator-tools').hidden = total === 0;
}

function renderDecoded(report) {
  const items = report.decodedStrings.map((item) => {
    const block = el('div', 'pair');
    block.append(el('code', 'from', item.value), el('code', 'to', item.decoded));
    return block;
  });
  decoded.replaceChildren(...items);
  if (!items.length) decoded.replaceChildren(empty('No printable encoded literals in this source.'));
  $('#decoded-count').textContent = items.length ? String(items.length) : '';
}

function renderReadable(report) {
  const { code, changed, layers } = report.deobfuscated;
  const blocks = [];
  for (const item of report.decryptedStrings ?? []) {
    const block = el('div', 'layer');
    block.append(el('h3', '', `Decrypted embedded string: ${item.property}`), el('pre', '', item.text));
    blocks.push(block);
  }
  if (code) {
    const block = el('div', 'layer');
    block.append(el('h3', '', report.input.kind === 'html' ? 'Scripts found in the page'
      : changed ? 'Source with strings and lookups resolved'
        : formattedMain.has(report) ? 'Source, formatted' : 'Source'));
    block.append(el('pre', '', code));
    blocks.push(block);
  }
  for (const layer of layers) {
    const block = el('div', 'layer');
    const origins = layer.origins?.length ? layer.origins : [layer];
    const [first] = origins;
    const heading = origins.length > 1 ? `Decoded layer ${layer.id}` : first.via.startsWith('emulated ')
      ? `Seen in the sandbox: ${first.via.slice(9)}` : originLabel(first);
    block.append(el('h3', '', heading));
    if (origins.length > 1) block.append(renderOrigins(origins));
    block.append(el('pre', '', layer.code));
    blocks.push(block);
  }
  readable.replaceChildren(...blocks);
  if (!blocks.length) readable.replaceChildren(empty('There is no source to show.'));
  const count = layers.length + (report.decryptedStrings?.length ?? 0);
  $('#readable-count').textContent = count ? plural(count, 'decoded layer') : '';
  $('#readable-tools').hidden = !blocks.length;
  const reading = [report.deobfuscated.readability,
    ...(report.deobfuscated.scripts ?? []).map(script => script.readability),
    ...layers.map(layer => layer.readability)].filter(Boolean);
  const note = $('#readable-note');
  note.hidden = !reading.length;
  note.textContent = [...new Set(reading.flatMap(item => item.notes))].join(' ') || 'Constant branches removed for reading.';
}

function renderRisk(report) {
  const raw = report.scoreBreakdown.reduce((sum, item) => sum + item.points, 0);
  // Source that could not be parsed has not been checked: the tile stays neutral and says so.
  riskTile.dataset.level = report.risk === 'unknown' ? 'none' : report.risk;
  if (report.risk === 'unknown') {
    risk.textContent = 'Unknown: the source could not be parsed';
    delete risk.dataset.level;
  } else {
    risk.textContent = report.risk;
    risk.dataset.level = report.risk;
  }
  score.textContent = `${report.score}/100`;
  scoreNote.textContent = raw > 100 ? ` · ${raw} points, capped at 100`
    : report.findings.length ? ` · from ${plural(report.findings.length, 'finding')}` : '';
  if (report.scoring) scoreNote.textContent += ` · adjusted from ${report.scoring.baseRisk}, ${report.scoring.baseScore}/100`;
  confidence.replaceChildren(el('b', '', CONFIDENCE[report.verdict.confidence]),
    ...report.verdict.reasons.map((reason) => el('span', '', reason)));
  if (report.scoring) confidence.append(el('span', '', report.scoring.reason));
  if (report.verdict.confidence === 'high' && report.risk === 'none') {
    confidence.append(el('span', '', 'No rule matched. That is not proof the code is safe.'));
  }
  confidence.dataset.level = report.verdict.confidence;
}

function syntaxItems(errors, report) {
  const list = el('div');
  for (const error of errors) {
    const item = el('div', 'syntax-item');
    const location = error.site ?? error.location;
    const label = `Line ${location.line}, column ${location.column + 1}${error.layerId ? ` in decoded layer ${error.layerId}` : ''}: ${error.message}`;
    const heading = el(report && !error.approximate ? 'button' : 'h3', report ? 'plain' : '', label);
    if (heading.tagName === 'BUTTON') {
      heading.type = 'button';
      heading.addEventListener('click', () => {
        if (current !== report || source.value !== analyzedText) return;
        source.focus();
        source.setSelectionRange(error.location.start, error.location.end);
      });
    }
    item.append(heading, el('pre', '', frameText(error.frame)));
    if (error.hint) item.append(el('p', '', error.hint));
    list.append(item);
  }
  return list;
}

function renderSyntaxDiagnostics(report) {
  const errors = report.metadata.syntaxErrors ?? [];
  $('#syntax-diagnostics').hidden = !errors.length;
  $('#syntax-errors').replaceChildren(syntaxItems(errors, report));
  if (report.metadata.syntaxErrorsTruncated) $('#syntax-errors').append(el('p', '', 'More syntax errors were omitted from this report.'));
}

function discardCleanup() {
  cleaner.cancel();
  cleanupPreview = undefined;
  $('#clean-preview').hidden = true;
}

function forgetCleanupUndo() {
  cleanupUndo = undefined;
  $('#undo-clean').hidden = true;
}

function showEmpty() {
  cancelAnalysis();
  formatter.cancel();
  cancelFormat();
  discardCleanup();
  forgetCleanupUndo();
  $('#syntax-diagnostics').hidden = true;
  current = undefined;
  risk.textContent = 'No report yet';
  delete risk.dataset.level;
  riskTile.dataset.level = 'none';
  score.textContent = '';
  scoreNote.textContent = '';
  confidence.replaceChildren();
  findings.replaceChildren(el('li', 'empty', 'Nothing analyzed yet. Paste a script and press Analyze.'));
  indicators.replaceChildren(empty('URLs, endpoints and addresses found in the text are listed here.'));
  decoded.replaceChildren(empty('Printable Base64, hex and percent-encoded literals are decoded here.'));
  readable.replaceChildren(empty('The source is shown here in readable form, with folded strings, resolved lookups and any code built at run time.'));
  for (const id of ['findings-count', 'indicators-count', 'decoded-count', 'readable-count']) $(`#${id}`).textContent = '';
  for (const id of ['indicator-tools', 'readable-tools']) $(`#${id}`).hidden = true;
  reportActions.hidden = true;
  markStale();
}

// A report describes the text it was made from. Once the box holds other text, the page says so and the
// report loses its colour, so an old verdict is never read as the verdict on the new code.
let stale = false;
let reportStatus = ['Ready'];
function markStale() {
  const next = Boolean(current) && source.value !== analyzedText;
  if (next === stale) return;
  stale = next;
  $('#top').classList.toggle('stale', stale);
  $('#stale-note').hidden = !stale;
  if (stale) say('Code changed since this report');
  else if (current) say(...reportStatus);
}

let analysisRun;
function setAnalysisRun(run) {
  analysisRun = run;
  if (!run && document.activeElement === cancelAnalysisButton) analyzeButton.focus({ preventScroll: true });
  cancelAnalysisButton.hidden = !run;
}

function cancelAnalysis(message) {
  if (!analysisRun) return;
  analysisRun.cancel();
  setAnalysisRun(undefined);
  if (message) say(message);
}

async function run() {
  cancelAnalysis();
  cancelSandbox('');
  formatter.cancel();
  const text = source.value;
  if (!text.trim()) {
    showEmpty();
    say('Nothing to analyze yet');
    return false;
  }
  const job = startAnalysisRun({
    createWorker: () => new Worker(new URL('./analyze-worker.js', import.meta.url), { type: 'module' }),
    text,
  });
  setAnalysisRun(job);
  say('Analyzing');
  try {
    const report = await job.result;
    if (!report || analysisRun !== job || source.value !== text) return false;
    present(report, text);
    return true;
  } catch (error) {
    if (analysisRun !== job || source.value !== text) return false;
    // Never leave a previous script's report beside a failed run.
    showEmpty();
    say(error.message || 'The analysis could not start.', 'error');
    return false;
  } finally {
    if (analysisRun === job) setAnalysisRun(undefined);
  }
}

function present(report, text) {
  cancelFormat();
  current = report;
  analyzedText = text;
  renderRisk(report);
  renderSyntaxDiagnostics(report);
  renderFindings(report);
  renderIndicators(report);
  renderDecoded(report);
  renderReadable(report);
  reportActions.hidden = false;
  const kind = report.input.kind === 'html' ? `HTML with ${plural(report.input.scripts, 'script')}`
    : report.input.kind === 'javascript-url' ? 'javascript: URL' : 'Parsed';
  const unwrapped = report.input.unwrapped ? 'Unwrapped stored text · ' : '';
  const parsed = `${unwrapped}${report.metadata.parsed ? kind : report.metadata.diagnostics.at(-1) ?? 'Not parsed'}`;
  const sandbox = report.emulation
    ? ` · sandbox ${report.emulation.stopped === 'completed' ? 'run finished' : `stopped: ${report.emulation.stopped}`}, ${plural(report.emulation.events.length, 'action')}` : '';
  markStale();
  reportStatus = [`${parsed} · ${formatBytes(report.metadata.sourceBytes)} · ${plural(report.findings.length, 'finding')}${sandbox}`,
    report.metadata.parsed ? 'ok' : 'error'];
  say(...reportStatus);
  editor.classList.remove('scanning');
  void editor.offsetWidth;
  editor.classList.add('scanning');
  formatReadableLater(report);
}

// The readable panel shows the unformatted text at once. The formatter is large and can be slow on crafted
// input, so it runs in a worker that is ended at its deadline, or as soon as another report is shown or the
// box is cleared. Each piece replaces its unformatted text as it arrives; a failure leaves the text as it is.
const createFormatWorker = () => new Worker(new URL('./format-worker.js', import.meta.url), { type: 'module' });
let cancelFormat = () => {};
function formatReadableLater(report) {
  cancelFormat();
  if (!readableSources.has(report)) readableSources.set(report, report.deobfuscated);
  report.deobfuscated = readableSources.get(report);
  renderReadable(report);
  try {
    cancelFormat = startFormatRun({
      createWorker: createFormatWorker,
      deobfuscated: report.deobfuscated,
      inputKind: report.input.kind,
      options: $('#simplify-readable').checked ? {simplify: true} : undefined,
      onPiece: ({ index, code, scripts, readability }) => {
        if (current !== report) return;
        const { deobfuscated } = report;
        if (index === -1) {
          if (code === deobfuscated.code && !readability) {
            if (scripts) report.deobfuscated = { ...deobfuscated, scripts };
            return;
          }
          formattedMain.add(report);
          report.deobfuscated = { ...deobfuscated, code, ...(scripts && { scripts }), ...(readability && {readability}) };
        } else if (deobfuscated.layers[index]) {
          report.deobfuscated = { ...deobfuscated, layers: deobfuscated.layers.map((layer, at) => (at === index ? { ...layer, code, ...(readability && {readability}) } : layer)) };
        } else return;
        renderReadable(report);
      },
      onEnd: () => { cancelFormat = () => {}; },
    });
  } catch {
    // No worker: the unformatted readable text stays.
  }
}

$('#simplify-readable').addEventListener('change', () => {
  if (current) formatReadableLater(current);
});

// Emulation is opt-in. The sample runs in a WebAssembly interpreter hosted by a worker; the worker is
// ended from here if it does not answer, and the static report stays on screen.
let cancelSandbox = () => {};
async function emulateSource() {
  const text = source.value;
  if (!text.trim()) { run(); return; }
  cancelSandbox();
  if (!await run() || source.value !== text) return;
  const button = $('#emulate-button');
  button.disabled = true;
  say('Running in the sandbox');
  // The returned function is called when the text in the box stops being the text that is running:
  // the run is ended, not left to finish against a script that is no longer there.
  cancelSandbox = startSandboxRun({
    createWorker: () => new Worker(new URL('./emulate-worker.js', import.meta.url), { type: 'module' }),
    text,
    options: { ...referrerOption($('#referrer').value), variables: sandboxVariables() },
    currentText: () => source.value,
    onReport: (report) => present(report, text),
    onEnd: (message, state) => {
      cancelSandbox = () => {};
      button.disabled = false;
      if (message) say(message, state);
    },
  });
}
source.addEventListener('input', () => {
  const formatting = status.textContent === 'Formatting';
  // First, so that the reason a run was stopped is the message that stays.
  markStale();
  cancelAnalysis('Analysis stopped because the source changed.');
  cancelSandbox();
  formatter.cancel();
  discardCleanup();
  forgetCleanupUndo();
  if (formatting) say('Formatting stopped because the source changed');
});
watchSandboxSettings({ rows: $('#variable-rows'), addButton: $('#add-variable'), referrer: $('#referrer'), cancel: (message) => cancelSandbox(message) });

function load(text) {
  cancelSandbox();
  discardCleanup();
  forgetCleanupUndo();
  source.value = text;
  source.scrollTop = 0;
  run();
}

async function readFile(file) {
  if (!file) return;
  if (file.size > MAX_BYTES) { showEmpty(); say(`${file.name} is over the 2 MiB limit`, 'error'); return; }
  load(await file.text());
}

function download(name, type, text) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([text], { type }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

async function copy(text, done) {
  try {
    await navigator.clipboard.writeText(text);
    say(done, 'ok');
  } catch {
    say('The browser did not allow copying', 'error');
  }
}

function indicatorRows() {
  return reportIndicatorGroups(current, $('#defang').checked)
    .flatMap(({ label, items }) => items.map(({ value }) => [label, value]));
}

// A shared link carries the source in the fragment, which browsers never send to a server.
async function pack(text) {
  const stream = new Blob([text]).stream().pipeThrough(new CompressionStream('deflate-raw'));
  const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function unpack(packed) {
  const binary = atob(packed.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  const reader = stream.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_BYTES) { await reader.cancel(); throw new RangeError('The shared source is over the 2 MiB limit'); }
    chunks.push(value);
  }
  return new TextDecoder().decode(await new Blob(chunks).arrayBuffer());
}

analyzeButton.addEventListener('click', run);
cancelAnalysisButton.addEventListener('click', () => cancelAnalysis('Analysis cancelled.'));
$('#reanalyze-button').addEventListener('click', () => {
  // The button disappears with the notice, so focus goes to the control that does the same job.
  analyzeButton.focus({ preventScroll: true });
  run();
});
$('#emulate-button').addEventListener('click', emulateSource);
$('#sample-select').addEventListener('change', (event) => {
  if (SAMPLES[event.target.value]) load(SAMPLES[event.target.value]);
  event.target.value = '';
});
$('#clear-button').addEventListener('click', () => {
  cancelSandbox();
  source.value = '';
  showEmpty();
  say('Ready');
  history.replaceState(null, '', location.pathname);
  source.focus();
});
$('#file-button').addEventListener('click', () => $('#file-input').click());
$('#file-input').addEventListener('change', (event) => { readFile(event.target.files[0]); event.target.value = ''; });
editor.addEventListener('dragover', (event) => { event.preventDefault(); editor.classList.add('dropping'); });
editor.addEventListener('dragleave', () => editor.classList.remove('dropping'));
editor.addEventListener('drop', (event) => {
  event.preventDefault();
  editor.classList.remove('dropping');
  readFile(event.dataTransfer.files[0]);
});
const formatError = () => say('This source could not be formatted', 'error');
const formatter = editorFormatter({
  createWorker: createFormatWorker,
  currentText: () => source.value,
  apply: load,
  onError: formatError,
});
const cleaner = editorCleaner({
  createWorker: createFormatWorker,
  currentText: () => source.value,
  onPreview(result) {
    cleanupPreview = result;
    $('#clean-preview-source').value = result.code;
    $('#clean-summary').textContent = `${result.edits.length} copy escape(s) removed. ${result.syntaxErrors.length} syntax error(s) remain.${result.limited ? ' Cleanup reached its work limit.' : ''} The editor is unchanged. Braces and other syntax are not completed.`;
    $('#clean-preview-errors').replaceChildren(syntaxItems(result.syntaxErrors));
    $('#apply-clean').disabled = !result.changed;
    $('#clean-preview').hidden = false;
    say('Cleanup preview ready');
  },
  onError: message => say(message, 'error'),
});
$('#clean-button').addEventListener('click', () => {
  if (!source.value.trim()) return;
  cancelAnalysis();
  cancelSandbox();
  formatter.cancel();
  discardCleanup();
  say('Checking copy escapes');
  try { cleaner.start(); } catch { say('Cleanup could not start. The original source was kept.', 'error'); }
});
$('#cancel-clean').addEventListener('click', () => { discardCleanup(); say('Original source kept'); });
$('#apply-clean').addEventListener('click', () => {
  const result = cleanupPreview;
  if (!result || source.value !== result.original) { discardCleanup(); return; }
  cleanupUndo = {original: result.original, cleaned: result.code};
  source.value = result.code;
  discardCleanup();
  $('#undo-clean').hidden = false;
  markStale();
  if (source.value.trim()) run();
  else say('Cleanup applied. Source is empty; Undo cleanup restores the original.');
});
$('#undo-clean').addEventListener('click', () => {
  if (!cleanupUndo || source.value !== cleanupUndo.cleaned) { forgetCleanupUndo(); return; }
  source.value = cleanupUndo.original;
  forgetCleanupUndo();
  discardCleanup();
  markStale();
  run();
});
$('#format-button').addEventListener('click', () => {
  if (!source.value.trim()) return;
  cancelAnalysis();
  discardCleanup();
  say('Formatting');
  try {
    formatter.start();
  } catch {
    formatError();
  }
});
source.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) run();
});

$('#defang').addEventListener('change', () => { if (current) renderIndicators(current); });
$('#copy-indicators').addEventListener('click', () => {
  copy(indicatorRows().map((row) => row[1]).join('\n'), 'Indicators copied');
});
$('#csv-indicators').addEventListener('click', () => {
  const cell = (value) => `"${String(value).replace(/"/g, '""').replace(/^([=+\-@])/, "'$1")}"`;
  download('jsdecoder-indicators.csv', 'text/csv',
    [['type', 'value'], ...indicatorRows()].map((row) => row.map(cell).join(',')).join('\r\n'));
});
$('#copy-readable').addEventListener('click', () => {
  const { code, layers } = current.deobfuscated;
  copy([code, ...layers.map((layer) => `// via ${layer.via}, line ${layer.line}\n${layer.code}`)].filter(Boolean).join('\n\n'),
    'Readable source copied');
});
$('#download-report').addEventListener('click', () => {
  const report = $('#defang').checked ? defangedReport(current) : current;
  download('jsdecoder-report.json', 'application/json', JSON.stringify(report, null, 2));
});
$('#share-report').addEventListener('click', async () => {
  if (!('CompressionStream' in window)) { say('This browser cannot build share links', 'error'); return; }
  const packed = await pack(analyzedText);
  if (packed.length > MAX_SHARE) { say('This source is too large for a link. Download the report instead.', 'error'); return; }
  history.replaceState(null, '', `#src=${packed}`);
  copy(location.href, stale ? 'Link copied. It carries the previous version of the code, the one in this report.'
    : 'Link copied. The source travels inside the link and is never uploaded.');
});

// Rules are listed from the analyzer's own table, so the page cannot drift from the code.
const ruleList = $('#rule-list');
const ids = Object.keys(RULES);
$('#signals-title').textContent = `${ids.length} signals, one score`;
ruleList.replaceChildren(...[...new Set(ids.map((id) => RULES[id].category))].map((category) => {
  const group = el('div', 'rule-group');
  group.append(el('h3', '', category));
  const list = el('ul');
  for (const id of ids.filter((item) => RULES[item].category === category)) {
    const rule = RULES[id];
    const item = el('li');
    const head = el('div', 'rule-head');
    const severity = el('span', 'sev', rule.severity);
    severity.dataset.level = rule.severity;
    head.append(el('b', '', rule.title), el('span', 'num', `+${rule.points}`), severity);
    item.append(head, el('p', '', rule.description), el('code', '', rule.example));
    list.append(item);
  }
  group.append(list);
  return group;
}));

// The header links point inside the closed manual. Not every browser opens a disclosure for a fragment.
function openFor(hash) {
  const target = /^#[a-z]+$/.test(hash) && $(hash);
  const manual = target && target.closest('details');
  if (!manual || manual.open) return false;
  manual.open = true;
  return target;
}
document.addEventListener('click', (event) => {
  const link = event.target.closest('a[href^="#"]');
  if (link) openFor(link.getAttribute('href'));
});
openFor(location.hash)?.scrollIntoView?.();

// The board opens on a real report: a shared one if the link carries it, otherwise the bundled sample.
const shared = /^#src=([\w-]+)$/.exec(location.hash);
if (shared && 'DecompressionStream' in window) {
  unpack(shared[1]).then(load, () => { load(backdoor); say('The shared link could not be read; showing the sample', 'error'); });
} else {
  load(backdoor);
}

// Motion is switched on from here, so nothing is ever hidden if this script fails.
document.documentElement.classList.add('motion');
