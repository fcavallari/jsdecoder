import { analyze } from '../src/index.js';
import './style.css';

const source = document.querySelector('#source');
const result = document.querySelector('#result');
const status = document.querySelector('#status');
const risk = document.querySelector('#risk');
const score = document.querySelector('#score');
const findings = document.querySelector('#findings');

document.querySelector('#analyze-button').addEventListener('click', () => {
  try {
    const report = analyze(source.value);
    status.textContent = 'Analysis complete';
    risk.textContent = report.risk;
    risk.dataset.level = report.risk;
    score.textContent = `${report.score}/100`;
    findings.replaceChildren(...report.findings.map((item) => {
      const node = document.createElement('li');
      node.innerHTML = `<b>${item.severity}</b> ${item.title}<small>${item.description}</small>`;
      return node;
    }));
    document.querySelector('#indicators').textContent = JSON.stringify(report.indicators, null, 2);
    document.querySelector('#decoded').textContent = report.decodedStrings.map((item) => item.decoded).join('\n\n') || 'None';
    result.hidden = false;
  } catch (error) { status.textContent = error.message; }
});
document.querySelector('#clear-button').addEventListener('click', () => { source.value = ''; result.hidden = true; status.textContent = 'Ready'; });
