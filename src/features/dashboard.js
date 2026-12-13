import { evidenceSource, isLabMarked } from '../data/cyber.js';
import { listVulnerabilities } from '../data/network.js';
import { dataRow, formatLabel } from '../shared/ui.js';

export function renderDashboard({network,evidence,sessions,models,comparison}) {
  if (!network) return;
  const set = (id,value) => document.getElementById(id).textContent = value;
  set('kpi-assets',network.devices.length);
  set('kpi-connections',network.connections.length);
  set('kpi-vulns',network.devices.reduce((count,asset) => count + listVulnerabilities(asset).length,0));
  set('kpi-verified',evidence.runs.filter(isLabMarked).length);
  const coverage = new Map();
  for (const run of evidence.runs) {
    if (run.label !== 'attack') continue;
    const sources = coverage.get(run.scenario) || new Set();
    sources.add(evidenceSource(run));
    coverage.set(run.scenario,sources);
  }
  const coverageMarkup = Array.from(coverage, ([name,sources]) => {
    const type = sources.has('lab') ? 'Lab marked' : sources.has('simulation') ? 'Simulation' :
      sources.has('recorded') ? 'Recording' : 'Replay fixture';
    return dataRow(formatLabel(name),'Ground Truth is available',type,sources.has('lab') ? 'ok' : 'quiet');
  }).join('') || '<p class="empty">No scenario records in the current handoff.</p>';
  document.getElementById('coverage-summary').innerHTML = coverageMarkup;
  document.getElementById('data-summary').innerHTML =
    dataRow('Session features',sessions.length + ' rows loaded',sessions.length ? 'Available' : 'Pending',sessions.length ? 'ok' : 'warn') +
    dataRow('What-If','Configuration decision comparison',comparison ? 'Available' : 'Pending',comparison ? 'ok' : 'warn') +
    dataRow('AI model outputs',models.length ? models.length + ' results imported' : 'Awaiting output from the AI team',
      models.length ? 'Imported' : 'Pending',models.length ? 'ok' : 'warn');
}
