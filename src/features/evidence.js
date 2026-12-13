import { evidenceSource, isLabMarked, parseHandoff } from '../data/cyber.js';
import { badge, escapeHtml, formatLabel, infoList, setMessage } from '../shared/ui.js';

const sourceNames = {
  simulation:'Simulation', fixture:'Replay fixture', lab:'Lab marked', recorded:'Imported recording',
};

export function mountEvidence(root, {initialEvidence,onChange}) {
  const byId = id => root.querySelector('#' + id);
  const fileInput = byId('evidence-files');
  const source = byId('evidence-source');
  const asset = byId('evidence-asset');
  const list = byId('evidence-list');
  const details = byId('evidence-detail');
  const msg = byId('evidence-message');
  let data = initialEvidence;
  let selectedId = '';

  function updateAssetOptions(preferred = asset.value) {
    const ids = new Set(data.runs.flatMap(run => [run.source,run.target]).filter(Boolean));
    if (preferred) ids.add(preferred);
    asset.innerHTML = '<option value="">All assets</option>' + [...ids].sort().map(id =>
      '<option value="' + escapeHtml(id) + '">' + escapeHtml(id) + '</option>').join('');
    asset.value = preferred;
  }

  function showRun(run) {
    if (!run) {
      details.innerHTML = '<p class="sub-text">Select a run to inspect its source, outcome and timeline.</p>';
      return;
    }
    const path = data.paths.find(item => item.run_id === run.run_id)?.path || run.path;
    const impact = data.impact.filter(item => item.run_id === run.run_id);
    const effects = Array.from(new Set(impact.flatMap(event =>
      [event.affected_asset,event.affected_account,event.affected_service]).filter(Boolean)));
    const timeline = impact.map(event => '<li><span class="mono">' + escapeHtml(event.timestamp || '—') +
      '</span> · ' + escapeHtml(formatLabel(event.state || 'Event')) + '</li>').join('');
    details.innerHTML = '<div class="detail-intro">' + badge(sourceNames[evidenceSource(run)],
      isLabMarked(run) ? 'ok' : 'quiet') + '<h3>' + escapeHtml(formatLabel(run.scenario)) + '</h3><span class="mono muted">' +
      escapeHtml(run.run_id) + '</span></div>' + infoList([
        ['Target',run.target || '—'],['Source',run.source || '—'],['Started',run.started_at || '—'],
        ['Recorded outcome',/^(true|false)$/i.test(String(run.success).trim()) ?
          (String(run.success).trim().toLowerCase() === 'true' ? 'Success' : 'Failed') : 'Unknown'],
        ['MITRE technique',run.technique_id || '—'],['Recorded path',path || 'Unreported'],
        ['Lab verification',isLabMarked(run) ? 'Marked in source record' : 'Pending'],
        ['Affected entities',effects.join(', ') || 'Unreported'],
      ]) + '<div class="detail-block"><h3>Impact timeline</h3>' +
      (timeline ? '<ol>' + timeline + '</ol>' : '<p class="sub-text">No impact events are linked to this run.</p>') + '</div>';
  }

  function render() {
    const matches = data.runs.filter(run => (source.value === 'all' || evidenceSource(run) === source.value) &&
      (!asset.value || run.target === asset.value || run.source === asset.value));
    if (!matches.some(run => run.run_id === selectedId)) selectedId = matches[0]?.run_id || '';
    byId('evidence-count').textContent = matches.length + (matches.length === 1 ? ' RUN' : ' RUNS');
    list.innerHTML = matches.map(run => '<button class="record-button" type="button" data-run="' +
      escapeHtml(run.run_id) + '" aria-pressed="' + (run.run_id === selectedId) + '"><span><b>' +
      escapeHtml(formatLabel(run.scenario)) + '</b><small>' + escapeHtml(run.target || 'No target') +
      ' · ' + escapeHtml(String(run.started_at || '').split('T')[0]) + '</small></span>' +
      badge(sourceNames[evidenceSource(run)],isLabMarked(run) ? 'ok' : 'quiet') + '</button>').join('') ||
      '<p class="empty">No records for this scope. Select all assets to browse the full handoff.</p>';
    showRun(matches.find(run => run.run_id === selectedId));
  }

  function selectAsset(id) {
    source.value = 'all';
    updateAssetOptions(id || '');
    selectedId = '';
    render();
  }

  function selectRun(id) {
    source.value = 'all';
    asset.value = '';
    selectedId = id || '';
    render();
    if (id && !data.runs.some(run => run.run_id === id)) {
      setMessage(msg,'The requested source run is missing from the active handoff.',false);
    } else {
      setMessage(msg,'',true);
    }
  }

  byId('evidence-import').addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', async () => {
    const files = Array.from(fileInput.files);
    fileInput.value = '';
    if (!files.length) return;
    try {
      const entries = await Promise.all(files.map(async file => [file.name,await file.text()]));
      data = parseHandoff(new Map(entries));
      setMessage(msg,'Loaded ' + data.runs.length + ' runs from the supplied handoff.',true);
      source.value = 'all';
      updateAssetOptions('');
      render();
      onChange(data);
    } catch (error) {
      setMessage(msg,escapeHtml(error.message),false);
    }
  });
  source.addEventListener('change',render);
  asset.addEventListener('change',render);
  list.addEventListener('click', event => {
    const control = event.target.closest('[data-run]');
    if (!control) return;
    selectedId = control.dataset.run;
    render();
    Array.from(list.querySelectorAll('[data-run]')).find(item => item.dataset.run === selectedId)?.focus({preventScroll:true});
  });
  updateAssetOptions('');
  render();
  return {selectAsset,selectRun};
}
