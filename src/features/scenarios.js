import { badge, escapeHtml, formatLabel, infoList, surface } from '../shared/ui.js';

function options(values) {
  return values.map(([value,label]) => '<option value="' + escapeHtml(value) + '">' +
    escapeHtml(label) + '</option>').join('');
}

export function mountScenarios(root, {catalog, savedScan, onEvidence}) {
  const byId = id => root.querySelector('#' + id);
  const family = byId('sc-family');
  const technique = byId('sc-technique');
  const source = byId('sc-attacker');
  const target = byId('sc-target');
  const details = byId('sc-info');
  const result = byId('sc-result');
  const match = row => savedScan?.technique_id === row.attack_technique;

  function current() {
    return catalog.find(row => row.attack_name === family.value && row.attack_technique === technique.value);
  }

  function describe() {
    const row = current();
    result.replaceChildren();
    if (!row) {
      details.innerHTML = '<p class="sub-text">There is no technique in the selected family.</p>';
      return;
    }
    details.innerHTML = '<div class="detail-intro">' +
      badge(row.in_lab ? 'Lab marked' : match(row) ? 'Saved simulation' : 'Catalog entry',row.in_lab ? 'ok' : 'quiet') +
      '<h3>' + escapeHtml(row.technique_name) + '</h3></div>' + infoList([
        ['MITRE ID',row.attack_technique],['Tactic',formatLabel(String(row.attack_tactic || '').replace(/-/g,' '))],
        ['Stage',row.kill_chain_stage],['Kind',row.is_subtechnique ? 'Sub-technique' : 'Technique']
      ]);
  }

  function renderTechniques() {
    const rows = catalog.filter(row => row.attack_name === family.value);
    technique.innerHTML = options(rows.map(row => [row.attack_technique,row.attack_technique + ' · ' + row.technique_name]));
    const saved = rows.find(match);
    if (saved) technique.value = saved.attack_technique;
    describe();
  }

  function replaceOptions(select, values, preferred) {
    const previous = select.value;
    select.innerHTML = options(values);
    if (values.some(([value]) => value === previous)) select.value = previous;
    else if (values.some(([value]) => value === preferred)) select.value = preferred;
  }

  function renderInputs({network,sessions,isProjectNetwork}) {
    const preferredTarget = isProjectNetwork ? savedScan?.target : null;
    if (network) replaceOptions(target, network.devices.map(device => [device.id,device.id]),preferredTarget);
    const sources = [...new Set([savedScan?.attacker,...sessions.map(session => session.attacker)].filter(Boolean))];
    replaceOptions(source,sources.map(id => [id,id]),savedScan?.attacker);
    describe();
  }

  function showResult() {
    const row = current();
    if (!row || !match(row) || target.value !== savedScan.target || source.value !== savedScan.attacker) {
      result.innerHTML = surface('No matching saved result','<p class="empty">Choose a technique, source and asset with a saved simulation, or review the full Evidence list.</p>','detail-block');
      return;
    }
    const entries = savedScan.results || [];
    const rows = entries.map(entry => '<tr><td class="mono">' + escapeHtml(entry.port) + '</td><td>' +
      badge(entry.state,entry.state === 'open' ? 'warn' : 'quiet') + '</td><td>' +
      escapeHtml(entry.latency_ms) + ' ms</td></tr>').join('');
    result.innerHTML = surface('Saved simulation',
      '<div class="surface-body">' + infoList([['Run',savedScan.run_id || 'Saved record'],
      ['Recorded at',savedScan.timestamp],['Target',savedScan.target],['Checks recorded',entries.length]]) +
      '<div class="detail-block"><button type="button" data-review-run class="button button--secondary">Review this evidence</button></div></div>' +
      '<div class="tw-scroll"><table class="tw-table"><thead><tr><th scope="col">Port</th><th scope="col">State</th><th scope="col">Latency</th></tr></thead><tbody>' +
      rows + '</tbody></table></div>','detail-block');
  }

  family.innerHTML = options([...new Set(catalog.map(row => row.attack_name))].map(name => [name,name]));
  const savedFamily = catalog.find(match)?.attack_name;
  if (savedFamily) family.value = savedFamily;
  renderTechniques();
  family.addEventListener('change', renderTechniques);
  for (const field of [technique, source, target]) field.addEventListener('change', describe);
  byId('sc-run').addEventListener('click', showResult);
  result.addEventListener('click', event => {
    if (event.target.closest('[data-review-run]')) onEvidence(savedScan.run_id);
  });
  return {renderInputs};
}
