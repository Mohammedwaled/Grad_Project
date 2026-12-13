import { escapeHtml, formatLabel, formatNumber } from '../../shared/ui.js';

export function renderPipeline(container, { report, sessions, filter, limit }) {
  const s = sessions, att = s.filter(x => x.label === 1), ben = s.length - att.length, tot = Math.max(1, s.length);
  const c = report && report.cleaning;
  const kpi = (label, val, icon, cls) =>
    '<div class="kpi-card"><div><p>' + label + '</p><h3>' + val + '</h3></div><i class="fa-solid ' + icon + ' ' + cls + '"></i></div>';
  const bar = (label, text, pct, color) =>
    '<div class="pl-bar-row"><div class="pl-bar-head"><span>' + label + '</span><span>' + text + '</span></div><div class="pl-bar"><span style="width:' + Math.min(100, pct) + '%;background:' + color + '"></span></div></div>';

  let html = '<div class="kpi-grid pl-section">' +
    kpi('Sessions', formatNumber(s.length), 'fa-layer-group', 'icon-blue') +
    kpi('Attack Sessions', formatNumber(att.length), 'fa-bug', 'icon-red') +
    kpi('Benign Sessions', formatNumber(ben), 'fa-circle-check', 'icon-emerald') +
    kpi('Clean Events', c ? formatNumber(c.rows_out) : '—', 'fa-broom', 'icon-amber') + '</div>';

  const byScn = {};
  att.forEach(x => { byScn[x.scenario] = (byScn[x.scenario] || 0) + 1; });
  const issues = c ? Object.keys(c).filter(k => k !== 'rows_in' && k !== 'rows_out') : [];
  const maxIssue = Math.max(1, ...issues.map(k => c[k]));

  html += '<div class="dashboard-sections">';
  html += c ? '<div class="card-box flex-2"><h3>Data Cleaning</h3><p class="sub-text">' + formatNumber(c.rows_in) + ' raw events in → ' + formatNumber(c.rows_out) +
    ' clean events out (' + formatNumber(c.rows_in - c.rows_out) + ' removed)</p>' +
    issues.map(k => bar(escapeHtml(formatLabel(k)), formatNumber(c[k]), c[k] / maxIssue * 100, 'var(--blue)')).join('') + '</div>'
    : '<div class="card-box flex-2"><h3>Data Cleaning</h3><p class="sub-text">Load report.json to see the cleaning counts.</p></div>';
  html += '<div class="card-box flex-1"><h3>Class Balance</h3><p class="sub-text">label 0 = benign, label 1 = attack</p>' +
    bar('Benign (0)', formatNumber(ben) + ' · ' + (ben / tot * 100).toFixed(1) + '%', ben / tot * 100, 'var(--mint)') +
    bar('Attack (1)', formatNumber(att.length) + ' · ' + (att.length / tot * 100).toFixed(1) + '%', att.length / tot * 100, 'var(--amber)') +
    (Object.keys(byScn).length ? '<h5 class="pl-subhead">Attack scenarios</h5>' + Object.keys(byScn).map(k =>
      '<div class="tw-row"><span>' + escapeHtml(formatLabel(k)) + '</span><code>' + formatNumber(byScn[k]) + '</code></div>').join('') : '') + '</div>';
  html += '</div>';

  // جدول الـ sessions
  const rows = filter === 'attack' ? att : filter === 'benign' ? s.filter(x => x.label === 0) : s;
  const fbtn = (key, label, n) => '<button type="button" class="tw-tab ' + (filter === key ? 'active' : '') + '" data-pl-filter="' + key + '">' + label + ' (' + formatNumber(n) + ')</button>';
  html += '<div class="card-box pl-section"><h3>Sessions (features.csv)</h3><p class="sub-text">One row per session — this is the dataset the models train on.</p>' +
    '<div class="tw-tabs">' + fbtn('all', 'All', s.length) + fbtn('attack', 'Attack', att.length) + fbtn('benign', 'Benign', ben) + '</div>' +
    '<div class="tw-scroll"><table class="tw-table"><thead><tr><th>Session</th><th>Start time</th><th>Attacker → Target</th><th>Scenario</th><th>Technique</th><th>Events</th><th>Ports</th><th>Label</th></tr></thead><tbody>' +
    (rows.slice(0, limit).map(x =>
      '<tr><td><code>' + x.session_id + '</code></td><td>' + escapeHtml(x.start_time) + '</td><td>' + escapeHtml(x.attacker) + ' → ' + escapeHtml(x.target) + '</td><td>' + escapeHtml(formatLabel(x.scenario)) +
      '</td><td>' + (x.technique_id ? '<code>' + escapeHtml(x.technique_id) + '</code>' : '<span class="tw-none">—</span>') + '</td><td>' + x.n_events + '</td><td>' + x.n_unique_ports +
      '</td><td>' + (x.label === 1 ? '<span class="badge badge-danger">Attack</span>' : '<span class="badge badge-success">Benign</span>') + '</td></tr>').join('') ||
      '<tr><td colspan="8">No sessions to show. Load features.csv or use the project data.</td></tr>') +
    '</tbody></table></div>' +
    (rows.length > limit ? '<button type="button" class="btn-secondary-sm" data-pl-more="1" style="margin-left:0">Show more (' + formatNumber(rows.length - limit) + ' left)</button>' : '') + '</div>';

  // الـ features اللي بتتدرب عليها الموديلز
  if (report && Array.isArray(report.feature_columns)) {
    html += '<div class="card-box pl-section"><h3>Model Features</h3><p class="sub-text">Train on the solid columns with <code>' + escapeHtml(report.target_column || 'label') +
      '</code> as the target. Dashed columns are metadata only — using them would leak the label.</p><div class="pl-chips">' +
      report.feature_columns.map(f => '<span class="pl-chip">' + escapeHtml(f) + '</span>').join('') +
      (report.metadata_columns || []).map(f => '<span class="pl-chip meta">' + escapeHtml(f) + '</span>').join('') + '</div></div>';
  }
  container.innerHTML = html;
}
