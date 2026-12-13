import { parseComparison } from '../data/cyber.js';
import { badge, escapeHtml, infoList, setMessage, surface } from '../shared/ui.js';

function edgeLabel(edge) {
  if (!edge) return 'Unconfigured';
  return edge.source + ' → ' + edge.target + ' · ' + (edge.protocol || '—') + '/' + edge.port;
}
function decisionList(edges) {
  return [...new Set(edges.map(edge => edge.status))].join(', ') || 'UNCONFIGURED';
}

export function mountComparison(root, {initialReport,onChange}) {
  const byId = id => root.querySelector('#' + id);
  const body = byId('comparison-body');
  const fileInput = byId('comparison-file');
  const message = byId('comparison-message');
  let report = initialReport;
  let asset = '';

  function rows() {
    const matches = report.connection_changes.filter(change => !asset ||
      [...change.before,...change.after].some(edge => edge.source === asset || edge.target === asset));
    if (!matches.length) {
      return '<p class="empty">No configured access changes in this scope.</p>';
    }
    return '<div class="tw-scroll"><table class="tw-table"><thead><tr><th scope="col">Connection</th>' +
      '<th scope="col">Before</th><th scope="col">After</th></tr></thead><tbody>' + matches.map(change => {
        const before = decisionList(change.before);
        const after = decisionList(change.after);
        return '<tr><td>' + escapeHtml(edgeLabel(change.after[0] || change.before[0])) +
          '</td><td>' + badge(before,before.includes('DENY') ? 'warn' : 'quiet') +
          '</td><td>' + badge(after,after.includes('DENY') ? 'warn' : 'ok') + '</td></tr>';
      }).join('') + '</tbody></table></div>';
  }

  function render() {
    if (!report) {
      body.innerHTML = surface('No comparison loaded','<p class="empty">Import the security_comparison.json export from Cyber.</p>');
      return;
    }
    const panels = ['before','after'].map(side => {
      const count = report[side].reachability.summary;
      return surface(side === 'before' ? 'Before / baseline' : 'After / proposed','<div class="comparison-metrics"><div><span>Allowed links</span><strong>' +
        count.allowed + '</strong></div><div><span>Denied links</span><strong>' + count.denied +
        '</strong></div></div><div class="surface-body">' + infoList([
          ['Network',report[side].network_name || '—'],['Invalid links',count.invalid],
        ]) + '</div>');
    }).join('');
    const checks = report.policy_checks || [];
    const checksMarkup = checks.map(check => '<div class="data-row"><div><b>' + escapeHtml(check.id) +
      '</b><small>Expected ' + escapeHtml(check.expected.before) + ' → ' + escapeHtml(check.expected.after) +
      ' · Actual ' + escapeHtml(check.actual.before) + ' → ' + escapeHtml(check.actual.after) + '</small></div>' +
      badge(check.passed ? 'Passed' : 'Mismatch',check.passed ? 'ok' : 'warn') + '</div>').join('');
    body.innerHTML = '<div class="comparison-controls"><div>' + badge(report.source || 'Imported config comparison') +
      (report.change_label ? ' <span class="mono muted">' + escapeHtml(report.change_label) + '</span>' : '') +
      '</div>' + (asset ? '<button type="button" class="button button--secondary" data-clear-asset>Clear asset scope · ' +
      escapeHtml(asset) + '</button>' : '') + '</div><div class="compare-grid">' + panels + '</div>' +
      surface('Changed connections',rows(),'comparison-changes') +
      (checksMarkup ? surface('Policy checks',checksMarkup,'comparison-changes') : '') +
      '<p class="sub-text detail-block">This report compares configuration decisions. Lab verification and impact are tracked in Evidence.</p>';
  }

  byId('comparison-import').addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', async () => {
    const [file] = fileInput.files;
    fileInput.value = '';
    if (!file) return;
    try {
      report = {...parseComparison(await file.text()),source:'Imported config comparison'};
      asset = '';
      render();
      setMessage(message,'Opened “' + escapeHtml(file.name) + '”.',true);
      onChange(report);
    } catch (error) {
      setMessage(message,escapeHtml(error.message),false);
    }
  });
  body.addEventListener('click', event => {
    if (!event.target.closest('[data-clear-asset]')) return;
    asset = '';
    render();
  });
  render();
  return {selectAsset(value) { asset = value || ''; render(); }};
}
