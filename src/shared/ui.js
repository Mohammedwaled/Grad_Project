const htmlEntities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' };

export function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"]/g, character => htmlEntities[character]);
}

export function formatLabel(value) {
  return String(value ?? '').replace(/_/g, ' ').replace(/\b\w/g, character => character.toUpperCase());
}

export function formatNumber(value) {
  return Number(value).toLocaleString('en-US');
}

export function setMessage(element, html, success) {
  element.className = html ? (success ? 'ok-box' : 'error-box') : 'hidden';
  element.innerHTML = html || '';
}

export function badge(value, tone = 'quiet') {
  return '<span class="badge badge--' + tone + '">' + escapeHtml(value) + '</span>';
}

export function infoList(items) {
  return '<dl class="info-list">' + items.map(([label, value]) =>
    '<div><dt>' + escapeHtml(label) + '</dt><dd>' + escapeHtml(value ?? '—') + '</dd></div>').join('') + '</dl>';
}

export function dataRow(title, description, status, tone) {
  return '<div class="data-row"><div><b>' + escapeHtml(title) + '</b><small>' + escapeHtml(description) +
    '</small></div>' + badge(status, tone) + '</div>';
}

export function surface(title, body, className = '') {
  return '<article class="surface ' + className + '"><header class="surface-heading"><h2>' + escapeHtml(title) +
    '</h2></header>' + body + '</article>';
}
