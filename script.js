// ===================== Sign In =====================
// - إيميل جديد: بيتسجل (الإيميل + الباسورد) وبيدخل على طول
// - إيميل مسجل قبل كده: بنقارن الباسورد، لو غلط بيظهر إيرور
const USERS_KEY = 'twinsec_users';

const errorBox = document.getElementById('error-message');
const loginForm = document.getElementById('login-form');

function showMsg(text) {
  errorBox.className = 'error-box';
  errorBox.innerText = text;
}
function hideMsg() {
  errorBox.className = 'error-box hidden';
  errorBox.innerText = '';
}

// ---------- التخزين (localStorage) ----------
function readUsers() {
  try { return JSON.parse(localStorage.getItem(USERS_KEY)) || {}; }
  catch (e) { return {}; }
}
function writeUsers(users) {
  localStorage.setItem(USERS_KEY, JSON.stringify(users));
}

// ---------- الفحوصات ----------
function normalizeEmail(email) {
  return email.trim().toLowerCase();
}
// لازم يحتوي على @ ودومين صحيح
function emailError(email) {
  if (!email.includes('@')) return 'Error: Email must contain "@".';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return 'Error: Invalid email format (example: name@gmail.com).';
  return null;
}
// 6 حروف على الأقل + حرف كابيتال + رقم (بنطبقها على الحساب الجديد بس)
function passwordError(pass) {
  if (pass.length < 6) return 'Error: Password must be at least 6 characters.';
  if (!/[A-Z]/.test(pass)) return 'Error: Password must contain at least one capital letter.';
  if (!/\d/.test(pass)) return 'Error: Password must contain at least one number.';
  return null;
}

// تشفير الباسورد بدل ما يتخزن زي ما هو
async function hashPassword(email, pass) {
  const bytes = new TextEncoder().encode(email + ':' + pass);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ---------- Sign In ----------
loginForm.addEventListener('submit', async function(e) {
  e.preventDefault();
  const email = normalizeEmail(document.getElementById('username').value);
  const pass = document.getElementById('password').value;

  const eErr = emailError(email);
  if (eErr) return showMsg(eErr);
  if (!pass) return showMsg('Error: Please enter your password.');

  const users = readUsers();
  const hash = await hashPassword(email, pass);

  if (users[email]) {
    // مستخدم قديم: لازم الباسورد يطابق اللي اتسجل
    if (users[email] !== hash) return showMsg('Error: Incorrect email or password.');
  } else {
    // مستخدم جديد: نفحص الباسورد ونسجله
    const pErr = passwordError(pass);
    if (pErr) return showMsg(pErr);
    users[email] = hash;
    writeUsers(users);
  }

  hideMsg();
  document.getElementById('password').value = '';
  document.getElementById('login-page').classList.add('hidden');
  document.getElementById('dashboard-page').classList.remove('hidden');
});

// تسجيل الخروج
function logout() {
  document.getElementById('dashboard-page').classList.add('hidden');
  document.getElementById('login-page').classList.remove('hidden');
  document.getElementById('password').value = '';
}

// التنقل بين التبويبات
function switchTab(tabName, event) {
  const navItems = document.querySelectorAll('.nav-item');
  navItems.forEach(item => item.classList.remove('active'));

  document.getElementById('tab-dashboard').classList.add('hidden');
  document.getElementById('tab-network').classList.add('hidden');
  document.getElementById('tab-pipeline').classList.add('hidden');
  document.getElementById('tab-scenarios').classList.add('hidden');
  document.getElementById('tab-ai').classList.add('hidden');
  document.getElementById('tab-whatif').classList.add('hidden');
  document.getElementById('tab-reports').classList.add('hidden');

  if (tabName === 'dashboard') {
    document.getElementById('tab-dashboard').classList.remove('hidden');
    document.getElementById('current-module-title').innerText = 'MODULE: DASHBOARD';
  } else if (tabName === 'network') {
    document.getElementById('tab-network').classList.remove('hidden');
    document.getElementById('current-module-title').innerText = 'MODULE: NETWORK CONFIGURATION';
  } else if (tabName === 'pipeline') {
    document.getElementById('tab-pipeline').classList.remove('hidden');
    document.getElementById('current-module-title').innerText = 'MODULE: DATA PIPELINE';
  } else if (tabName === 'scenarios') {
    document.getElementById('tab-scenarios').classList.remove('hidden');
    document.getElementById('current-module-title').innerText = 'MODULE: ATTACK SCENARIOS';
  } else if (tabName === 'ai') {
    document.getElementById('tab-ai').classList.remove('hidden');
    document.getElementById('current-module-title').innerText = 'MODULE: AI PREDICTIONS & RISK';
  } else if (tabName === 'whatif') {
    document.getElementById('tab-whatif').classList.remove('hidden');
    document.getElementById('current-module-title').innerText = 'MODULE: WHAT-IF ANALYSIS';
  } else if (tabName === 'reports') {
    document.getElementById('tab-reports').classList.remove('hidden');
    document.getElementById('current-module-title').innerText = 'MODULE: SECURITY REPORTS';
  }

  event.currentTarget.classList.add('active');
}

// ===================== Digital Twin (Network Config tab) =====================
const SEV_COLOR = { critical: '#f87171', high: '#fbbf24', medium: '#60a5fa', low: '#34d399' };
let twin = null, twTab = 'devices', twSel = null, twQuery = '';

function twEsc(s) {
  return String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}
function twPretty(s) { return twEsc(String(s).replace(/_/g, ' ')); }
function twDev(id) { return twin.devices.find(d => d.id === id) || { id: id }; }
function twVulns(d) {
  return (d.services || []).flatMap(s =>
    (s.vulnerabilities || []).map(v => Object.assign({ service: s.name, port: s.port }, v)));
}
function twSeverity(cvss) { return cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low'; }
function twBadge(level, text) { return '<span class="badge tw-crit-' + twEsc(level) + '">' + twEsc(text || level) + '</span>'; }

function setBox(id, html, ok) {
  const box = document.getElementById(id);
  if (!html) { box.className = 'hidden'; box.innerHTML = ''; return; }
  box.className = ok ? 'ok-box' : 'error-box';
  box.innerHTML = html;
}

// فحص ملف network.json قبل العرض (نفس قواعد الـ schema بتاعة الـ pipeline)
function twValidate(c) {
  if (!c || !Array.isArray(c.devices) || !c.devices.length || !Array.isArray(c.connections)) {
    return ['File must contain a non-empty "devices" array and a "connections" array.'];
  }
  const errs = new Set(), ids = new Set();
  const badPort = p => !Number.isInteger(p) || p < 1 || p > 65535;
  c.devices.forEach(d => {
    if (!d.id) errs.add('A device has no "id".');
    else if (ids.has(d.id)) errs.add('Duplicate device id: ' + d.id);
    ids.add(d.id);
    (d.ports || []).concat((d.services || []).map(s => s.port)).forEach(p => {
      if (badPort(p)) errs.add('Invalid port ' + p + ' on ' + d.id + ' (must be 1-65535).');
    });
  });
  c.connections.forEach(x => {
    if (!ids.has(x.source) || !ids.has(x.target)) errs.add('Connection ' + x.source + ' → ' + x.target + ' uses an unknown device.');
    if (badPort(x.port)) errs.add('Invalid port ' + x.port + ' in connection ' + x.source + ' → ' + x.target + '.');
  });
  return Array.from(errs);
}

function twLoad(c, note) {
  const errs = twValidate(c);
  if (errs.length) {
    setBox('twin-msg', '<b>This file can’t be used.</b><br>' + errs.slice(0, 5).map(twEsc).join('<br>'), false);
    return;
  }
  twin = c; twSel = null; twQuery = '';
  setBox('twin-msg', note, true);
  const vulns = c.devices.reduce((n, d) => n + twVulns(d).length, 0);
  document.getElementById('tw-meta').innerText =
    (c.network_name || 'Network') + ' · ' + c.devices.length + ' devices · ' + c.connections.length + ' connections · ' + vulns + ' vulnerabilities';
  twDetail();
  twRender();
  refreshDashboard();
}

function twReadFile(file) {
  if (!file) return;
  const r = new FileReader();
  r.onload = () => {
    try { twLoad(JSON.parse(r.result), 'Loaded “' + twEsc(file.name) + '” successfully.'); }
    catch (e) { setBox('twin-msg', 'This file isn’t valid JSON. Check for a missing comma or bracket.', false); }
  };
  r.readAsText(file);
}

function twRender() {
  document.querySelectorAll('.tw-tab').forEach(t => t.classList.toggle('active', t.dataset.twTab === twTab));
  const v = document.getElementById('tw-view');
  if (twTab === 'devices') {
    v.innerHTML = '<input type="text" class="custom-input tw-search" id="tw-search" placeholder="Search devices" value="' + twEsc(twQuery) + '">' +
      '<div class="tw-scroll"><table class="tw-table"><thead><tr><th>Device</th><th>Type</th><th>Criticality</th><th>Ports</th><th>Vulnerabilities</th></tr></thead><tbody id="tw-list"></tbody></table></div>';
    twList();
    document.getElementById('tw-search').addEventListener('input', e => { twQuery = e.target.value.toLowerCase(); twList(); });
  } else if (twTab === 'connections') {
    v.innerHTML = '<div class="tw-scroll"><table class="tw-table"><thead><tr><th>Source</th><th>Target</th><th>Port</th><th>Protocol</th></tr></thead><tbody>' +
      (twin.connections.map(c =>
        '<tr data-id="' + twEsc(c.source) + '"><td>' + twEsc(c.source) + '</td><td>' + twEsc(c.target) +
        '</td><td><code>' + twEsc(c.port) + '</code></td><td>' + twEsc(c.protocol) + '</td></tr>').join('') ||
        '<tr><td colspan="4">No connections in this network.</td></tr>') + '</tbody></table></div>';
  } else {
    twGraph(v);
  }
}

function twList() {
  const rows = twin.devices.filter(d => (d.id + d.type).toLowerCase().includes(twQuery));
  document.getElementById('tw-list').innerHTML = rows.length ? rows.map(d => {
    const v = twVulns(d), max = v.reduce((m, x) => Math.max(m, x.cvss), 0);
    return '<tr data-id="' + twEsc(d.id) + '" class="' + (twSel === d.id ? 'sel' : '') + '"><td><code>' + twEsc(d.id) + '</code></td><td>' + twPretty(d.type) +
      '</td><td>' + twBadge(d.criticality) + '</td><td>' + ((d.ports || []).map(twEsc).join(', ') || '<span class="tw-none">None</span>') +
      '</td><td>' + (v.length ? twBadge(twSeverity(max), v.length + ' · max CVSS ' + max.toFixed(1)) : '<span class="tw-none">None</span>') + '</td></tr>';
  }).join('') : '<tr><td colspan="5">No devices match your search.</td></tr>';
}

function twGraph(v) {
  const W = 620, H = 380, cx = W / 2, cy = H / 2, n = twin.devices.length, R = n === 2 ? 190 : 140, pos = {};
  twin.devices.forEach((d, i) => {
    const t = n === 2 ? Math.PI * (i + 1) : 2 * Math.PI * i / n - Math.PI / 2;
    pos[d.id] = [cx + R * Math.cos(t), cy + R * Math.sin(t)];
  });
  const edges = twin.connections.filter(c => c.source !== c.target);
  v.innerHTML = '<div class="tw-scroll"><svg class="tw-svg" viewBox="0 0 ' + W + ' ' + H + '" width="100%">' +
    '<defs><marker id="tw-ar" viewBox="0 0 10 10" refX="22" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="#64748b"/></marker></defs>' +
    edges.map(c => {
      const a = pos[c.source], b = pos[c.target];
      const hl = twSel && (c.source === twSel || c.target === twSel);
      return '<line class="edge ' + (hl ? 'hl' : '') + '" x1="' + a[0] + '" y1="' + a[1] + '" x2="' + b[0] + '" y2="' + b[1] + '" marker-end="url(#tw-ar)"/>' +
        '<text x="' + ((a[0] + b[0]) / 2) + '" y="' + ((a[1] + b[1]) / 2 - 8) + '" text-anchor="middle">' + twEsc(c.protocol) + ' ' + twEsc(c.port) + '</text>';
    }).join('') +
    twin.devices.map(d =>
      '<g data-id="' + twEsc(d.id) + '"><circle class="node ' + (twSel === d.id ? 'sel' : '') + '" cx="' + pos[d.id][0] + '" cy="' + pos[d.id][1] +
      '" r="20" stroke="' + (SEV_COLOR[d.criticality] || '#60a5fa') + '"/><text x="' + pos[d.id][0] + '" y="' + (pos[d.id][1] + 38) + '" text-anchor="middle">' + twEsc(d.id) + '</text></g>'
    ).join('') + '</svg></div><p class="sub-text">Arrows go from source to target. Node outline color shows device criticality.</p>';
}

function twDetail() {
  const d = document.getElementById('tw-detail');
  if (!twSel) { d.innerHTML = '<h4>Device details</h4><p class="sub-text">Select a device to see its services, vulnerabilities and connections.</p>'; return; }
  const dev = twDev(twSel);
  const none = '<div class="tw-none">None</div>';
  const list = (arr, f) => arr.length ? arr.map(f).join('') : none;
  const vulns = twVulns(dev);
  d.innerHTML = '<h4>' + twEsc(dev.id) + '</h4><p class="sub-text">' + twPretty(dev.type || '') + '</p>' + twBadge(dev.criticality || 'low') +
    '<h5>Services</h5>' + list(dev.services || [], s =>
      '<div class="tw-row"><span>' + twEsc(s.name) + (s.version ? ' <span class="tw-none">' + twEsc(s.version) + '</span>' : '') + '</span><code>' + twEsc(s.port) + '/' + twEsc(s.protocol) + '</code></div>') +
    '<h5>Vulnerabilities</h5>' + list(vulns, v =>
      '<div class="tw-vuln"><div class="tw-row"><code>' + twEsc(v.id) + '</code>' + twBadge(twSeverity(v.cvss), 'CVSS ' + Number(v.cvss).toFixed(1)) + '</div>' +
      (v.description ? '<div class="tw-none">' + twEsc(v.description) + '</div>' : '') + '</div>') +
    '<h5>Outgoing connections</h5>' + list(twin.connections.filter(c => c.source === twSel), c =>
      '<div class="tw-row"><span>→ ' + twEsc(c.target) + '</span><code>' + twEsc(c.port) + '/' + twEsc(c.protocol) + '</code></div>') +
    '<h5>Incoming connections</h5>' + list(twin.connections.filter(c => c.target === twSel), c =>
      '<div class="tw-row"><span>← ' + twEsc(c.source) + '</span><code>' + twEsc(c.port) + '/' + twEsc(c.protocol) + '</code></div>');
}

function twPick(id) { twSel = id; twRender(); twDetail(); }

document.getElementById('browse-btn').addEventListener('click', () => document.getElementById('twin-file').click());
document.getElementById('twin-file').addEventListener('change', e => { twReadFile(e.target.files[0]); e.target.value = ''; });
document.getElementById('reset-twin-btn').addEventListener('click', () => twLoad(TWINSEC_DATA.network, 'Showing the project network.'));
const twZone = document.getElementById('upload-zone');
twZone.addEventListener('dragover', e => { e.preventDefault(); twZone.classList.add('drag'); });
twZone.addEventListener('dragleave', () => twZone.classList.remove('drag'));
twZone.addEventListener('drop', e => { e.preventDefault(); twZone.classList.remove('drag'); twReadFile(e.dataTransfer.files[0]); });
document.querySelectorAll('.tw-tab').forEach(t => t.addEventListener('click', () => { twTab = t.dataset.twTab; twRender(); }));
document.getElementById('tw-view').addEventListener('click', e => {
  const el = e.target.closest('[data-id]');
  if (el) twPick(el.dataset.id);
});

// ===================== Data Pipeline tab =====================
let plReport = null, plSessions = [], plFilter = 'all', plShown = 25;

function plPretty(s) { return String(s).replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()); }
function plFmt(n) { return Number(n).toLocaleString('en-US'); }

// قراءة CSV بسيط (بيدعم القيم اللي جواها علامات تنصيص)
function plSplit(line) {
  const out = []; let cur = '', q = false;
  for (const ch of line) {
    if (ch === '"') q = !q;
    else if (ch === ',' && !q) { out.push(cur); cur = ''; }
    else cur += ch;
  }
  out.push(cur);
  return out;
}
function plParseCsv(text) {
  const lines = text.trim().split(/\r?\n/);
  const head = plSplit(lines.shift()).map(h => h.trim());
  return { head: head, rows: lines.filter(l => l.trim()).map(l => {
    const cells = plSplit(l), o = {};
    head.forEach((h, i) => { o[h] = cells[i] === undefined ? '' : cells[i]; });
    return o;
  }) };
}
function plSession(o) {
  return {
    session_id: +o.session_id, start_time: (o.start_time || '').slice(0, 19), attacker: o.attacker, target: o.target,
    target_type: o.target_type || '', scenario: o.scenario, technique_id: o.technique_id || '',
    n_events: +o.n_events, n_unique_ports: +o.n_unique_ports, open_ratio: +o.open_ratio, event_rate: +o.event_rate, label: +o.label
  };
}

function plRender() {
  const s = plSessions, att = s.filter(x => x.label === 1), ben = s.length - att.length, tot = Math.max(1, s.length);
  const c = plReport && plReport.cleaning;
  const kpi = (label, val, icon, cls) =>
    '<div class="kpi-card"><div><p>' + label + '</p><h3>' + val + '</h3></div><i class="fa-solid ' + icon + ' ' + cls + '"></i></div>';
  const bar = (label, text, pct, color) =>
    '<div class="pl-bar-row"><div class="pl-bar-head"><span>' + label + '</span><span>' + text + '</span></div><div class="pl-bar"><span style="width:' + Math.min(100, pct) + '%;background:' + color + '"></span></div></div>';

  let html = '<div class="kpi-grid pl-section">' +
    kpi('Sessions', plFmt(s.length), 'fa-layer-group', 'icon-blue') +
    kpi('Attack Sessions', plFmt(att.length), 'fa-bug', 'icon-red') +
    kpi('Benign Sessions', plFmt(ben), 'fa-circle-check', 'icon-emerald') +
    kpi('Clean Events', c ? plFmt(c.rows_out) : '—', 'fa-broom', 'icon-amber') + '</div>';

  const byScn = {};
  att.forEach(x => { byScn[x.scenario] = (byScn[x.scenario] || 0) + 1; });
  const issues = c ? Object.keys(c).filter(k => k !== 'rows_in' && k !== 'rows_out') : [];
  const maxIssue = Math.max(1, ...issues.map(k => c[k]));

  html += '<div class="dashboard-sections">';
  html += c ? '<div class="card-box flex-2"><h3>Data Cleaning</h3><p class="sub-text">' + plFmt(c.rows_in) + ' raw events in → ' + plFmt(c.rows_out) +
    ' clean events out (' + plFmt(c.rows_in - c.rows_out) + ' removed)</p>' +
    issues.map(k => bar(plPretty(k), plFmt(c[k]), c[k] / maxIssue * 100, '#fbbf24')).join('') + '</div>'
    : '<div class="card-box flex-2"><h3>Data Cleaning</h3><p class="sub-text">Load report.json to see the cleaning counts.</p></div>';
  html += '<div class="card-box flex-1"><h3>Class Balance</h3><p class="sub-text">label 0 = benign, label 1 = attack</p>' +
    bar('Benign (0)', plFmt(ben) + ' · ' + (ben / tot * 100).toFixed(1) + '%', ben / tot * 100, '#34d399') +
    bar('Attack (1)', plFmt(att.length) + ' · ' + (att.length / tot * 100).toFixed(1) + '%', att.length / tot * 100, '#f87171') +
    (Object.keys(byScn).length ? '<h5 class="pl-subhead">Attack scenarios</h5>' + Object.keys(byScn).map(k =>
      '<div class="tw-row"><span>' + twEsc(plPretty(k)) + '</span><code>' + plFmt(byScn[k]) + '</code></div>').join('') : '') + '</div>';
  html += '</div>';

  // جدول الـ sessions
  const rows = plFilter === 'attack' ? att : plFilter === 'benign' ? s.filter(x => x.label === 0) : s;
  const fbtn = (key, label, n) => '<button type="button" class="tw-tab ' + (plFilter === key ? 'active' : '') + '" data-pl-filter="' + key + '">' + label + ' (' + plFmt(n) + ')</button>';
  html += '<div class="card-box pl-section"><h3>Sessions (features.csv)</h3><p class="sub-text">One row per session — this is the dataset the models train on.</p>' +
    '<div class="tw-tabs">' + fbtn('all', 'All', s.length) + fbtn('attack', 'Attack', att.length) + fbtn('benign', 'Benign', ben) + '</div>' +
    '<div class="tw-scroll"><table class="tw-table"><thead><tr><th>Session</th><th>Start time</th><th>Attacker → Target</th><th>Scenario</th><th>Technique</th><th>Events</th><th>Ports</th><th>Label</th></tr></thead><tbody>' +
    (rows.slice(0, plShown).map(x =>
      '<tr><td><code>' + x.session_id + '</code></td><td>' + twEsc(x.start_time) + '</td><td>' + twEsc(x.attacker) + ' → ' + twEsc(x.target) + '</td><td>' + twEsc(plPretty(x.scenario)) +
      '</td><td>' + (x.technique_id ? '<code>' + twEsc(x.technique_id) + '</code>' : '<span class="tw-none">—</span>') + '</td><td>' + x.n_events + '</td><td>' + x.n_unique_ports +
      '</td><td>' + (x.label === 1 ? '<span class="badge badge-danger">Attack</span>' : '<span class="badge badge-success">Benign</span>') + '</td></tr>').join('') ||
      '<tr><td colspan="8">No sessions to show. Load features.csv or use the project data.</td></tr>') +
    '</tbody></table></div>' +
    (rows.length > plShown ? '<button type="button" class="btn-secondary-sm" data-pl-more="1" style="margin-left:0">Show more (' + plFmt(rows.length - plShown) + ' left)</button>' : '') + '</div>';

  // الـ features اللي بتتدرب عليها الموديلز
  if (plReport && Array.isArray(plReport.feature_columns)) {
    html += '<div class="card-box pl-section"><h3>Model Features</h3><p class="sub-text">Train on the solid columns with <code>' + twEsc(plReport.target_column || 'label') +
      '</code> as the target. Dashed columns are metadata only — using them would leak the label.</p><div class="pl-chips">' +
      plReport.feature_columns.map(f => '<span class="pl-chip">' + twEsc(f) + '</span>').join('') +
      (plReport.metadata_columns || []).map(f => '<span class="pl-chip meta">' + twEsc(f) + '</span>').join('') + '</div></div>';
  }
  document.getElementById('pl-body').innerHTML = html;
}

function plSetSessions(rows) { plSessions = rows; plFilter = 'all'; plShown = 25; }

document.getElementById('tab-pipeline').addEventListener('click', e => {
  const f = e.target.closest('[data-pl-filter]');
  if (f) { plFilter = f.dataset.plFilter; plShown = 25; plRender(); return; }
  if (e.target.closest('[data-pl-more]')) { plShown += 25; plRender(); }
});
document.getElementById('pl-csv-btn').addEventListener('click', () => document.getElementById('pl-csv-file').click());
document.getElementById('pl-report-btn').addEventListener('click', () => document.getElementById('pl-report-file').click());

document.getElementById('pl-csv-file').addEventListener('change', e => {
  const file = e.target.files[0]; e.target.value = '';
  if (!file) return;
  const r = new FileReader();
  r.onload = () => {
    try {
      const parsed = plParseCsv(r.result);
      const need = ['session_id', 'attacker', 'target', 'scenario', 'label'].filter(h => !parsed.head.includes(h));
      if (need.length) return setBox('pl-msg', '<b>This doesn’t look like features.csv.</b><br>Missing columns: ' + need.map(twEsc).join(', '), false);
      if (!parsed.rows.length) return setBox('pl-msg', 'This CSV has a header but no rows.', false);
      plSetSessions(parsed.rows.map(plSession));
      setBox('pl-msg', 'Loaded ' + plFmt(parsed.rows.length) + ' sessions from “' + twEsc(file.name) + '”.', true);
      plRender(); refreshDashboard();
    } catch (err) { setBox('pl-msg', 'Could not read this CSV file.', false); }
  };
  r.readAsText(file);
});
document.getElementById('pl-report-file').addEventListener('change', e => {
  const file = e.target.files[0]; e.target.value = '';
  if (!file) return;
  const r = new FileReader();
  r.onload = () => {
    try {
      const rep = JSON.parse(r.result);
      if (!rep || typeof rep.cleaning !== 'object' || !Array.isArray(rep.feature_columns)) {
        return setBox('pl-msg', '<b>This doesn’t look like report.json.</b><br>It should contain “cleaning” and “feature_columns”.', false);
      }
      plReport = rep;
      setBox('pl-msg', 'Loaded “' + twEsc(file.name) + '” successfully.', true);
      plRender();
    } catch (err) { setBox('pl-msg', 'This file isn’t valid JSON.', false); }
  };
  r.readAsText(file);
});
document.getElementById('pl-reset-btn').addEventListener('click', () => {
  plReport = TWINSEC_DATA.report; plSetSessions(TWINSEC_DATA.sessions);
  setBox('pl-msg', 'Showing the project pipeline data.', true);
  plRender(); refreshDashboard();
});

// ===================== Dashboard KPIs from the real data =====================
function refreshDashboard() {
  scFillTargets();
  if (twin) {
    const v = twin.devices.reduce((n, d) => n + twVulns(d).length, 0);
    document.getElementById('kpi-assets').innerText = twin.devices.length + ' Nodes';
    document.getElementById('kpi-vulns').innerText = v + ' Found';
  }
  const att = plSessions.filter(x => x.label === 1);
  if (att.length) {
    document.getElementById('kpi-scenarios').innerText = new Set(att.map(x => x.scenario)).size + ' Executed';
    const recent = att.slice().sort((a, b) => b.start_time.localeCompare(a.start_time)).slice(0, 3);
    document.getElementById('recent-sims').innerHTML = recent.map(x =>
      '<li><div><strong>' + twEsc(plPretty(x.scenario)) + (x.technique_id ? ' (' + twEsc(x.technique_id) + ')' : '') + '</strong><span>' +
      twEsc(x.attacker) + ' → ' + twEsc(x.target) + ' · ' + x.n_events + ' events · ' + x.n_unique_ports + ' ports</span></div><span class="badge badge-danger">Attack</span></li>').join('');
  }
}

// تحميل بيانات المشروع أول ما الصفحة تفتح
twLoad(TWINSEC_DATA.network, 'Showing the project’s network.json (loaded automatically). Upload a file above to replace it.');
plReport = TWINSEC_DATA.report;
plSetSessions(TWINSEC_DATA.sessions);
setBox('pl-msg', 'Showing the project’s pipeline output (features.csv + report.json), loaded automatically. Load a file to replace it.', true);
plRender();
refreshDashboard();

// ===================== Attack Scenarios tab (MITRE catalog + port scan log) =====================
const scCatalog = TWINSEC_DATA.catalog || [];
const scScan = TWINSEC_DATA.portScan || null;
function scEl(id) { return document.getElementById(id); }
function scOpt(v, t) { return '<option value="' + twEsc(v) + '">' + twEsc(t) + '</option>'; }

// التكنيك اللي عليه سجل محاكاة فعلي، أو اتعلّم in_lab في الكتالوج
function scDone(r) { return r.in_lab || (!!scScan && r.attack_technique === scScan.technique_id); }
function scSelected() {
  return scCatalog.find(r => r.attack_name === scEl('sc-family').value && r.attack_technique === scEl('sc-technique').value);
}

function scFillFamilies() {
  const names = Array.from(new Set(scCatalog.map(r => r.attack_name)));
  scEl('sc-family').innerHTML = names.map(n =>
    scOpt(n, n + ' (' + scCatalog.filter(r => r.attack_name === n).length + ' techniques)')).join('') || '<option>No catalog loaded</option>';
}
function scFillTechniques() {
  const list = scCatalog.filter(r => r.attack_name === scEl('sc-family').value);
  scEl('sc-technique').innerHTML = list.map(r =>
    scOpt(r.attack_technique, (r.is_subtechnique ? '↳ ' : '') + r.attack_technique + ' — ' + r.technique_name + (scDone(r) ? '   ✓ simulated' : ''))).join('');
  const done = list.find(scDone);
  if (done) scEl('sc-technique').value = done.attack_technique;
  scShowInfo();
}
function scShowInfo() {
  const r = scSelected();
  scEl('sc-result').innerHTML = '';
  if (!r) { scEl('sc-info').innerHTML = ''; return; }
  const item = (l, v) => '<div class="sc-item"><span>' + l + '</span><strong>' + v + '</strong></div>';
  scEl('sc-info').innerHTML =
    item('Tactic', twEsc(plPretty(r.attack_tactic.replace(/-/g, ' '))) + ' (' + twEsc(r.tactic_id) + ')') +
    item('Kill-chain stage', twEsc(r.kill_chain_stage)) +
    item('Type', r.is_subtechnique ? 'Sub-technique of ' + twEsc(r.parent_id) : 'Technique') +
    item('Lab status', scDone(r) ? '<span class="badge badge-success">Simulated in lab</span>' : '<span class="badge tw-crit-medium">Not simulated yet</span>');
}

// الأجهزة والمهاجمين بييجوا من بيانات الشبكة والـ sessions الحقيقية
function scFillTargets() {
  const t = document.getElementById('sc-target'), a = document.getElementById('sc-attacker');
  if (!t || !a) return;
  const keepT = t.value, keepA = a.value;
  if (twin) t.innerHTML = twin.devices.map(d => scOpt(d.id, d.id + ' (' + String(d.type).replace(/_/g, ' ') + ')')).join('');
  const attackers = Array.from(new Set(plSessions.filter(s => s.label === 1).map(s => s.attacker)));
  if (!attackers.includes('external-attacker')) attackers.unshift('external-attacker');
  a.innerHTML = attackers.map(x => scOpt(x, x)).join('');
  if (keepT && Array.from(t.options).some(o => o.value === keepT)) t.value = keepT;
  if (keepA && Array.from(a.options).some(o => o.value === keepA)) a.value = keepA;
}

function scRun() {
  const r = scSelected(), box = scEl('sc-result');
  if (!r) return;
  const target = scEl('sc-target').value, attacker = scEl('sc-attacker').value;
  const note = (title, text) => { box.innerHTML = '<div class="card-box pl-section"><h3>' + title + '</h3><p class="sub-text">' + text + '</p></div>'; };

  if (!scScan || r.attack_technique !== scScan.technique_id) {
    return note('No saved simulation',
      twEsc(r.attack_technique) + ' (' + twEsc(r.technique_name) + ') is in the MITRE catalog, but the lab has no simulation results for it yet.' +
      (scScan ? ' Right now only <code>' + twEsc(scScan.technique_id) + '</code> (' + twEsc(scScan.technique) + ') has results.' : ''));
  }
  const cmd = 'python src/attacks/port_scan.py --target ' + target + ' --attacker ' + attacker + ' --technique ' + r.attack_technique;
  if (scScan.target !== target) {
    return note('No saved results for ' + twEsc(target),
      'The saved scan is for <code>' + twEsc(scScan.target) + '</code>. To create one for <code>' + twEsc(target) + '</code>, run this in the Cyber project, then rebuild data.js with make_data.py:<br><code>' + twEsc(cmd) + '</code>');
  }
  const res = scScan.results, open = res.filter(x => x.state === 'open');
  const kpi = (label, val, icon, cls) => '<div class="kpi-card"><div><p>' + label + '</p><h3>' + val + '</h3></div><i class="fa-solid ' + icon + ' ' + cls + '"></i></div>';
  box.innerHTML = '<div class="card-box pl-section"><h3>Simulation result: ' + twEsc(plPretty(scScan.scenario)) + '</h3>' +
    '<p class="sub-text">' + twEsc(scScan.attacker) + ' → ' + twEsc(scScan.target) + ' · ' + twEsc(scScan.technique_id) + ' ' + twEsc(scScan.technique) + ' · run at ' + twEsc(scScan.timestamp) + ' (saved log)</p>' +
    '<div class="kpi-grid">' +
      kpi('Ports scanned', res.length, 'fa-magnifying-glass', 'icon-blue') +
      kpi('Open ports found', open.length, 'fa-door-open', 'icon-red') +
      kpi('Attacker result', open.length ? 'Success' : 'Failed', open.length ? 'fa-triangle-exclamation' : 'fa-shield', open.length ? 'icon-red' : 'icon-emerald') +
      kpi('Open', open.map(x => x.port).join(', ') || 'none', 'fa-network-wired', 'icon-amber') +
    '</div>' +
    '<div class="tw-scroll"><table class="tw-table"><thead><tr><th>Port</th><th>State</th><th>Latency (ms)</th></tr></thead><tbody>' +
    res.map(x => '<tr><td><code>' + x.port + '</code></td><td>' +
      (x.state === 'open' ? '<span class="badge badge-danger">open</span>' : '<span class="badge tw-crit-medium">closed</span>') +
      '</td><td>' + x.latency_ms + '</td></tr>').join('') + '</tbody></table></div></div>';
}

scEl('sc-family').addEventListener('change', scFillTechniques);
scEl('sc-technique').addEventListener('change', scShowInfo);
scEl('sc-run').addEventListener('click', scRun);
scFillFamilies();
scFillTechniques();
scFillTargets();
