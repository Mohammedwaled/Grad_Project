import { escapeHtml, formatNumber, setMessage } from '../../shared/ui.js';
import { normalizeSession, parseSessionCsv } from './model.js';
import { renderPipeline } from './view.js';

const PAGE_SIZE = 25;
const REQUIRED_SESSION_COLUMNS = ['session_id', 'attacker', 'target', 'scenario', 'label'];

export function mountPipeline(root, { defaultReport, defaultSessions, onChange }) {
  const byId = id => root.querySelector('#' + id);
  const body = byId('pl-body');
  const message = byId('pl-msg');
  const sessionFile = byId('pl-csv-file');
  const reportFile = byId('pl-report-file');
  let report = defaultReport;
  let sessions = defaultSessions;
  let filter = 'all';
  let limit = PAGE_SIZE;

  function render() {
    renderPipeline(body, { report, sessions, filter, limit });
  }

  function updateSessions(rows, note) {
    sessions = rows;
    filter = 'all';
    limit = PAGE_SIZE;
    setMessage(message, note, true);
    render();
    onChange(sessions);
  }

  root.addEventListener('click', event => {
    const filterButton = event.target.closest('[data-pl-filter]');
    if (filterButton) {
      filter = filterButton.dataset.plFilter;
      limit = PAGE_SIZE;
      render();
    } else if (event.target.closest('[data-pl-more]')) {
      limit += PAGE_SIZE;
      render();
    }
  });
  byId('pl-csv-btn').addEventListener('click', () => sessionFile.click());
  byId('pl-report-btn').addEventListener('click', () => reportFile.click());

  sessionFile.addEventListener('change', async () => {
    const [file] = sessionFile.files;
    sessionFile.value = '';
    if (!file) return;
    try {
      const { head, rows } = parseSessionCsv(await file.text());
      const missing = REQUIRED_SESSION_COLUMNS.filter(column => !head.includes(column));
      if (missing.length) {
        setMessage(message, '<b>This doesn’t look like features.csv.</b><br>Missing columns: ' +
          missing.map(escapeHtml).join(', '), false);
        return;
      }
      if (!rows.length) {
        setMessage(message, 'This CSV has a header but no rows.', false);
        return;
      }
      updateSessions(rows.map(normalizeSession),
        'Loaded ' + formatNumber(rows.length) + ' sessions from “' + escapeHtml(file.name) + '”.');
    } catch {
      setMessage(message, 'Could not read this CSV file.', false);
    }
  });

  reportFile.addEventListener('change', async () => {
    const [file] = reportFile.files;
    reportFile.value = '';
    if (!file) return;
    try {
      const value = JSON.parse(await file.text());
      if (!value?.cleaning || typeof value.cleaning !== 'object' || !Array.isArray(value.feature_columns)) {
        setMessage(message, '<b>This doesn’t look like report.json.</b><br>It should contain “cleaning” and “feature_columns”.', false);
        return;
      }
      report = value;
      setMessage(message, 'Loaded “' + escapeHtml(file.name) + '” successfully.', true);
      render();
    } catch {
      setMessage(message, 'This file isn’t valid JSON.', false);
    }
  });

  byId('pl-reset-btn').addEventListener('click', () => {
    report = defaultReport;
    updateSessions(defaultSessions, 'Showing the project pipeline data.');
  });

  updateSessions(defaultSessions,
    'Showing the project’s pipeline output (features.csv + report.json), loaded automatically. Load a file to replace it.');
}
