const requiredRunFields = ['run_id', 'scenario', 'label', 'success', 'target', 'started_at', 'in_lab'];
const requiredImpactFields = ['run_id', 'timestamp', 'state', 'impact_evidence'];

export function parseCyberCsv(content) {
  const text = content.replace(/^\uFEFF/, '');
  const rows = [];
  let columns = [];
  let field = '';
  let quoted = false;
  function finishRow() {
    columns.push(field);
    if (columns.some(value => value !== '')) rows.push(columns);
    columns = [];
    field = '';
  }

  for (let index = 0; index < text.length; index++) {
    const character = text[index];
    if (character === '"') {
      if (quoted && text[index + 1] === '"') {
        field += '"';
        index++;
      } else {
        quoted = !quoted;
      }
    } else if (!quoted && character === ',') {
      columns.push(field);
      field = '';
    } else if (!quoted && (character === '\n' || character === '\r')) {
      finishRow();
      if (character === '\r' && text[index + 1] === '\n') index++;
    } else {
      field += character;
    }
  }
  if (quoted) throw new Error('The CSV has an unclosed quoted field.');
  if (field !== '' || columns.length) finishRow();
  return {header: rows.shift() || [], rows};
}

function readRows(content, required, filename) {
  const {header, rows} = parseCyberCsv(content);
  if (new Set(header).size !== header.length || required.some(field => !header.includes(field))) {
    throw new Error(filename + ' has missing or duplicate columns.');
  }
  return rows.map((cells, index) => {
    if (cells.length !== header.length) throw new Error(filename + ' row ' + (index + 2) + ' has the wrong number of columns.');
    return Object.fromEntries(header.map((name, column) => [name, cells[column]]));
  });
}

function readPaths(content) {
  if (!content) return [];
  const result = JSON.parse(content);
  if (!Array.isArray(result?.paths) || result.paths.some(row =>
    !row || typeof row.run_id !== 'string' || typeof row.path !== 'string')) {
    throw new Error('recorded_paths.json needs a paths array with run_id and path.');
  }
  return result.paths;
}

export function isLabMarked(run) {
  return !String(run.run_id || '').startsWith('fixture-replay-') && run.origin !== 'fixture' &&
    /^(true|1)$/i.test(String(run.in_lab || '').trim());
}

export function evidenceSource(run) {
  if (String(run.run_id || '').startsWith('fixture-replay-') || run.origin === 'fixture') return 'fixture';
  if (isLabMarked(run)) return 'lab';
  return run.origin === 'simulation' ? 'simulation' : 'recorded';
}

export function parseHandoff(files) {
  const filename = 'ground_truth_v1.csv';
  if (!files.has(filename)) throw new Error('Select ground_truth_v1.csv with optional impact_records.csv and recorded_paths.json.');
  const runs = readRows(files.get(filename), requiredRunFields, filename);
  if (!runs.length) throw new Error('The Ground Truth export contains no runs.');
  const ids = new Set();
  for (const run of runs) {
    if (!run.run_id.trim() || ids.has(run.run_id)) throw new Error('Ground Truth needs unique, non-empty run IDs.');
    if (!run.scenario.trim() || !['attack', 'benign'].includes(run.label)) {
      throw new Error('Each Ground Truth row needs a scenario and a supported label.');
    }
    ids.add(run.run_id);
  }
  const impactName = 'impact_records.csv';
  const impact = files.has(impactName) ? readRows(files.get(impactName), requiredImpactFields, impactName) : [];
  const paths = readPaths(files.get('recorded_paths.json'));
  if ([...impact, ...paths].some(row => !ids.has(row.run_id))) {
    throw new Error('An impact or path entry references a missing Ground Truth run.');
  }
  return {runs, impact, paths};
}

export function parseComparison(content) {
  const report = JSON.parse(content);
  if (!report || !Array.isArray(report.connection_changes)) throw new Error('Select security_comparison.json from the Cyber exporter.');
  for (const name of ['before', 'after']) {
    const side = report[name]?.reachability?.summary;
    if (!side || ['allowed','denied','invalid'].some(key => !Number.isInteger(side[key]) || side[key] < 0)) {
      throw new Error('The comparison is missing a valid ' + name + ' reachability summary.');
    }
  }
  if (report.connection_changes.some(change => !change || !Array.isArray(change.before) ||
      !Array.isArray(change.after) || [...change.before, ...change.after].some(edge =>
        !edge || !Number.isInteger(edge.port) || typeof edge.source !== 'string' ||
        typeof edge.target !== 'string' || typeof edge.status !== 'string'))) {
    throw new Error('The comparison contains an invalid connection change.');
  }
  if (report.policy_checks !== undefined && (!Array.isArray(report.policy_checks) ||
      report.policy_checks.some(check => !check || typeof check.id !== 'string' ||
        typeof check.passed !== 'boolean' || !check.actual || !check.expected))) {
    throw new Error('The comparison contains an invalid policy check.');
  }
  return report;
}

export function parseModelOutputs(content) {
  const data = JSON.parse(content);
  if (!Array.isArray(data?.models) || !data.models.length) throw new Error('The file must contain a non-empty models array.');
  return data.models.map((entry, index) => {
    if (!entry || typeof entry.name !== 'string' || !entry.name.trim() ||
        typeof entry.prediction !== 'string' || !entry.prediction.trim() ||
        (entry.confidence != null && (typeof entry.confidence !== 'number' ||
          !Number.isFinite(entry.confidence) || entry.confidence < 0 || entry.confidence > 1))) {
      throw new Error('Model row ' + (index + 1) + ' needs a name, prediction, and optional confidence between 0 and 1.');
    }
    return {
      name: entry.name.trim(), prediction: entry.prediction.trim(),
      confidence: entry.confidence ?? null,
      runId: typeof entry.run_id === 'string' ? entry.run_id : '',
      explanation: typeof entry.explanation === 'string' ? entry.explanation : '',
    };
  });
}
