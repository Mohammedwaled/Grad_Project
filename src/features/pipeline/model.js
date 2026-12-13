function splitCsvLine(line) {
  const columns = [];
  let value = '';
  let quoted = false;
  for (let index = 0; index < line.length; index++) {
    const character = line[index];
    if (quoted && character === '"' && line[index + 1] === '"') {
      value += '"';
      index++;
    } else if (character === '"') {
      quoted = !quoted;
    } else if (character === ',' && !quoted) {
      columns.push(value);
      value = '';
    } else {
      value += character;
    }
  }
  columns.push(value);
  return columns;
}

export function parseSessionCsv(text) {
  const lines = text.trim().split(/\r?\n/);
  const head = splitCsvLine(lines.shift()).map(column => column.trim());
  const rows = lines.filter(line => line.trim()).map(line => {
    const values = splitCsvLine(line);
    return Object.fromEntries(head.map((column, index) => [column, values[index] ?? '']));
  });
  return { head, rows };
}

export function normalizeSession(row) {
  return {
    session_id: Number(row.session_id),
    start_time: (row.start_time || '').slice(0, 19),
    attacker: row.attacker,
    target: row.target,
    target_type: row.target_type || '',
    scenario: row.scenario,
    technique_id: row.technique_id || '',
    n_events: Number(row.n_events),
    n_unique_ports: Number(row.n_unique_ports),
    open_ratio: Number(row.open_ratio),
    event_rate: Number(row.event_rate),
    label: Number(row.label),
  };
}
