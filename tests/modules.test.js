import assert from 'node:assert/strict';
import test from 'node:test';

import { listVulnerabilities, validateNetwork } from '../src/data/network.js';
import { normalizeSession, parseSessionCsv } from '../src/features/pipeline/model.js';
import { escapeHtml } from '../src/shared/ui.js';

test('network validation works without a DOM and checks referenced devices and ports', () => {
  const network = {
    devices: [{ id: 'fixture', ports: [80], services: [{ name: 'fixture-service', port: 80 }] }],
    connections: [],
  };
  assert.deepEqual(validateNetwork(network), []);
  assert.equal(validateNetwork({
    ...network, connections: [{ source: 'fixture', target: 'missing', port: 0 }],
  }).length, 2);
  assert.deepEqual(listVulnerabilities(network.devices[0]), []);
});

test('session model preserves a quoted label and normalizes numeric fields', () => {
  const csv = 'session_id,start_time,scenario,label,n_events,n_unique_ports\n' +
    '17,2026-12-14T10:00:00Z,"example, event",1,2,0';
  const { rows } = parseSessionCsv(csv);
  const session = normalizeSession(rows[0]);
  assert.equal(session.scenario, 'example, event');
  assert.equal(session.session_id, 17);
  assert.equal(session.n_events, 2);
  assert.equal(session.start_time, '2026-12-14T10:00:00');
});

test('shared rendering helper escapes text used in HTML attributes and content', () => {
  assert.equal(escapeHtml('"<fixture>&'), '&quot;&lt;fixture&gt;&amp;');
});
