import assert from 'node:assert/strict';
import test from 'node:test';

import { evidenceSource, isLabMarked, parseComparison, parseCyberCsv, parseHandoff, parseModelOutputs } from '../src/data/cyber.js';
import { cyberSnapshot } from '../src/data/cyber-snapshot.js';

test('Cyber CSV preserves quoted commas, escaped quotes and embedded line breaks', () => {
  assert.deepEqual(parseCyberCsv('\uFEFFrun_id,note\r\nr1,"a, ""b""\r\nc"\r\n'), {
    header:['run_id','note'], rows:[['r1','a, "b"\r\nc']],
  });
  assert.throws(() => parseCyberCsv('id,note\nr1,"unfinished'), /unclosed/i);
});

test('handoff checks orphan records and preserves evidence classifications', () => {
  const groundTruth = 'run_id,scenario,label,success,target,started_at,in_lab\n' +
    'fixture-replay-a,brute_force,attack,False,fixture,2026-12-14,True\n' +
    'lab-a,port_scanning,attack,True,asset,2026-12-14,True';
  const source = new Map([['ground_truth_v1.csv',groundTruth]]);
  const {runs} = parseHandoff(source);
  assert.equal(evidenceSource(runs[0]),'fixture');
  assert.equal(isLabMarked(runs[0]),false);
  assert.equal(evidenceSource(runs[1]),'lab');
  source.set('impact_records.csv','run_id,timestamp,state,impact_evidence\nunknown,2026-12-14,sample,reported');
  assert.throws(() => parseHandoff(source),/missing Ground Truth/);
});

test('bundled Cyber outputs have matching IDs and a valid static comparison', () => {
  const {network,graph,evidence,comparison,scenarioScan} = cyberSnapshot;
  assert.equal(graph.network_name,network.network_name);
  assert.equal(graph.nodes.length,network.devices.length);
  assert.ok(evidence.runs.some(run => run.run_id === scenarioScan.run_id));
  assert.equal(evidence.runs.filter(isLabMarked).length,0);
  assert.ok(parseComparison(JSON.stringify(comparison)).connection_changes.length > 0);
  assert.throws(() => parseComparison('{"connection_changes":[]}'),/summary/);
});

test('only model-supplied predictions and confidence are accepted', () => {
  const [model] = parseModelOutputs('{"models":[{"name":"sample","prediction":"Review","run_id":"r1"}]}');
  assert.equal(model.confidence,null);
  assert.equal(model.runId,'r1');
  assert.throws(() => parseModelOutputs('{"models":[{"name":"sample","prediction":"Review","confidence":1.9}]}'),/confidence/);
});
