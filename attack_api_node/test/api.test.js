import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { AttackStore } from '../src/store.js';
import { Syncer } from '../src/sync.js';
import { createApp } from '../src/app.js';
import * as ingest from '../src/ingest.js';

const S = (id, type, name, eid, extra = {}) => ({
  type, id, name, external_references: [{ source_name: 'mitre-attack', external_id: eid, url: `https://attack.mitre.org/x/${eid}` }], ...extra,
});
const kcp = (...t) => t.map((p) => ({ kill_chain_name: 'mitre-attack', phase_name: p }));
const rel = (id, rt, s, d) => ({ type: 'relationship', id, relationship_type: rt, source_ref: s, target_ref: d });

const OBJS = [
  S('x-mitre-tactic--1', 'x-mitre-tactic', 'Initial Access', 'TA0001', { x_mitre_shortname: 'initial-access' }),
  S('x-mitre-tactic--2', 'x-mitre-tactic', 'Credential Access', 'TA0006', { x_mitre_shortname: 'credential-access' }),
  S('x-mitre-tactic--3', 'x-mitre-tactic', 'Persistence', 'TA0003', { x_mitre_shortname: 'persistence' }),
  S('x-mitre-tactic--4', 'x-mitre-tactic', 'Privilege Escalation', 'TA0004', { x_mitre_shortname: 'privilege-escalation' }),
  S('x-mitre-matrix--1', 'x-mitre-matrix', 'M', 'M1', { tactic_refs: ['x-mitre-tactic--1', 'x-mitre-tactic--3', 'x-mitre-tactic--4', 'x-mitre-tactic--2'] }),
  S('attack-pattern--1', 'attack-pattern', 'Brute Force', 'T1110', { kill_chain_phases: kcp('credential-access'), x_mitre_platforms: ['Linux', 'Windows'] }),
  S('attack-pattern--2', 'attack-pattern', 'Password Guessing', 'T1110.001', { x_mitre_is_subtechnique: true, kill_chain_phases: kcp('credential-access'), x_mitre_platforms: ['Linux'] }),
  S('attack-pattern--3', 'attack-pattern', 'Valid Accounts', 'T1078', { kill_chain_phases: kcp('persistence', 'initial-access', 'privilege-escalation') }),
  S('attack-pattern--4', 'attack-pattern', 'Old Thing', 'T1000', { x_mitre_deprecated: true, kill_chain_phases: kcp('persistence') }),
  S('attack-pattern--5', 'attack-pattern', 'Revoked Thing', 'T1001', { revoked: true, kill_chain_phases: kcp('persistence') }),
  S('intrusion-set--1', 'intrusion-set', 'APT Test', 'G9999', { aliases: ['APT Test', 'TestBear'] }),
  S('malware--1', 'malware', 'TestMal', 'S9999'),
  S('course-of-action--1', 'course-of-action', 'Account Lockout', 'M1036'),
  rel('relationship--1', 'subtechnique-of', 'attack-pattern--2', 'attack-pattern--1'),
  rel('relationship--2', 'uses', 'intrusion-set--1', 'attack-pattern--1'),
  rel('relationship--3', 'uses', 'malware--1', 'attack-pattern--1'),
  rel('relationship--4', 'mitigates', 'course-of-action--1', 'attack-pattern--1'),
  rel('relationship--5', 'revoked-by', 'attack-pattern--5', 'attack-pattern--1'),
];

let server, base, store, syncer, cfg, tmp;
const j = async (p, opts) => { const r = await fetch(base + p, opts); return { status: r.status, body: await r.json() }; };
const post = (p, body, headers = {}) => j(p, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });

before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'attack-'));
  cfg = loadConfig({ DATA_DIR: tmp, SYNC_ON_STARTUP: 'false' });
  store = new AttackStore(cfg.configDir);
  syncer = new Syncer(store, cfg);
  store.build(OBJS, 'test');
  server = createApp({ store, syncer, cfg }).listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); fs.rmSync(tmp, { recursive: true, force: true }); });

test('counts and tactic order from matrix', async () => {
  assert.deepEqual((await j('/status')).body.counts, { tactics: 4, techniques: 2, subtechniques: 1, groups: 1, software: 1, mitigations: 1 });
  assert.deepEqual((await j('/tactics')).body.map((t) => t.shortname), ['initial-access', 'persistence', 'privilege-escalation', 'credential-access']);
});

test('technique detail has relations; id is case-insensitive', async () => {
  const t = (await j('/techniques/T1110')).body;
  assert.equal(t.subtechniques[0].attack_id, 'T1110.001');
  assert.equal(t.groups[0].attack_id, 'G9999');
  assert.equal(t.software[0].attack_id, 'S9999');
  assert.equal(t.mitigations[0].attack_id, 'M1036');
  assert.equal((await j('/techniques/t1110.001')).body.parent_id, 'T1110');
});

test('filters and pagination', async () => {
  const a = (await j('/techniques?tactic=credential-access&subtechniques=false')).body;
  assert.deepEqual(a.items.map((i) => i.attack_id), ['T1110']);
  assert.equal((await j('/techniques?platform=linux')).body.total, 2);
  assert.equal((await j('/techniques?limit=1&offset=1')).body.items.length, 1);
  assert.equal((await j('/techniques?limit=0')).status, 422);
  assert.equal((await j('/groups?q=testbear')).body.total, 1);
});

test('validate states', async () => {
  assert.equal((await j('/validate/T1110')).body.state, 'active');
  assert.equal((await j('/validate/T1000')).body.state, 'deprecated');
  const r = (await j('/validate/T1001')).body;
  assert.equal(r.state, 'revoked'); assert.equal(r.replaced_by, 'T1110');
  assert.equal((await j('/validate/T9999')).body.state, 'unknown');
  assert.equal((await j('/validate/xyz')).body.state, 'malformed');
  assert.equal((await j('/techniques/T9999')).status, 404);
  assert.equal((await j('/techniques/xyz')).status, 422);
});

test('label returns Data Contract fields', async () => {
  const r = (await post('/label', { attack_id: 'T1110.001' })).body;
  assert.deepEqual(r.contract_fields, { attack_tactic: 'credential-access', attack_technique: 'T1110.001', kill_chain_stage: 'Exploitation' });
  assert.equal(r.ambiguous_tactic, false);
});

test('label multi-tactic: matrix order wins, tactic disambiguates, mismatch = 422', async () => {
  const a = (await post('/label', { attack_id: 'T1078' })).body;
  assert.equal(a.tactic, 'initial-access'); assert.equal(a.ambiguous_tactic, true);
  const b = (await post('/label', { attack_id: 'T1078', tactic: 'privilege_escalation' })).body;
  assert.equal(b.tactic, 'privilege-escalation'); assert.equal(b.kill_chain_stage, 'Exploitation');
  assert.equal((await post('/label', { attack_id: 'T1078', tactic: 'impact' })).status, 422);
  assert.equal((await post('/label', {})).status, 422);
});

test('label batch + bad bodies', async () => {
  const r = (await post('/label/batch', [{ attack_id: 'T1110' }, { attack_id: 'T0000' }, { attack_id: 'T1110', tactic: 'impact' }, {}])).body;
  assert.deepEqual([r.ok, r.failed], [1, 3]);
  assert.equal((await post('/label/batch', { not: 'array' })).status, 422);
  const bad = await fetch(base + '/label', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{oops' });
  assert.equal(bad.status, 400);
});

test('attack-types reports invalid placeholders instead of hiding them', async () => {
  const r = (await j('/attack-types')).body;
  assert.ok('brute_force_ssh' in r.attack_types);
  assert.equal(r.all_valid, false);
});

test('unmapped tactic is reported in status', async () => {
  const before = store.meta;
  store.build([...OBJS, S('x-mitre-tactic--9', 'x-mitre-tactic', 'Brand New', 'TA9999', { x_mitre_shortname: 'brand-new' })], 'test');
  assert.deepEqual((await j('/status')).body.unmapped_tactics, ['brand-new']);
  store.build(OBJS, 'test');
  assert.deepEqual((await j('/status')).body.unmapped_tactics, []);
});

test('build rejects empty data and keeps current dataset', () => {
  assert.throws(() => store.build([{ type: 'relationship', id: 'r' }]), /refusing/);
  assert.equal(store.meta.loaded, true);
});

test('sync: auth, failure keeps data, 409 on concurrent', async () => {
  cfg.apiKey = 'secret';
  assert.equal((await post('/sync', {})).status, 401);
  const realFetchAll = syncer.ingest.fetchAll;
  syncer.ingest = { ...syncer.ingest, fetchAll: async () => { throw new Error('boom'); } };
  const r = await post('/sync', {}, { 'x-api-key': 'secret' });
  assert.equal(r.status, 502);
  assert.equal((await j('/health')).body.data_loaded, true);
  let release; const gate = new Promise((res) => (release = res));
  syncer.ingest = { ...syncer.ingest, fetchAll: async () => { await gate; return { objects: OBJS, source: 'test', errors: [] }; } };
  const p1 = post('/sync', {}, { 'x-api-key': 'secret' });
  await new Promise((r2) => setTimeout(r2, 50));
  assert.equal((await post('/sync', {}, { 'x-api-key': 'secret' })).status, 409);
  release(); assert.equal((await p1).status, 200);
  cfg.apiKey = '';
  syncer.ingest = { ...syncer.ingest, fetchAll: realFetchAll };
});

test('503 while data not loaded', async () => {
  const s2 = new AttackStore(cfg.configDir);
  const srv = createApp({ store: s2, syncer: new Syncer(s2, cfg), cfg }).listen(0);
  await new Promise((r) => srv.once('listening', r));
  const r = await fetch(`http://127.0.0.1:${srv.address().port}/tactics`);
  assert.equal(r.status, 503); srv.close();
});

// ---------- TAXII client against a fake server (no network) ----------
const realFetch = globalThis.fetch;
const jsonRes = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/taxii+json;version=2.1' } });

test('fetchTaxii: finds collection, follows pagination, sends TAXII 2.1 Accept header', async () => {
  const seen = [];
  globalThis.fetch = async (url, opts) => {
    seen.push([String(url), opts?.headers?.Accept]);
    const u = new URL(url);
    if (u.pathname === '/api/v21/collections/') return jsonRes({ collections: [{ id: 'mobile-id', title: 'Mobile ATT&CK' }, { id: '1f5f1533-f617-4ca8-9ab4-6a02367fa019', title: 'Enterprise ATT&CK' }] });
    if (u.pathname === '/api/v21/collections/1f5f1533-f617-4ca8-9ab4-6a02367fa019/objects/') {
      return u.searchParams.get('next') ? jsonRes({ objects: OBJS.slice(3, 6), more: false }) : jsonRes({ objects: OBJS.slice(0, 3), more: true, next: 'cursor1' });
    }
    return jsonRes({}, 404);
  };
  try {
    const objs = await ingest.fetchTaxii({ ...cfg, taxiiUrl: 'https://x.test/api/v21/' });
    assert.equal(objs.length, 6);
    assert.ok(seen.every(([, a]) => a === 'application/taxii+json;version=2.1'));
    assert.ok(seen.some(([u]) => u.includes('next=cursor1')));
  } finally { globalThis.fetch = realFetch; }
});

test('fetchTaxii: discovery URL, collection pinned by id, clear error when missing', async () => {
  globalThis.fetch = async (url) => {
    const u = new URL(url);
    if (u.pathname === '/taxii2/') return jsonRes({ api_roots: ['/api/v21/'] });
    if (u.pathname === '/api/v21/collections/') return jsonRes({ collections: [{ id: 'x-mitre-collection--abc', title: 'Weird Name' }] });
    if (u.pathname === '/api/v21/collections/x-mitre-collection--abc/objects/') return jsonRes({ objects: OBJS.slice(0, 2), more: false });
    return jsonRes({}, 404);
  };
  try {
    const objs = await ingest.fetchTaxii({ ...cfg, taxiiUrl: 'https://x.test/taxii2/', collectionId: 'abc' });
    assert.equal(objs.length, 2);
    await assert.rejects(ingest.fetchTaxii({ ...cfg, taxiiUrl: 'https://x.test/taxii2/', collectionId: '' }), /not found; have/);
  } finally { globalThis.fetch = realFetch; }
});

test('fetchAll: TAXII fails -> GitHub fallback, cache written and readable', async () => {
  globalThis.fetch = async (url) => {
    if (String(url).includes('attack-taxii')) throw new TypeError('fetch failed');
    return jsonRes({ type: 'bundle', objects: OBJS });
  };
  try {
    const c = { ...cfg, dataDir: fs.mkdtempSync(path.join(os.tmpdir(), 'cache-')) };
    const r = await ingest.fetchAll(c, 'auto');
    assert.equal(r.source, 'github'); assert.match(r.errors[0], /^taxii:/);
    assert.equal(ingest.loadCache(c).source, 'github');
    await assert.rejects(ingest.fetchAll(c, 'taxii'), /all sources failed/);
  } finally { globalThis.fetch = realFetch; }
});
