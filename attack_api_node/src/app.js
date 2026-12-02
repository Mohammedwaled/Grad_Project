import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import cors from 'cors';
import { HttpError } from './store.js';

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

export function createApp({ store, syncer, cfg }) {
  const app = express();
  app.use(cors({ origin: cfg.corsOrigins.includes('*') ? '*' : cfg.corsOrigins }));
  app.use(express.json({ limit: '1mb' }));

  const ready = (_req, _res, next) => {
    if (!store.meta.loaded) {
      return next(new HttpError(503, `ATT&CK data not loaded yet (sync: ${syncer.state}) - check GET /status; POST /sync to retry`));
    }
    next();
  };
  const num = (v, d, min, max) => {
    const n = v === undefined ? d : Number(v);
    if (!Number.isInteger(n) || n < min || n > max) throw new HttpError(422, `query param must be an integer in [${min}, ${max}]`);
    return n;
  };
  const page = (items, limit, offset) => ({ total: items.length, limit, offset, items: items.slice(offset, offset + limit) });
  const slim = (t) => ({ attack_id: t.attack_id, name: t.name, is_subtechnique: t.is_subtechnique, parent_id: t.parent_id, tactics: [...t.tactics].sort((a, b) => store.tacticRank(a) - store.tacticRank(b)), platforms: t.platforms, url: t.url });

  // ---- ops ----
  app.get('/health', (_q, r) => r.json({ status: 'ok', data_loaded: !!store.meta.loaded, sync_state: syncer.state }));
  app.get('/status', (_q, r) => r.json({ ...store.meta, sync: syncer.info(), taxii_url: cfg.taxiiUrl, sync_source: cfg.syncSource }));

  app.post('/sync', wrap(async (req, res) => {
    if (cfg.apiKey && req.get('x-api-key') !== cfg.apiKey) throw new HttpError(401, 'invalid or missing X-API-Key');
    const source = req.query.source;
    if (source !== undefined && !['auto', 'taxii', 'github'].includes(source)) throw new HttpError(422, 'source must be auto|taxii|github');
    try {
      res.json(await syncer.run(source));
    } catch (e) {
      if (e.code === 'BUSY') throw new HttpError(409, e.message);
      throw new HttpError(502, `sync failed (current dataset kept): ${e.message}`);
    }
  }));

  // ---- tactics / techniques ----
  app.get('/tactics', ready, (_q, res) => {
    res.json(store.tacticOrder.filter((sn) => store.tactics[sn]).map((sn) => {
      const t = store.tactics[sn];
      return { attack_id: t.attack_id, shortname: sn, name: t.name, kill_chain_stage: store.stageOf(sn), url: t.url };
    }));
  });

  app.get('/techniques', ready, (req, res) => {
    const { tactic, platform, q } = req.query;
    const subs = req.query.subtechniques === undefined ? true : !['false', '0', 'no'].includes(String(req.query.subtechniques).toLowerCase());
    const limit = num(req.query.limit, 100, 1, 1000), offset = num(req.query.offset, 0, 0, 1e9);
    let items = Object.values(store.techniques);
    if (tactic) { const tc = String(tactic).toLowerCase().replaceAll('_', '-'); items = items.filter((t) => t.tactics.includes(tc)); }
    if (platform) { const p = String(platform).toLowerCase(); items = items.filter((t) => t.platforms.some((x) => x.toLowerCase() === p)); }
    if (!subs) items = items.filter((t) => !t.is_subtechnique);
    if (q) { const ql = String(q).toLowerCase(); items = items.filter((t) => t.name.toLowerCase().includes(ql) || t.attack_id.toLowerCase().includes(ql)); }
    items.sort((a, b) => a.attack_id.localeCompare(b.attack_id));
    res.json(page(items.map(slim), limit, offset));
  });

  app.get('/techniques/:id', ready, (req, res) => {
    const v = store.validate(req.params.id);
    if (!v.valid) throw new HttpError(v.state === 'malformed' ? 422 : 404, v);
    const t = store.techniques[v.attack_id];
    const tacs = [...t.tactics].sort((a, b) => store.tacticRank(a) - store.tacticRank(b));
    res.json({ ...t, tactics: tacs, kill_chain_stages: tacs.map((x) => store.stageOf(x)) });
  });

  // ---- groups ----
  app.get('/groups', ready, (req, res) => {
    const limit = num(req.query.limit, 100, 1, 1000), offset = num(req.query.offset, 0, 0, 1e9);
    let items = Object.values(store.groups);
    if (req.query.q) {
      const ql = String(req.query.q).toLowerCase();
      items = items.filter((g) => g.name.toLowerCase().includes(ql) || g.aliases.some((a) => a.toLowerCase().includes(ql)));
    }
    items.sort((a, b) => a.attack_id.localeCompare(b.attack_id));
    res.json(page(items.map((g) => ({ attack_id: g.attack_id, name: g.name, aliases: g.aliases, url: g.url })), limit, offset));
  });
  app.get('/groups/:id', ready, (req, res) => {
    const g = store.groups[String(req.params.id).toUpperCase()];
    if (!g) throw new HttpError(404, `group ${req.params.id} not found`);
    res.json(g);
  });

  // ---- labeling (Data Contract: ATT&CK + Kill Chain) ----
  app.get('/validate/:id', ready, (req, res) => res.json(store.validate(req.params.id)));

  const labelOne = (item) => {
    if (!item || typeof item.attack_id !== 'string') return { attack_id: item?.attack_id ?? null, error: { state: 'bad_request', detail: 'attack_id (string) is required' } };
    try { return store.label(item.attack_id, item.tactic ?? null); }
    catch (e) { if (e instanceof HttpError) return { attack_id: item.attack_id, error: e.detail }; throw e; }
  };

  app.post('/label', ready, (req, res) => {
    const r = labelOne(req.body);
    if (r.error) throw new HttpError(422, r.error);
    res.json(r);
  });
  app.post('/label/batch', ready, (req, res) => {
    if (!Array.isArray(req.body)) throw new HttpError(422, 'body must be a JSON array of {attack_id, tactic?}');
    if (req.body.length > 1000) throw new HttpError(413, 'max 1000 items per batch');
    const results = req.body.map(labelOne);
    const failed = results.filter((r) => r.error).length;
    res.json({ ok: results.length - failed, failed, results });
  });

  app.get('/killchain/mapping', ready, (_q, res) => {
    const { _note, ...rest } = store.killchain;
    res.json({ note: 'convention-based, editable in config/killchain.json (not an official MITRE mapping)', ...rest });
  });

  app.get('/attack-types', ready, (_q, res) => {
    const cfgTypes = JSON.parse(fs.readFileSync(path.join(cfg.configDir, 'attack_types.json'), 'utf8')).attack_types;
    let allValid = true;
    const out = {};
    for (const [name, a] of Object.entries(cfgTypes)) {
      out[name] = {
        description: a.description,
        steps: a.steps.map((s) => {
          const r = labelOne(s);
          const ok = !r.error;
          allValid &&= ok;
          return ok ? { input: s, ok, label: r.contract_fields, technique_name: r.name } : { input: s, ok, error: r.error };
        }),
      };
    }
    res.json({ all_valid: allValid, attack_types: out });
  });

  // ---- errors ----
  app.use((_req, _res, next) => next(new HttpError(404, 'route not found')));
  app.use((err, _req, res, _next) => {
    if (err instanceof HttpError) return res.status(err.status).json({ detail: err.detail });
    if (err?.type === 'entity.parse.failed') return res.status(400).json({ detail: 'invalid JSON body' });
    console.error(err);
    res.status(500).json({ detail: 'internal error' });
  });
  return app;
}
