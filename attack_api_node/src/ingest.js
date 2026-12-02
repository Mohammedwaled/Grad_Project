// Fetch ATT&CK STIX objects: TAXII 2.1 (official) with GitHub STIX mirror fallback + gzip cache.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { DOMAIN_TITLES, githubUrl } from './config.js';

async function getJson(url, timeoutMs, headers = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await globalThis.fetch(url, { headers, signal: ctrl.signal });
    if (!r.ok) throw new Error(`HTTP ${r.status} ${r.statusText || ''} for ${url}`.trim());
    return await r.json();
  } catch (e) {
    if (e.name === 'AbortError') throw new Error(`timeout after ${timeoutMs}ms for ${url}`);
    const why = e.cause?.code || e.cause?.message;   // Node's fetch hides the real reason (ENOTFOUND, ECONNREFUSED, cert...) in .cause
    throw new Error(why ? `${e.message} (${why}) for ${url}` : e.message);
  } finally {
    clearTimeout(timer);
  }
}

const TAXII_HEADERS = { Accept: 'application/taxii+json;version=2.1' };
const withSlash = (u) => (u.endsWith('/') ? u : u + '/');

export async function fetchTaxii(cfg) {
  const title = DOMAIN_TITLES[cfg.domain];
  let root = cfg.taxiiUrl;
  if (!root.includes('/api/')) {            // discovery endpoint, e.g. https://attack-taxii.mitre.org/taxii2/
    const disc = await getJson(root, cfg.timeoutMs, TAXII_HEADERS);
    if (!disc.api_roots?.length) throw new Error('TAXII discovery returned no api_roots');
    root = new URL(disc.api_roots[0], root).href;
  }
  root = withSlash(root);

  const { collections = [] } = await getJson(root + 'collections/', cfg.timeoutMs, TAXII_HEADERS);
  const norm = (id) => String(id || '').replace('x-mitre-collection--', '');
  const col =
    (cfg.collectionId && collections.find((c) => norm(c.id) === cfg.collectionId)) ||
    collections.find((c) => (c.title || '').trim().toLowerCase() === title.toLowerCase()) ||
    collections.find((c) => (c.title || '').toLowerCase().includes(cfg.domain));
  if (!col) {
    throw new Error(`TAXII collection '${title}' not found; have: ${JSON.stringify(collections.map((c) => [c.title, c.id]))}`);
  }

  const objects = [];
  let next = null;
  const seen = new Set();
  for (let page = 0; page < 500; page++) {
    const qs = new URLSearchParams({ limit: '1000' });
    if (next) qs.set('next', next);
    const env = await getJson(`${root}collections/${col.id}/objects/?${qs}`, cfg.timeoutMs, TAXII_HEADERS);
    objects.push(...(env.objects || []));
    if (!env.more || !env.next) break;
    if (seen.has(env.next)) throw new Error('TAXII pagination loop detected');
    seen.add(env.next);
    next = env.next;
  }
  if (!objects.length) throw new Error('TAXII returned 0 objects');
  return objects;
}

export async function fetchGithub(cfg) {
  const bundle = await getJson(githubUrl(cfg.domain), cfg.timeoutMs * 3);
  if (!bundle.objects?.length) throw new Error('GitHub STIX bundle had 0 objects');
  return bundle.objects;
}

const cachePath = (cfg) => path.join(cfg.dataDir, `attack-${cfg.domain}.json.gz`);

export function saveCache(cfg, objects, source) {
  fs.mkdirSync(cfg.dataDir, { recursive: true });
  const buf = zlib.gzipSync(JSON.stringify({ source, fetched_at: Math.floor(Date.now() / 1000), objects }));
  const tmp = cachePath(cfg) + '.tmp';
  fs.writeFileSync(tmp, buf);
  fs.renameSync(tmp, cachePath(cfg));
}

export function loadCache(cfg) {
  const p = cachePath(cfg);
  if (!fs.existsSync(p)) return null;
  const d = JSON.parse(zlib.gunzipSync(fs.readFileSync(p)).toString('utf8'));
  return { objects: d.objects, source: d.source || 'cache', fetchedAt: d.fetched_at };
}

/** Returns { objects, source, errors }. Throws if every source fails. */
export async function fetchAll(cfg, source = cfg.syncSource) {
  const order = { auto: ['taxii', 'github'], taxii: ['taxii'], github: ['github'] }[source];
  const errors = [];
  for (const s of order) {
    try {
      const objects = s === 'taxii' ? await fetchTaxii(cfg) : await fetchGithub(cfg);
      saveCache(cfg, objects, s);
      return { objects, source: s, errors };
    } catch (e) {
      errors.push(`${s}: ${e.message}`);
      console.warn(`[ingest] ${s} failed: ${e.message}`);
    }
  }
  throw new Error('all sources failed -> ' + errors.join(' | '));
}
