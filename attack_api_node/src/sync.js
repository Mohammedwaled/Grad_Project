import { fetchAll, loadCache } from './ingest.js';

export class Syncer {
  constructor(store, cfg, ingest = { fetchAll, loadCache }) {
    this.store = store; this.cfg = cfg; this.ingest = ingest;
    this.state = 'idle'; this.lastError = null;
  }

  info() { return { state: this.state, last_error: this.lastError }; }

  loadFromCache() {
    try {
      const c = this.ingest.loadCache(this.cfg);
      if (c) {
        this.store.build(c.objects, `cache(${c.source})`, c.fetchedAt);
        this.store.meta.domain = this.cfg.domain;
        return true;
      }
    } catch (e) { console.warn('[sync] cache unusable:', e.message); }
    return false;
  }

  /** Throws Error('already running') / sync errors. On failure the current dataset is kept. */
  async run(source = this.cfg.syncSource) {
    if (this.state === 'syncing') throw Object.assign(new Error('a sync is already running'), { code: 'BUSY' });
    this.state = 'syncing'; this.lastError = null;
    try {
      const { objects, source: used, errors } = await this.ingest.fetchAll(this.cfg, source);
      const meta = this.store.build(objects, used);
      this.store.meta.domain = this.cfg.domain;
      this.state = 'idle';
      return { ...this.store.meta, errors_before_success: errors };
    } catch (e) {
      this.state = 'failed'; this.lastError = e.message;
      throw e;
    }
  }
}
