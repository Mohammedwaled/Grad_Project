import { loadConfig } from './config.js';
import { AttackStore } from './store.js';
import { Syncer } from './sync.js';
import { createApp } from './app.js';

const cfg = loadConfig();
const store = new AttackStore(cfg.configDir);
const syncer = new Syncer(store, cfg);
const app = createApp({ store, syncer, cfg });

if (syncer.loadFromCache()) console.log('[boot] loaded from cache:', store.meta.counts);

const server = app.listen(cfg.port, () => {
  console.log(`[boot] ATT&CK API on http://localhost:${cfg.port}  (docs: see README, try /status)`);
  if (cfg.syncOnStartup && !store.meta.loaded) {
    // never block startup: the server answers immediately, data arrives in the background
    syncer.run().then(() => console.log('[boot] sync done:', store.meta.counts))
      .catch((e) => console.error('[boot] startup sync failed:', e.message));
  }
});
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => server.close(() => process.exit(0)));
