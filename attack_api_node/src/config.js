import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BASE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bool = (v, d) => (v === undefined || v === '' ? d : ['1', 'true', 'yes', 'on'].includes(String(v).trim().toLowerCase()));

export const DOMAIN_TITLES = { enterprise: 'Enterprise ATT&CK', mobile: 'Mobile ATT&CK', ics: 'ICS ATT&CK' };
export const githubUrl = (d) =>
  `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/${d}-attack/${d}-attack.json`;

export function loadConfig(env = process.env) {
  const domain = (env.ATTACK_DOMAIN || 'enterprise').trim().toLowerCase();
  if (!DOMAIN_TITLES[domain]) throw new Error(`ATTACK_DOMAIN must be one of ${Object.keys(DOMAIN_TITLES)}`);
  const source = (env.SYNC_SOURCE || 'auto').trim().toLowerCase();
  if (!['auto', 'taxii', 'github'].includes(source)) throw new Error('SYNC_SOURCE must be auto|taxii|github');
  return {
    port: Number(env.PORT || 8000),
    taxiiUrl: env.TAXII_URL || 'https://attack-taxii.mitre.org/api/v21/',
    domain,
    syncSource: source,
    syncOnStartup: bool(env.SYNC_ON_STARTUP, true),
    apiKey: (env.API_KEY || '').trim(),
    corsOrigins: (env.CORS_ORIGINS || '*').split(',').map((s) => s.trim()).filter(Boolean),
    dataDir: env.DATA_DIR || path.join(BASE, 'data'),
    configDir: env.CONFIG_DIR || path.join(BASE, 'config'),
    timeoutMs: Number(env.HTTP_TIMEOUT_MS || 60000),
    collectionId: (env.COLLECTION_ID || '').trim().replace('x-mitre-collection--', ''),
  };
}
