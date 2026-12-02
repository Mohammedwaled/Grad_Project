// In-memory ATT&CK index built from STIX 2.x objects.
import fs from 'node:fs';
import path from 'node:path';

export const ID_RE = /^T\d{4}(\.\d{3})?$/i;
const ATTACK_SOURCES = new Set(['mitre-attack', 'mitre-mobile-attack', 'mitre-ics-attack']);
const DEFAULT_ORDER = [
  'reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence',
  'privilege-escalation', 'defense-evasion', 'credential-access', 'discovery',
  'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact',
];

const ext = (o) => {
  for (const r of o.external_references || []) {
    if (ATTACK_SOURCES.has(r.source_name) && r.external_id) return [r.external_id, r.url];
  }
  return [null, null];
};
const live = (o) => !(o.revoked || o.x_mitre_deprecated);
const ref = (x) => ({ attack_id: x.attack_id, name: x.name });

export class HttpError extends Error {
  constructor(status, detail) { super(typeof detail === 'string' ? detail : JSON.stringify(detail)); this.status = status; this.detail = detail; }
}

export class AttackStore {
  constructor(configDir) {
    this.configDir = configDir;
    this.meta = { loaded: false };
    this.tactics = {}; this.techniques = {}; this.groups = {}; this.software = {}; this.mitigations = {};
    this.status = {}; this.tacticOrder = [...DEFAULT_ORDER]; this.killchain = null;
  }

  loadJson(name) {
    return JSON.parse(fs.readFileSync(path.join(this.configDir, name), 'utf8'));
  }

  build(objects, source = 'unknown', fetchedAt = null) {
    const kc = this.loadJson('killchain.json');
    const byStix = new Map();
    for (const o of objects) if (o && o.id) byStix.set(o.id, o);

    const tactics = {}, techs = {}, groups = {}, soft = {}, mits = {}, status = {};
    const techByStix = new Map(), groupByStix = new Map(), softByStix = new Map(), mitByStix = new Map();
    const revokedStix = new Map();
    let order = null;

    for (const o of objects) {
      const t = o.type;
      const [eid, url] = ext(o);
      if (t === 'x-mitre-matrix' && !order && o.tactic_refs?.length) {
        order = o.tactic_refs.map((r) => byStix.get(r)?.x_mitre_shortname).filter(Boolean);
      }
      if (!eid) continue;
      if (!live(o)) {
        if (['attack-pattern', 'intrusion-set', 'malware', 'tool', 'x-mitre-tactic'].includes(t)) {
          status[eid] = { state: o.revoked ? 'revoked' : 'deprecated', replaced_by: null };
          revokedStix.set(o.id, eid);
        }
        continue;
      }
      const base = { stix_id: o.id, attack_id: eid, name: o.name, url: url ?? null, description: o.description || '' };
      if (t === 'x-mitre-tactic') {
        tactics[o.x_mitre_shortname] = { ...base, shortname: o.x_mitre_shortname };
      } else if (t === 'attack-pattern') {
        const sub = !!o.x_mitre_is_subtechnique;
        const rec = {
          ...base, is_subtechnique: sub, parent_id: sub ? eid.split('.')[0] : null,
          tactics: (o.kill_chain_phases || []).filter((p) => ATTACK_SOURCES.has(p.kill_chain_name)).map((p) => p.phase_name),
          platforms: o.x_mitre_platforms || [], data_sources: o.x_mitre_data_sources || [],
          detection: o.x_mitre_detection || '', groups: [], software: [], mitigations: [], subtechniques: [],
        };
        techs[eid.toUpperCase()] = rec; techByStix.set(o.id, rec);
      } else if (t === 'intrusion-set') {
        const rec = { ...base, aliases: o.aliases || [], techniques: [] };
        groups[eid] = rec; groupByStix.set(o.id, rec);
      } else if (t === 'malware' || t === 'tool') {
        const rec = { ...base, type: t, platforms: o.x_mitre_platforms || [], techniques: [] };
        soft[eid] = rec; softByStix.set(o.id, rec);
      } else if (t === 'course-of-action') {
        const rec = { ...base, techniques: [] };
        mits[eid] = rec; mitByStix.set(o.id, rec);
      }
    }

    for (const o of objects) {
      if (o.type !== 'relationship') continue;
      const rt = o.relationship_type, s = o.source_ref, d = o.target_ref;
      if (rt === 'revoked-by' && revokedStix.has(s)) {
        const tgt = byStix.get(d);
        if (tgt) status[revokedStix.get(s)].replaced_by = ext(tgt)[0];
        continue;
      }
      if (!live(o)) continue;
      const dst = techByStix.get(d);
      if (!dst) continue;
      if (rt === 'subtechnique-of') {
        const src = techByStix.get(s);
        if (src) dst.subtechniques.push(ref(src));
      } else if (rt === 'uses') {
        const g = groupByStix.get(s);
        const sw = g ? null : softByStix.get(s);
        if (g) { dst.groups.push(ref(g)); g.techniques.push(ref(dst)); }
        else if (sw) { dst.software.push({ ...ref(sw), type: sw.type }); sw.techniques.push(ref(dst)); }
      } else if (rt === 'mitigates') {
        const m = mitByStix.get(s);
        if (m) { dst.mitigations.push(ref(m)); m.techniques.push(ref(dst)); }
      }
    }

    if (!Object.keys(techs).length || !Object.keys(tactics).length) {
      throw new Error('STIX data has no techniques/tactics - refusing to replace current dataset');
    }
    order = (order || []).filter(Boolean);
    if (!order.length) order = [...DEFAULT_ORDER];
    for (const t of Object.keys(tactics)) if (!order.includes(t)) order.push(t);

    const techList = Object.values(techs);
    this.tactics = tactics; this.techniques = techs; this.groups = groups; this.software = soft;
    this.mitigations = mits; this.status = status; this.tacticOrder = order; this.killchain = kc;
    this.meta = {
      loaded: true, source, domain: null, fetched_at: fetchedAt || Math.floor(Date.now() / 1000),
      built_at: Math.floor(Date.now() / 1000),
      counts: {
        tactics: Object.keys(tactics).length,
        techniques: techList.filter((t) => !t.is_subtechnique).length,
        subtechniques: techList.filter((t) => t.is_subtechnique).length,
        groups: Object.keys(groups).length, software: Object.keys(soft).length, mitigations: Object.keys(mits).length,
      },
      unmapped_tactics: Object.keys(tactics).filter((t) => !(t in kc.tactic_to_stage)).sort(),
    };
    return this.meta;
  }

  tacticRank(sn) { const i = this.tacticOrder.indexOf(sn); return i < 0 ? 999 : i; }
  stageOf(tactic) { return this.killchain.tactic_to_stage[tactic] ?? null; }

  validate(attackId) {
    const aid = String(attackId ?? '').trim().toUpperCase();
    if (!ID_RE.test(aid)) {
      return { attack_id: attackId, valid: false, state: 'malformed', hint: 'expected T#### or T####.### (e.g. T1110 / T1110.001)' };
    }
    const t = this.techniques[aid];
    if (t) return { attack_id: aid, valid: true, state: 'active', name: t.name, is_subtechnique: t.is_subtechnique };
    const s = this.status[aid];
    if (s) return { attack_id: aid, valid: false, state: s.state, replaced_by: s.replaced_by };
    return { attack_id: aid, valid: false, state: 'unknown' };
  }

  /** Throws HttpError(422) with a detail object when the ID/tactic is invalid. */
  label(attackId, tactic = null) {
    const aid = String(attackId ?? '').trim().toUpperCase();
    const t = this.techniques[aid];
    if (!t) throw new HttpError(422, this.validate(attackId));
    const tacs = [...t.tactics].sort((a, b) => this.tacticRank(a) - this.tacticRank(b));
    let tac = null;
    if (tactic) {
      tac = String(tactic).trim().toLowerCase().replaceAll('_', '-');
      if (!tacs.includes(tac)) {
        throw new HttpError(422, { attack_id: aid, state: 'tactic_mismatch', detail: `${aid} is not under tactic '${tac}'; valid tactics: ${JSON.stringify(tacs)}` });
      }
    }
    const chosen = tac || tacs[0] || null;
    const stage = chosen ? this.stageOf(chosen) : null;
    const kcOrder = this.killchain.order;
    const allStages = [...new Set(tacs.map((x) => this.stageOf(x)).filter(Boolean))].sort((a, b) => kcOrder.indexOf(a) - kcOrder.indexOf(b));
    return {
      attack_id: aid, name: t.name, is_subtechnique: t.is_subtechnique, parent_id: t.parent_id,
      tactic: chosen, tactic_name: this.tactics[chosen]?.name ?? null, tactic_id: this.tactics[chosen]?.attack_id ?? null,
      kill_chain_stage: stage, all_tactics: tacs, all_kill_chain_stages: allStages,
      ambiguous_tactic: !tac && tacs.length > 1,
      contract_fields: { attack_tactic: chosen, attack_technique: aid, kill_chain_stage: stage },
    };
  }
}
