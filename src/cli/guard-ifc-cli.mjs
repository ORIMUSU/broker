// guard ifc status|release|clear
import { randomIdHex } from '../id-random.mjs';
import { parseArgs } from 'node:util';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { workspaceIfc, IfcStore, ifcOwner, gateIfcOwner, ifcIdentity, gateIfcIdentity, signRelease, IFC_LABELS, IFC_RELEASE_META } from '../security/ifc-taint.mjs';
import { checkIdentity, gateIdentity } from '../security/tenant-isolation.mjs';
import { gatePaths, loadGateConfig, gateIfcSettings, pinPresent, loadPinDoc, pinServer } from '../mcp/generic-gate.mjs';

/** the release key of a workspace; where a gate pin exists it must be the one that pin covers */
function pinnedOwner(dir, w) {
  const root = w.root, P = gatePaths(root);
  const kinds = ['mcp', 'http'].filter((k) => { try { return pinPresent(P, k); } catch { return false; } });
  if (!w.gate || !kinds.length || (w.separate && !w.apart)) return ifcOwner(dir);
  const cfg = loadGateConfig(root), g = gateIfcSettings(root, cfg);
  for (const k of kinds) {
    const d = loadPinDoc(root, cfg, k);
    if (!d.ok) throw Object.assign(Error(d.code), { code: d.code, detail: 'the ' + k + ' pin cannot be checked' });
    for (const s of Object.keys(d.doc?.servers ?? {})) {
      if (k === 'mcp' && !Object.hasOwn(cfg.upstreams ?? {}, s)) continue;
      const p = pinServer(root, cfg, d, s, k);
      if (!p.ok) throw Object.assign(Error(p.code), { code: p.code, detail: 'the ' + k + ' pin does not match the settings in force; pin again first' });
    }
  }
  return gateIfcOwner(root, g);
}

export const IFC_USAGE = [
  'guard ifc status  [--dir DIR] [--json]',
  'guard ifc release [--dir DIR] --scope SERVER/TOOL|OP_KIND|* [--labels SECRET,PII,UNTRUSTED] [--agent ID | --identity KEY] [--uses N] [--for SECONDS] [--auto] [--key FILE] [--json]',
  'guard ifc clear   [--dir DIR] [--labels SECRET,PII,UNTRUSTED] [--agent ID | --identity KEY] [--key FILE] [--json]',
].join('\n');
const s = { type: 'string' }, f = { type: 'boolean' };
const common = { dir: s, labels: s, agent: s, identity: s, key: s, json: f };
const OPTS = { status: { dir: s, json: f }, release: { ...common, scope: s, uses: s, for: s, auto: f }, clear: common };

export async function ifcCmd(rest, { fail, say, wsDir }) {
  const sub = rest[0];
  if (!Object.hasOwn(OPTS, sub ?? '')) fail('GUARD_USAGE', IFC_USAGE);
  let v; try { v = parseArgs({ args: rest.slice(1), allowPositionals: false, options: OPTS[sub] }).values; } catch (e) { fail('GUARD_USAGE', String(e.message).split('\n')[0] + '\n' + IFC_USAGE); }
  if ((sub === 'release' && !v.scope) || (v.agent && v.identity)) fail('GUARD_USAGE', IFC_USAGE);
  if (v.auto && /[*\/]/.test(v.scope)) fail('GUARD_USAGE', '--auto needs --scope OP_KIND');
  const dir = wsDir(v);
  let r;
  try {
    const w = workspaceIfc(dir);
    if (v.auto && w.apart) fail('IFC_STORE_UNSHARED', 'run --auto as the Broker user with --dir ' + join(w.root, 'broker'));
    if (!w.config.enabled) fail('IFC_DISABLED', 'information-flow tracking is off in this workspace');
    const owner = sub === 'status' ? null : pinnedOwner(dir, w);
    const st = new IfcStore(w.storeDir, w.config, { owner: () => owner, legacy: w.explicit });
    if (st.broken) fail('IFC_TAINT_STATE_CORRUPTED', 'an earlier information-flow state cannot be read');
    let held; try { held = st.status(); } catch { fail('IFC_TAINT_STATE_CORRUPTED', 'cannot read ' + st.path); }
    if (sub === 'status') r = { ok: true, store: w.storeDir, apart_from_broker: w.apart, settings: w.config, held };
    else {
      const labels = v.labels ? v.labels.split(',').map((x) => x.toUpperCase()) : ['SECRET', 'PII'];
      if (!labels.every((l) => IFC_LABELS.includes(l))) fail('GUARD_USAGE', '--labels takes ' + IFC_LABELS.join(', '));
      let identity = v.identity;
      if (!identity && v.agent) {
        const agent = checkIdentity('agent', v.agent);
        const g = gateIdentity(w.root, w.gate ?? {}, w.broker ?? null);
        identity = ifcIdentity(agent === g.agent ? g.tenant : gateIdentity(w.root, { agent }, w.broker ?? null).tenant ?? w.gate?.tenant, agent);
      }
      identity ??= gateIfcIdentity(w.root, w.gate ?? {}, w);
      if (v.identity && !Object.hasOwn(held, v.identity) && sub === 'clear') fail('IFC_RELEASE_BAD', 'nothing is held under ' + v.identity);
      let key = v.key ? resolve(v.key) : null;
      if (!key) { try { key = JSON.parse(readFileSync(join(w.root, 'guard.json'), 'utf8')).owner_key; } catch {} }
      if (!key && typeof w.gate?.owner_key === 'string') key = w.gate.owner_key;
      if (typeof key !== 'string') fail('IFC_KEY_MISSING', 'pass --key FILE (the owner private key)');
      const uses = v.uses === undefined ? 1 : Number(v.uses), secs = v.for === undefined ? 900 : Number(v.for);
      if (!Number.isInteger(uses) || uses < 1 || uses > 100 || !Number.isInteger(secs) || secs < 30 || secs > 7 * 86400) fail('GUARD_USAGE', '--uses 1..100, --for 30..604800');
      const now = Date.now(), id = randomIdHex(16);
      const g = { kind: sub === 'clear' ? 'ifc-clear' : v.auto ? 'ifc-auto-release' : 'ifc-release', release_id: id, identity, scope: v.scope, labels, max_uses: uses, issued_at: new Date(now).toISOString(), expires_at: new Date(now + secs * 1000).toISOString() };
      signRelease(w.storeDir, key, g);
      if (sub === 'clear') { const c = st.clear(id, now); if (c) fail(c, 'the clear statement was refused'); r = { ok: true, cleared: identity, labels, held: st.status() }; }
      else {
        const c = st.signed(id, g.kind, now);
        if (!c.g) fail(c.code, 'the release was not signed by the owner of this workspace');
        r = { ok: true, declass_grant_id: id, identity, scope: v.scope, labels, max_uses: uses, expires_at: g.expires_at, ...(v.auto ? { auto: true } : { mcp_meta: IFC_RELEASE_META }) };
      }
    }
  } catch (e) {
    if (typeof e?.code === 'string' && /^(IFC_|KILL_SWITCH_|IDENTITY_|MCP_)/.test(e.code)) fail(e.code, e.detail || e.message);
    throw e;
  }
  if (v.json) { say(JSON.stringify(r)); return 0; }
  if (sub === 'status') {
    say('information-flow tracking: ' + (Object.keys(r.held).length ? Object.keys(r.held).length + ' identities hold labels' : 'nothing is held') + ' (labels last ' + (r.settings.ttl_ms === null ? 'until cleared' : r.settings.ttl_ms / 1000 + ' s') + ')');
    if (r.apart_from_broker) say('  the Broker runs as another user and keeps its own information-flow state');
    for (const [k, ls] of Object.entries(r.held)) for (const [l, x] of Object.entries(ls)) say('  ' + k + '  ' + l + ' from ' + x.source + (x.until === null ? ', no end' : ', until ' + new Date(x.until).toISOString()));
  } else if (sub === 'clear') say('cleared ' + r.labels.join(',') + ' of ' + r.cleared);
  else if (r.auto) say('release ' + r.declass_grant_id + ' for ' + r.identity + ' through ' + r.scope + ' (' + r.max_uses + ' use(s), until ' + r.expires_at + ')\nthe Broker uses it by itself for the next such operation of this agent');
  else say('release ' + r.declass_grant_id + ' for ' + r.identity + ' through ' + r.scope + ' (' + r.max_uses + ' use(s), until ' + r.expires_at + ')\npass it as declass_grant_id (actuate, HTTP) or as _meta["' + r.mcp_meta + '"] (MCP gate)');
  return 0;
}
