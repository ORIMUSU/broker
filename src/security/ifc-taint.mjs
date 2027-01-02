// Information-flow tracking shared by actuate, the MCP gate and the HTTP surface.
// Only what the Broker itself observes is recorded: DLP findings and outputs of sources the owner named. An identity that holds
// such a label cannot send outward until the label expires or an owner-signed release grant covers that send.
import { chmodSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmdirSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import { canon, sha256 } from '../canon.mjs';
import { C, I, flowsTo, label as pair } from '../labels.mjs';
import { isEgressExit } from '../flow.mjs';
import { isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';
import { AXES } from '../actuators/index.mjs';
import { atomicWriteFsync, withProcessLock } from './process-lock.mjs';
import { inspectOutboundDlp, ENTRY_DLP_DEFAULTS, normalizeDlpConfig } from './dlp.mjs';
import { killSwitchRoot, derivedOwner, sharedKillSwitch } from './kill-switch-wiring.mjs';
import { gateIdentity } from './tenant-isolation.mjs';
import { verifyKillSwitchIntegrity, normalizeOwnerPin } from './kill-switch.mjs';
import { parseSigners } from '../sshsig.mjs';
import { checkGatePath, readGateFile, sshSign, sshVerify } from '../mcp/gate-core.mjs';
import { argPolicyOpKind } from '../mcp/arg-policy.mjs';
import { parseIfcConfig, combineIfc } from './ifc-config.mjs';
export { parseIfcConfig, IFC_DEFAULT_TTL_S } from './ifc-config.mjs';

export const IFC_LABELS = Object.freeze(['SECRET', 'PII', 'UNTRUSTED']);
export const IFC_RELEASE_NS = 'orimusu-broker-ifc-release-v1';
export const IFC_RELEASE_MAGIC = 'ORIMUSU-BROKER-IFC-RELEASE-v1\n';
export const IFC_RELEASE_META = 'io.immune-guard/declass_grant_id';
const RELEASE_ID = /^[0-9a-f]{16,64}$/;
const CLEAR = '_clear';
const RELEASE_KEYS = ['v', 'kind', 'release_id', 'identity', 'scope', 'labels', 'max_uses', 'issued_at', 'expires_at'];
const ALL = '*';
const obj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const fail = (code, detail) => Object.assign(Error(code + (detail ? ': ' + detail : '')), { code, detail });
const present = (p) => { try { lstatSync(p); return true; } catch (e) { if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return false; throw e; } };

/** the labels as the 2x2 pair of src/labels.mjs */
export const pairOf = (labels) => pair(labels.some((l) => l !== 'UNTRUSTED') ? C.CONFIDENTIAL : C.PUBLIC, labels.includes('UNTRUSTED') ? I.LOW : I.HIGH);

const egressWords = new Set(['http', 'https', 'webhook', 'mail', 'email', 'smtp', 'slack', 'chat', 'discord', 'telegram', 'sms', 'push', 'external', 'egress', 'exfil', 'send', 'post', 'upload', 'export', 'transfer', 'wire', 'pay', 'payment', 'refund', 'billing', 'publish', 'notify', 'broadcast', 'emit', 'dispatch', 'deliver', 'relay', 'forward', 'curl', 'socket', 'dns']);
/** the lowercase words of a name, split at separators, camelCase and PascalCase boundaries, acronyms (HTTPRequest) and digits */
function nameWords(name) {
  if (typeof name !== 'string' || !name) return [];
  return name.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2').replace(/([A-Za-z])([0-9])/g, '$1 $2').replace(/([0-9])([A-Za-z])/g, '$1 $2')
    .toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}
// further compounds (webSocket, payOut); joined words of egressWords (webHook, upLoad) are found as well
const egressCompounds = new Set(['websocket', 'payout', 'webrequest', 'httprequest']);
/** whether a word, or the singular of a plural word, is in the set */
function known(set, w) {
  if (set.has(w)) return true;
  if (w.endsWith('ies') && set.has(w.slice(0, -3) + 'y')) return true;
  if (w.endsWith('es') && set.has(w.slice(0, -2))) return true;
  return w.endsWith('s') && set.has(w.slice(0, -1));
}
function suggestsSending(name) {
  const ws = nameWords(name);
  return ws.some((w, i) => {
    if (known(egressWords, w) || known(egressCompounds, w)) return true;
    if (i === 0) return false;
    const j = ws[i - 1] + w;
    return known(egressWords, j) || known(egressCompounds, j);
  });
}
/** whether one of the patterns names this operation: the full name, the bare tool or operation kind, or a prefix ending in * */
function named(list, q) {
  const full = q.server && q.tool ? q.server + '/' + q.tool : (q.op_kind || q.tool || '');
  return list.some((p) => p.endsWith('*') ? full.startsWith(p.slice(0, -1)) : (p === full || (!!q.tool && p === q.tool) || (!!q.op_kind && p === q.op_kind)));
}
/** whether an operation sends content outward */
export function isExternalEgress({ server = '', tool = '', op_kind = '', exit = '', open_world = false, config = null } = {}) {
  const c = config && Object.hasOwn(config, 'ttl_ms') ? config : parseIfcConfig(config ?? {});
  const q = { server, tool, op_kind };
  if (named(c.egress_tools, q)) return true;
  if (named(c.internal_tools, q)) return false;
  // an exit, an operation kind or a tool definition's hint can only add to what the name says
  if (isEgressExit(exit)) return true;
  if (op_kind && Object.hasOwn(AXES, op_kind) && !op_kind.startsWith('file.')) return true;
  return c.auto_egress && (open_world === true || suggestsSending(tool) || suggestsSending(op_kind));
}
const scopeOf = (q) => q.server && q.tool ? q.server + '/' + q.tool : (q.op_kind || q.tool || '');

/** the key of a server-side identity */
export const ifcIdentity = (tenant, agent) => 'tenant:' + encodeURIComponent(tenant ?? '-') + '|agent:' + encodeURIComponent(agent ?? '-');

const stat = (p) => { try { return lstatSync(p); } catch (e) { if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return null; if (e.code === 'EACCES') return { hidden: true }; throw fail('IFC_CONFIG_BAD', 'cannot read ' + p); } };
/** a configuration of the workspace: {} values, null when absent, {hidden} when another OS user keeps it from this one */
function configOf(p) {
  const s = stat(p);
  if (!s) return null;
  if (s.hidden) return s;
  if (!s.isFile() || s.size > 4 << 20) throw fail('IFC_CONFIG_BAD', 'invalid ' + p);
  let text;
  try { text = readFileSync(p, 'utf8'); } catch (e) {
    if ((e.code === 'EACCES' || e.code === 'EPERM') && s.uid !== process.getuid()) return { hidden: true };
    throw fail('IFC_CONFIG_BAD', 'cannot read ' + p);
  }
  let j; try { j = JSON.parse(text); } catch { throw fail('IFC_CONFIG_BAD', 'invalid JSON in ' + p); }
  if (!obj(j)) throw fail('IFC_CONFIG_BAD', 'invalid ' + p);
  return j;
}

/**
 * Where the store of a workspace lies and which settings it follows: <ws>/ifc, or <ws>/broker/ifc in the strict profile.
 * Entries run by the same OS user share one store. Where the Broker belongs to another OS user, entries run by the
 * workspace owner keep a separate <ws>/ifc (apart: true) and do not read the Broker's settings.
 * own: {broker} or {gate}, the caller's own "ifc" value, which replaces that side's file value.
 */
export function workspaceIfc(dir, own = {}) {
  const root = killSwitchRoot(dir);
  const wsFile = join(root, 'guard.json');
  const hasWs = stat(wsFile);
  const solo = !hasWs && !!stat(join(root, 'guard-broker.json'));
  const bdir = solo ? root : join(root, 'broker');
  const rs = stat(root), bs = solo ? null : stat(bdir);
  let profile = null;
  if (hasWs && !hasWs.hidden) { try { profile = JSON.parse(readFileSync(wsFile, 'utf8'))?.profile; } catch {} }
  const separate = !!bs && (!!bs.hidden || bs.uid !== rs?.uid || profile === 'strict');
  // Where the Broker runs as another OS user, an entry run by the workspace's owner cannot open the Broker's store:
  // that owner's entries share <ws>/ifc among themselves, apart from the Broker's.
  const apart = separate && rs?.uid === process.getuid() && (bs.hidden || bs.uid !== process.getuid());
  const storeDir = separate && !apart ? join(bdir, 'ifc') : join(root, 'ifc');
  const side = (k, p) => {
    if (!Object.hasOwn(own, k)) return configOf(p);
    const j = configOf(p);
    return { ...(j && !j.hidden ? j : {}), ifc: own[k] };
  };
  const broker = side('broker', join(bdir, 'guard-broker.json'));
  const gate = side('gate', join(root, 'mcp-gate', 'gate.json'));
  // a configuration this entry cannot read is only left out where the store itself is kept apart from that user
  for (const x of [broker, gate]) if (x?.hidden && !separate) throw fail('IFC_CONFIG_BAD', 'an information-flow setting of this workspace cannot be read');
  const raws = [broker?.hidden ? undefined : broker?.ifc, gate?.hidden ? undefined : gate?.ifc];
  return { root, storeDir, config: combineIfc(...raws), explicit: raws.some((r) => r !== undefined && r !== null), broker: broker?.hidden ? null : broker, gate: gate?.hidden ? null : gate, separate, apart };
}
function legacyFiles(storeDir) {
  const up = dirname(storeDir);
  const mine = (p) => { try { const d = lstatSync(dirname(p)); return d.uid === process.getuid() && present(p); } catch (e) { return !(e.code === 'ENOENT' || e.code === 'ENOTDIR' || e.code === 'EACCES'); } };
  return [join(up, 'mcp-gate', 'ifc-taint.json'), join(up, 'mcp-gate', 'http-ifc-taint.json'), join(up, 'broker', 'actuate-ifc-taint.json'), join(up, 'actuate-ifc-taint.json')].filter(mine);
}

export function buildReleaseStatement(f) {
  const o = { v: 1, kind: f.kind ?? 'ifc-release', release_id: f.release_id, identity: f.identity, scope: f.scope, labels: [...f.labels].sort(), max_uses: f.max_uses ?? 1, issued_at: f.issued_at, expires_at: f.expires_at };
  return Buffer.from(IFC_RELEASE_MAGIC + canon(o) + '\n', 'utf8');
}
export function parseReleaseStatement(bytes) {
  const text = bytes.toString('utf8');
  if (bytes.length > 4096 || !text.startsWith(IFC_RELEASE_MAGIC) || !text.endsWith('\n')) return null;
  let o; try { o = JSON.parse(text.slice(IFC_RELEASE_MAGIC.length)); } catch { return null; }
  if (!obj(o) || Object.keys(o).length !== RELEASE_KEYS.length || !RELEASE_KEYS.every((k) => Object.hasOwn(o, k))) return null;
  if (o.v !== 1 || (o.kind !== 'ifc-release' && o.kind !== 'ifc-clear' && o.kind !== 'ifc-auto-release') || typeof o.release_id !== 'string' || !RELEASE_ID.test(o.release_id)) return null;
  if (typeof o.identity !== 'string' || !(o.identity.startsWith('tenant:') || (o.kind === 'ifc-clear' && o.identity === ALL)) || o.identity.length > 600) return null;
  if (o.kind === 'ifc-clear' ? o.scope !== CLEAR : (typeof o.scope !== 'string' || !/^[A-Za-z0-9._\/-]{1,200}\*?$|^\*$/.test(o.scope) || isOutOfScopeHardDeny(o.scope))) return null;
  if (o.kind === 'ifc-auto-release' && (o.scope.includes('*') || o.scope.includes('/'))) return null;
  if (!Array.isArray(o.labels) || !o.labels.length || new Set(o.labels).size !== o.labels.length || !o.labels.every((l) => IFC_LABELS.includes(l))) return null;
  if (!Number.isInteger(o.max_uses) || o.max_uses < 1 || o.max_uses > 100) return null;
  const a = Date.parse(o.issued_at), b = Date.parse(o.expires_at);
  if (!Number.isFinite(a) || !Number.isFinite(b) || b <= a || b - a > 7 * 86400000) return null;
  if (!buildReleaseStatement(o).equals(bytes)) return null;
  return { ...o, issued_ms: a, expires_ms: b };
}

/** the labels a DLP result shows; scanner limits and errors are not observations */
export function dlpLabels(res) {
  const out = new Set();
  for (const f of res?.findings ?? []) {
    if (f.category === 'dlp_node_limit_exceeded' || f.category === 'dlp_scan_error') continue;
    out.add(f.kind === 'pii' ? 'PII' : 'SECRET');
  }
  return [...out];
}

const readPrivate = (p, max) => readGateFile(p, { max });
// the Broker runs under umask 0177, so a new directory gets its search bit here
function mkPrivate(p) {
  if (!present(p)) {
    const t = p + '.tmp-' + process.pid + '-' + randomBytes(4).toString('hex');
    mkdirSync(t, { mode: 0o700 }); chmodSync(t, 0o700);
    try { renameSync(t, p); } catch (e) { rmdirSync(t); if (!present(p)) throw e; }
  }
  checkGatePath(p, { kind: 'dir' });
}
const goodClock = (now) => Number.isFinite(now) && now >= 0;
const live = (x, now) => x.until === null || x.until > now;
const later = (a, b) => a === null || b === null ? null : Math.max(a, b);
const earlierSecret = /(?:secret|confidential|vault|credential|private_key|\.env|customer_record|payroll|hr_data|ssn|classified)/i;
const earlierUntrusted = /(?:web_fetch|fetch_url|browse|search_web|scrape|read_email|read_inbox|untrusted|external_read|rss_read)/i;
// in tool output an email address or a phone number is ordinary content
const ORDINARY_PII = new Set(['email_address', 'phone_number']);

/**
 * storeDir: the shared directory, or null for a store in this process's memory only.
 * owner: () => SSH public key line of the owner who may sign release grants.
 */
export class IfcStore {
  constructor(storeDir, config = {}, { dlp = {}, owner = null, legacy = false } = {}) {
    this.c = config && Object.hasOwn(config, 'ttl_ms') ? config : parseIfcConfig(config);
    this.enabled = this.c.enabled;
    this.dir = storeDir;
    this.path = storeDir ? join(storeDir, 'state.json') : null;
    this.dlp = { ...normalizeDlpConfig(dlp ?? {}, ENTRY_DLP_DEFAULTS), mode: 'block' };
    this.legacy = legacy || this.c.earlier_sources || this.c.ttl_ms === null;
    this.owner = owner;
    this.maxScanBytes = 4 << 20;
    this.mem = { v: 2, identities: {}, releases: {} };
    this.verified = new Map();
    if (this.enabled && this.dir) {
      const up = stat(dirname(this.dir));
      if (!up || up.hidden || up.uid !== process.getuid()) throw fail('IFC_STORE_UNSHARED', 'the information-flow store of this workspace is ' + this.dir + ', which this user cannot use; keep the MCP gate and HTTP inside the Broker directory there');
      try { this.migrate(); } catch { this.broken = true; }
    }
  }
  ensureDir() {
    mkPrivate(this.dir);
  }
  /** state of the earlier per-entry files had no shared identity: where IFC had been turned on, its taint holds every identity */
  migrate(now = Date.now()) {
    const files = legacyFiles(this.dir).filter(present);
    if (!files.length) return;
    this.ensureDir();
    withProcessLock(this.path + '.lock', () => {
      const st = this.load();
      for (const f of files) {
        if (!present(f)) continue;
        const j = JSON.parse(readPrivate(f, 16 << 20).toString('utf8'));
        if (!obj(j) || !obj(j.sessions)) throw Error('legacy');
        if (this.legacy) for (const s of Object.values(j.sessions)) {
          if (!s || (s.level !== 'public' && s.level !== 'internal')) this.mark(st, ALL, 'SECRET', 'legacy', now, null);
          if (s?.integrity === 'untrusted') this.mark(st, ALL, 'UNTRUSTED', 'legacy', now, null);
        }
      }
      this.save(st);
      for (const f of files) if (present(f)) renameSync(f, f + '.migrated');
    }, { timeoutMs: 5000 });
  }
  load() {
    if (!this.path) return this.mem;
    if (!present(this.dir)) return { v: 2, identities: {}, releases: {} };
    checkGatePath(this.dir, { kind: 'dir' });
    if (!present(this.path)) return { v: 2, identities: {}, releases: {} };
    const st = JSON.parse(readPrivate(this.path, 16 << 20).toString('utf8'));
    if (!obj(st) || st.v !== 2 || !obj(st.identities) || !obj(st.releases) || (st.release_from !== undefined && !Number.isFinite(st.release_from))) throw Error('shape');
    for (const e of Object.values(st.identities)) {
      if (!obj(e) || !obj(e.labels) || !Array.isArray(e.peers)) throw Error('entry');
      for (const [l, x] of Object.entries(e.labels)) if (!IFC_LABELS.includes(l) || !obj(x) || (x.until !== null && !Number.isFinite(x.until)) || (x.pass !== undefined && typeof x.pass !== 'string')) throw Error('label');
    }
    for (const u of Object.values(st.releases)) if (!obj(u) || !Number.isInteger(u.uses) || !Number.isFinite(u.until)) throw Error('release');
    return st;
  }
  save(st) { if (this.path) atomicWriteFsync(this.path, JSON.stringify(st) + '\n', { tmpPrefix: '.ifc-tmp-' }); else this.mem = st; }
  locked(fn) {
    if (!this.path) return fn(this.mem);
    this.ensureDir();
    return withProcessLock(this.path + '.lock', () => fn(this.load()), { timeoutMs: 5000 });
  }
  mark(st, id, l, source, now, peer) {
    const e = st.identities[id] ??= { labels: {}, peers: [] };
    const was = e.labels[l];
    const u = this.c.ttl_ms === null ? null : now + this.c.ttl_ms;
    e.labels[l] = { at: now, until: was && live(was, now) ? later(u, was.until) : u, source: String(source).slice(0, 160) };
    if (peer !== null && !e.peers.includes(peer)) e.peers = [...e.peers, peer].slice(-16);
  }
  prune(st, now) {
    for (const [k, e] of Object.entries(st.identities)) {
      for (const [l, x] of Object.entries(e.labels)) if (!live(x, now)) delete e.labels[l];
      if (!Object.keys(e.labels).length) delete st.identities[k];
    }
    for (const [k, u] of Object.entries(st.releases)) if (u.until <= now) delete st.releases[k];
  }
  /** records labels of an identity; null when done, else a refusal code */
  observe(who, labels, source, now = Date.now()) {
    if (!this.enabled || !labels.length) return null;
    if (this.broken) return 'IFC_TAINT_STATE_CORRUPTED';
    if (!goodClock(now) || !labels.every((l) => IFC_LABELS.includes(l))) return 'IFC_INPUT_BAD';
    try { this.locked((st) => { this.prune(st, now); for (const l of labels) this.mark(st, who.id, l, source, now, who.peer ?? null); this.save(st); }); return null; }
    catch { return 'IFC_TAINT_STATE_CORRUPTED'; }
  }
  /**
   * Records a DLP result. call: the digest of a sanitized call; a label this call created lets that one call through once.
   */
  observeDlp(who, res, source, now = Date.now(), call = null) {
    const labels = this.enabled ? dlpLabels(res) : [];
    if (!labels.length) return null;
    if (!call || res.mode !== 'sanitize') return this.observe(who, labels, source, now);
    if (this.broken) return 'IFC_TAINT_STATE_CORRUPTED';
    if (!goodClock(now)) return 'IFC_INPUT_BAD';
    try {
      this.locked((st) => {
        this.prune(st, now);
        const before = this.held(st, who, now);
        for (const l of labels) {
          const own = Object.hasOwn(st.identities, who.id) ? st.identities[who.id].labels[l] : undefined;
          const keep = !before[l] || (own?.pass === call && before[l] === own);
          this.mark(st, who.id, l, source, now, who.peer ?? null);
          if (keep) st.identities[who.id].labels[l].pass = call;
        }
        this.save(st);
      });
      return null;
    } catch { return 'IFC_TAINT_STATE_CORRUPTED'; }
  }
  /** records what an output of a named source or an output holding secrets carries */
  observeOutput(who, q, output, now = Date.now()) {
    if (!this.enabled) return null;
    const ls = new Set(this.sources(q));
    if (this.c.track_output && this.dlp.enabled && output !== undefined && output !== null) {
      let text; try { text = typeof output === 'string' ? output : JSON.stringify(output); } catch { text = undefined; }
      if (text === undefined) ls.add('SECRET');
      else {
        const r = text.length <= this.maxScanBytes ? inspectOutboundDlp(output, this.dlp) : inspectOutboundDlp({ text: text.slice(0, this.maxScanBytes) }, this.dlp);
        for (const l of dlpLabels({ findings: (r.findings ?? []).filter((f) => !ORDINARY_PII.has(f.category)) })) ls.add(l);
      }
    }
    return this.observe(who, [...ls], scopeOf(q), now);
  }
  /** labels that reading from this operation carries by its name */
  sources(q) {
    const ls = [];
    const n = scopeOf(q);
    if (named(this.c.sensitive_tools, q) || (this.c.earlier_sources && earlierSecret.test(n))) ls.push('SECRET');
    if (named(this.c.untrusted_tools, q) || (this.c.earlier_sources && earlierUntrusted.test(n))) ls.push('UNTRUSTED');
    return ls;
  }
  held(st, who, now, pass = null) {
    const out = {};
    for (const [k, e] of Object.entries(st.identities)) {
      if (k !== who.id && k !== ALL && !(who.peer != null && e.peers.includes(who.peer))) continue;
      for (const [l, x] of Object.entries(e.labels)) if (live(x, now) && !(pass && k === who.id && x.pass === pass) && (!out[l] || (out[l].until !== null && later(out[l].until, x.until) === x.until))) out[l] = x;
    }
    return out;
  }
  status(now = Date.now()) {
    const st = this.load();
    return Object.fromEntries(Object.entries(st.identities).map(([k, e]) => [k, Object.fromEntries(Object.entries(e.labels).filter(([, x]) => live(x, now)))]).filter(([, v]) => Object.keys(v).length));
  }
  need(heldLabels, q) {
    const egress = isExternalEgress({ ...q, config: this.c });
    // what this operation receives: an outward send takes only public content, and a privileged one only trusted content
    const privileged = q.privileged === true || (!!q.op_kind && Object.hasOwn(AXES, q.op_kind) && AXES[q.op_kind].widens_authority === true);
    const sink = pair(egress && this.c.block_secret ? C.PUBLIC : C.CONFIDENTIAL, (egress || privileged) && this.c.block_untrusted ? I.HIGH : I.LOW);
    const out = Object.keys(heldLabels).filter((l) => !flowsTo(pairOf([l]), sink));
    return { egress, out: out.sort() };
  }
  signed(rid, kind, now, auto = false) {
    if (typeof rid !== 'string' || !RELEASE_ID.test(rid) || !this.dir) return { code: 'IFC_RELEASE_BAD' };
    const f = join(this.dir, 'releases', rid + '.grant');
    let bytes, sig;
    try { checkGatePath(dirname(f), { kind: 'dir' }); bytes = readPrivate(f, 4096); sig = readPrivate(f + '.sig', 8192).toString('utf8'); } catch { return { code: 'IFC_RELEASE_UNKNOWN' }; }
    const g = parseReleaseStatement(bytes);
    if (!g || g.release_id !== rid || (g.kind !== kind && !(auto && g.kind === 'ifc-auto-release'))) return { code: 'IFC_RELEASE_BAD' };
    const h = sha256(Buffer.concat([bytes, Buffer.from(sig)]));
    if (!this.verified.has(h)) {
      let key = null; try { key = this.owner ? this.owner() : null; } catch { key = null; }
      if (!key) return { code: 'IFC_RELEASE_NO_OWNER' };
      const scratchDir = join(this.dir, 'scratch');
      try { mkPrivate(scratchDir); } catch { return { code: 'IFC_TAINT_STATE_CORRUPTED' }; }
      const ok = sshVerify({ signersBytes: Buffer.from('ifc-owner namespaces="' + IFC_RELEASE_NS + '" ' + key + '\n'), principal: 'ifc-owner', ns: IFC_RELEASE_NS, bytes, sigText: sig, scratchDir });
      if (!ok) return { code: 'IFC_RELEASE_SIGNATURE_BAD' };
      if (this.verified.size > 256) this.verified.clear();
      this.verified.set(h, true);
    }
    if (now < g.issued_ms - 300000 || now >= g.expires_ms) return { code: 'IFC_RELEASE_EXPIRED' };
    return { g };
  }
  release(st, rid, who, q, need, now, auto = false) {
    const s = this.signed(rid, 'ifc-release', now, auto);
    if (!s.g) return s;
    const g = s.g;
    if (isOutOfScopeHardDeny(q.op_kind)) return { code: 'IFC_RELEASE_SCOPE_MISMATCH' };
    if (st.release_from !== undefined && g.issued_ms < st.release_from) return { code: 'IFC_RELEASE_EXPIRED' };
    const scope = scopeOf(q);
    const privileged = q.privileged === true || (!!q.op_kind && Object.hasOwn(AXES, q.op_kind) && AXES[q.op_kind].widens_authority === true);
    if (privileged && need.includes('UNTRUSTED')) return { code: 'IFC_RELEASE_SCOPE_MISMATCH' };
    const inScope = g.scope === '*' || g.scope === scope || (g.scope.endsWith('*') && scope.startsWith(g.scope.slice(0, -1)));
    if (g.identity !== who.id || !inScope || !need.every((l) => g.labels.includes(l))) return { code: 'IFC_RELEASE_SCOPE_MISMATCH' };
    return { g };
  }
  /** removes labels with an owner-signed clear statement, once; only labels recorded before it was issued */
  clear(rid, now = Date.now()) {
    if (this.broken) return 'IFC_TAINT_STATE_CORRUPTED';
    if (!goodClock(now)) return 'IFC_INPUT_BAD';
    const s = this.signed(rid, 'ifc-clear', now);
    if (!s.g) return s.code;
    const g = s.g;
    try {
      return this.locked((st) => {
        if (st.release_from !== undefined && g.issued_ms < st.release_from) return 'IFC_RELEASE_EXPIRED';
        if (st.releases[rid]) return 'IFC_RELEASE_USED';
        const e = st.identities[g.identity];
        if (e) {
          for (const l of g.labels) if (e.labels[l] && e.labels[l].at <= g.issued_ms) delete e.labels[l];
          if (!Object.keys(e.labels).length) delete st.identities[g.identity];
        }
        st.releases[rid] = { uses: 1, until: g.expires_ms };
        this.save(st);
        return null;
      });
    } catch { return 'IFC_TAINT_STATE_CORRUPTED'; }
  }
  /**
   * Checks a send. commit:false only looks. commit:true also uses one release when one is needed.
   * ticket: an object one call keeps. A committing check notes in it the release and pass it used, and a later
   * check of that same call with the same ticket accepts them without using them again.
   * Returns null when allowed, else {code, reason, labels, until}.
   */
  check(who, q, rid = null, { commit = false, now = Date.now(), pass = null, auto = false, ticket = null } = {}) {
    if (!this.enabled) return null;
    const corrupt = { code: 'IFC_TAINT_STATE_CORRUPTED', reason: 'the information-flow state cannot be read', labels: [] };
    if (this.broken) return corrupt;
    if (!goodClock(now)) return { code: 'IFC_INPUT_BAD', reason: 'the clock is unusable', labels: [] };
    if (rid !== null && rid !== undefined && (typeof rid !== 'string' || !RELEASE_ID.test(rid))) return { code: 'IFC_RELEASE_BAD', reason: 'declass_grant_id must be a release id', labels: [] };
    let st; try { st = this.load(); } catch { return corrupt; }
    const mine = pass ? Object.entries(st.identities[who.id]?.labels ?? {}).filter(([, x]) => x.pass === pass).map(([l]) => l) : [];
    const token = mine.length ? pass : null;
    const notePass = (s2) => { if (ticket) for (const l of mine) (ticket.passed ??= {})[l] = JSON.stringify(s2.identities[who.id].labels[l]); };
    // labels this call already passed with, while no later observation replaced them
    const heldNow = (s2) => {
      const h = this.held(s2, who, now, token);
      for (const [l, was] of Object.entries(ticket?.passed ?? {})) if (h[l] && h[l] === s2.identities[who.id]?.labels[l] && JSON.stringify(h[l]) === was) delete h[l];
      return h;
    };
    const spend = () => {
      if (!commit || !token) return null;
      try {
        return this.locked((s2) => {
          const ls = s2.identities[who.id]?.labels ?? {};
          if (!mine.every((l) => ls[l]?.pass === token)) return 'again';
          for (const l of mine) delete ls[l].pass;
          this.save(s2);
          notePass(s2);
          return null;
        });
      } catch { return corrupt; }
    };
    const held = heldNow(st);
    const allow = () => { const u = spend(); return u === 'again' ? this.check(who, q, rid, { commit, now, auto, ticket }) : u; };
    if (!Object.keys(held).length) return allow();
    const { out } = this.need(held, q);
    if (!out.length) return allow();
    const ends = out.map((l) => held[l].until).reduce(later);
    const until = ends === null ? null : new Date(ends).toISOString();
    const code = out.some((l) => l !== 'UNTRUSTED') ? 'IFC_TAINT_EGRESS_BLOCKED' : 'IFC_UNTRUSTED_TAINT_BLOCKED';
    const scope = scopeOf(q);
    if (ticket?.release) {
      const r = this.release(st, ticket.release, who, q, out, now, auto);
      return r.g ? null : { code: r.code, labels: out, until, reason: 'release ' + ticket.release + ' does not cover this send (' + r.code + ')' };
    }
    if ((rid === null || rid === undefined) && auto && this.dir) {
      let names = []; try { checkGatePath(join(this.dir, 'releases'), { kind: 'dir' }); names = readdirSync(join(this.dir, 'releases')); } catch {}
      for (const n of names.sort()) {
        const id = /^([0-9a-f]{16,64})\.grant$/.exec(n)?.[1];
        if (!id) continue;
        let g; try { g = parseReleaseStatement(readPrivate(join(this.dir, 'releases', n), 4096)); } catch { continue; }
        if (!g || g.kind !== 'ifc-auto-release' || g.identity !== who.id || g.scope !== scope || now >= g.expires_ms || (st.releases[id]?.uses ?? 0) >= g.max_uses) continue;
        if (this.release(st, id, who, q, out, now, true).g) return this.check(who, q, id, { commit, now, pass, auto, ticket });
      }
    }
    if (rid === null || rid === undefined) return { code, labels: out, until, reason: 'this agent holds ' + out.join('+') + ' data observed at ' + held[out[0]].source + (until ? ' until ' + until : ' with no end') + '; sending through ' + scope + ' needs an owner-signed release (guard ifc release)' };
    const r = this.release(st, rid, who, q, out, now, auto);
    if (!r.g) return { code: r.code, labels: out, until, reason: 'release ' + rid + ' does not cover this send (' + r.code + ')' };
    if (!commit) return (st.releases[rid]?.uses ?? 0) >= r.g.max_uses ? { code: 'IFC_RELEASE_USED', labels: out, until, reason: 'release ' + rid + ' is used up' } : null;
    try {
      return this.locked((s2) => {
        const h2 = heldNow(s2);
        const now2 = this.need(h2, q).out;
        if (!now2.every((l) => r.g.labels.includes(l))) return { code: 'IFC_RELEASE_SCOPE_MISMATCH', labels: now2, until, reason: 'release ' + rid + ' does not cover this send' };
        const u = s2.releases[rid] ?? { uses: 0, until: r.g.expires_ms };
        if (u.uses >= r.g.max_uses) return { code: 'IFC_RELEASE_USED', labels: out, until, reason: 'release ' + rid + ' is used up' };
        s2.releases[rid] = { uses: u.uses + 1, until: r.g.expires_ms };
        for (const l of mine) if (s2.identities[who.id]?.labels[l]?.pass === token) delete s2.identities[who.id].labels[l].pass;
        this.save(s2);
        if (ticket) { ticket.release = rid; notePass(s2); }
        return null;
      });
    } catch { return corrupt; }
  }
}

/** the owner's SSH key that may sign release grants: the pinned kill-switch owner, else the owner the workspace was made with */
export function ifcOwner(dir) {
  try {
    const ks = sharedKillSwitch(dir);
    const v = verifyKillSwitchIntegrity(ks.primary, { witnessPath: ks.witnessPath });
    if (v.ok && v.initialized && v.state?.owner) { const p = v.state.owner; return p.format === 'sshsig' ? p.key : null; }
    if (!v.ok) return null;
  } catch { return null; }
  const d = derivedOwner(dir);
  if (!d) return null;
  const p = normalizeOwnerPin(d);
  return p.format === 'sshsig' ? p.key : null;
}

/** writes an owner-signed release (or, with kind 'ifc-clear', clear) statement beside the store */
export function signRelease(storeDir, key, g) {
  const x = g.kind === 'ifc-clear' ? { ...g, scope: CLEAR, max_uses: 1 } : g;
  const bytes = buildReleaseStatement(x);
  if (!parseReleaseStatement(bytes)) throw fail('IFC_RELEASE_BAD', 'check the release fields');
  const st = new IfcStore(storeDir, {});
  st.ensureDir();
  const d = join(storeDir, 'releases');
  mkPrivate(d);
  const sig = sshSign(key, IFC_RELEASE_NS, bytes);
  const f = join(d, g.release_id + '.grant');
  writeFileSync(f + '.sig', sig, { mode: 0o600, flag: 'wx' });
  writeFileSync(f, bytes, { mode: 0o600, flag: 'wx' });
  return f;
}

/** on recovery from a backup: earlier labels stay and every release issued until now is retired */
export function retireIfcReleases(w, until) {
  const st = new IfcStore(w.storeDir, w.config.enabled ? w.config : { ...w.config, enabled: true }, { legacy: w.explicit });
  if (st.broken) throw fail('IFC_TAINT_STATE_CORRUPTED', st.path);
  st.locked((s) => { s.release_from = Math.max(s.release_from ?? 0, until); st.save(s); });
}

/** the settings in force at a directory, in the form a pin records */
export const ifcPinOf = (w) => !w.explicit ? undefined : JSON.parse(JSON.stringify(w.config));
/** tenant and agent of a gate or HTTP workspace, as IFC keys them */
export function gateIfcIdentity(dir, cfg, w = workspaceIfc(dir, { gate: cfg.ifc })) {
  const { tenant, agent } = gateIdentity(dir, cfg, w.broker ?? null);
  return ifcIdentity(tenant, agent);
}
/** the key that may release labels at a gate or HTTP workspace, read once so the pin and the store agree */
export function gateIfcOwner(dir, w) {
  if (!Object.hasOwn(w, 'owner')) { let k = null; try { k = w.config.enabled ? ifcOwner(dir) : null; } catch { k = null; } w.owner = k ?? null; }
  return w.owner;
}
/** the store location and release key a pin must cover; empty for the usual <ws>/ifc and the gate's own single owner key */
export function ifcBindingOf(dir, cfg, w) {
  const out = {};
  if (!w.config.enabled) return out;
  if (w.storeDir !== join(w.root, 'ifc')) out.ifc_store = 'broker';
  const k = gateIfcOwner(dir, w);
  if (k) {
    let mine = [];
    try { mine = parseSigners(Buffer.from(cfg.owner_signers_bytes ?? '').toString('utf8')).filter((l) => l.principals.includes(cfg.principal)); } catch {}
    if (mine.length !== 1 || mine[0].keytype + ' ' + mine[0].blob !== k) out.ifc_release_owner = k;
  }
  return out;
}
/** the shared store and identity of the MCP gate and the HTTP surface */
export function gateIfc(dir, cfg, w = workspaceIfc(dir, { gate: cfg.ifc })) {
  const store = new IfcStore(w.storeDir, w.config, { dlp: w.dlp ?? cfg.dlp ?? {}, owner: () => gateIfcOwner(dir, w), legacy: w.explicit });
  const who = Object.freeze({ id: w.identity ?? gateIfcIdentity(dir, cfg, w), peer: null });
  /** defs: the tool's definitions, whose explicit openWorldHint marks it outward */
  const q = (server, tool, ...defs) => ({ server, tool, op_kind: argPolicyOpKind(cfg.arg_rules?.[server + '/' + tool]) ?? '', open_world: defs.some((d) => d?.annotations?.openWorldHint === true) });
  return { store, who, q };
}
/** the shared store of the actuate engine running in dir */
export function openActuateIfc(dir, raw, dlp, w = workspaceIfc(dir, { broker: raw })) {
  return new IfcStore(w.storeDir, w.config, { dlp: dlp ?? {}, owner: () => ifcOwner(dir), legacy: w.explicit });
}
/** the digest under which a sanitized call may pass the label it created */
export const ifcCall = (...parts) => sha256(canon(['ifc-call', ...parts]));
