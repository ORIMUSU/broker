// Where the product entry points find the kill switch and which owner key may release it.
import { lstatSync, readFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, normalize, relative, resolve, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { checkKillSwitch, normalizeOwnerPin, verifyKillSwitchIntegrity, initKillSwitch, pinKillSwitchOwner } from './kill-switch.mjs';
import { parseSigners, parsePin, parseProfile } from '../sshsig.mjs';
import { PRINCIPAL } from '../approval.mjs';

const bad = (code, detail) => Object.assign(new Error(code + (detail ? ': ' + detail : '')), { code, detail });
const present = (p) => { try { lstatSync(p); return true; } catch (e) { return !(e && e.code === 'ENOENT'); } };
const readJson = (p) => { try { const s = lstatSync(p); if (!s.isFile()) return null; return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
const absPath = (p) => typeof p === 'string' && isAbsolute(p) && normalize(p) === p;
const plain = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

/** guard-broker.json "kill_switch": { dir?, required?, witness_path? } */
export function parseKillSwitchConfig(v) {
  if (v === undefined) return { dir: null, required: false, witnessPath: null };
  if (!plain(v) || Object.keys(v).some((k) => !['dir', 'required', 'witness_path'].includes(k))) throw bad('KILL_SWITCH_CONFIG_BAD', 'kill_switch takes dir, required and witness_path');
  if (v.dir !== undefined && !absPath(v.dir)) throw bad('KILL_SWITCH_CONFIG_BAD', 'kill_switch.dir must be an absolute path');
  if (v.witness_path !== undefined && !absPath(v.witness_path)) throw bad('KILL_SWITCH_CONFIG_BAD', 'kill_switch.witness_path must be an absolute path');
  if (v.required !== undefined && typeof v.required !== 'boolean') throw bad('KILL_SWITCH_CONFIG_BAD', 'kill_switch.required must be boolean');
  return { dir: v.dir ?? null, required: v.required === true, witnessPath: v.witness_path ?? null };
}

const foreign = (p) => { try { return lstatSync(p).uid !== process.getuid(); } catch (e) { return e.code === 'EACCES'; } };
/** a counterpart entry's configuration: null when absent (or owned by another OS user of a separate-user layout) */
function counterpart(p) {
  let s;
  try { s = lstatSync(p); } catch (e) {
    if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return null;
    if (e.code === 'EACCES' && foreign(dirname(p))) return null;
    throw bad('KILL_SWITCH_CONFIG_BAD', 'cannot read ' + p);
  }
  if (!s.isFile() || s.size > 4 * 1024 * 1024) throw bad('KILL_SWITCH_CONFIG_BAD', 'invalid ' + p);
  let text;
  try { text = readFileSync(p, 'utf8'); } catch (e) {
    if (e.code === 'EACCES' && s.uid !== process.getuid()) return null;
    throw bad('KILL_SWITCH_CONFIG_BAD', 'cannot read ' + p);
  }
  let j; try { j = JSON.parse(text); } catch { throw bad('KILL_SWITCH_CONFIG_BAD', 'invalid JSON in ' + p); }
  if (!plain(j)) throw bad('KILL_SWITCH_CONFIG_BAD', 'invalid ' + p);
  return j;
}

/** the workspace a directory belongs to: <ws>/broker is <ws> */
export function killSwitchRoot(dir) {
  const d = resolve(dir);
  if (basename(d) === 'broker' && !present(join(d, 'guard.json')) && !present(join(d, 'mcp-gate', 'gate.json'))) {
    const ws = dirname(d);
    if (['guard.json', 'kill-switch', join('mcp-gate', 'gate.json')].some((x) => present(join(ws, x)))) return ws;
  }
  return d;
}

function gateKillSwitch(g) {
  if (!g) return { required: false, witnessPath: null };
  const r = g.kill_switch_required, w = g.kill_switch_witness_path;
  if (r !== undefined && typeof r !== 'boolean') throw bad('KILL_SWITCH_CONFIG_BAD', 'kill_switch_required must be boolean');
  if (w !== undefined && w !== null && !absPath(w)) throw bad('KILL_SWITCH_CONFIG_BAD', 'kill_switch_witness_path must be an absolute path');
  return { required: r === true, witnessPath: w ?? null };
}

/**
 * The kill switch shared by every entry of one workspace (Broker, guard try, MCP gate, HTTP and the kill-switch CLI).
 * primary is where stops are recorded; others are further stores that are honoured too, such as <ws>/broker/kill-switch
 * left by an earlier version. broker and gate pass the caller's own already loaded configuration.
 */
export function sharedKillSwitch(dir, { broker, brokerDir, gate, witnessPath = null, required = false } = {}) {
  const root = killSwitchRoot(dir);
  const solo = brokerDir !== undefined ? resolve(brokerDir) === root : !present(join(root, 'guard.json')) && present(join(root, 'guard-broker.json'));
  const bdir = solo ? root : join(root, 'broker');
  const b = broker ?? parseKillSwitchConfig(counterpart(join(bdir, 'guard-broker.json'))?.kill_switch);
  const gp = join(root, 'mcp-gate', 'gate.json');
  const g = gateKillSwitch(gate ?? counterpart(gp));
  const top = join(root, 'kill-switch'), own = join(bdir, 'kill-switch');
  const w = readJson(join(root, 'guard.json'));
  const strict = w?.profile === 'strict' || (!w && !solo && present(own) && !present(top));
  const primary = b.dir ?? (strict ? own : top);
  const others = [...new Set([own, top])].filter((x) => x !== primary);
  const ws = [b.witnessPath, g.witnessPath, witnessPath ? resolve(witnessPath) : null].filter(Boolean);
  if (new Set(ws).size > 1) throw bad('KILL_SWITCH_CONFIG_BAD', 'the kill switch witness_path differs between the configurations of this workspace');
  return { root, primary, others, required: required === true || b.required || g.required, witnessPath: ws[0] ?? null };
}

/** the store a kill-switch command addresses: the primary one, or one of the further stores of the same workspace */
export function killSwitchStore(ks, store = null) {
  if (store === null || resolve(store) === ks.primary) return { dir: ks.primary, witnessPath: ks.witnessPath, required: ks.required };
  const o = resolve(store);
  if (!ks.others.includes(o)) throw bad('KILL_SWITCH_STORE_UNKNOWN', 'stores of this workspace: ' + [ks.primary, ...ks.others].join(', '));
  return { dir: o, witnessPath: null, required: false };
}

/** every kill-switch directory a Broker running in brokerDir honours; never empty */
export function brokerKillSwitchDirs(brokerDir, cfg = { dir: null, required: false, witnessPath: null }) {
  return sharedKillSwitch(brokerDir, { broker: cfg, brokerDir });
}

const gateKs = new WeakMap();
/** the kill switch of a loaded gate.json, resolved once so the pin and the checks use the same one */
export function gateKillSwitchOf(dir, cfg) {
  let ks = gateKs.get(cfg);
  if (!ks) { ks = sharedKillSwitch(dir, { gate: cfg }); gateKs.set(cfg, ks); }
  return ks;
}
/** what a pin records of that kill switch; null for the store guard init makes (<ws>/kill-switch, required) */
export function gateKillSwitchPin(dir, cfg) {
  const ks = gateKillSwitchOf(dir, cfg);
  const rel = (p) => { if (!p) return null; const r = relative(ks.root, p); return r && r !== '..' && !r.startsWith('..' + sep) && !isAbsolute(r) ? './' + r : p; };
  const witness = ks.witnessPath && ks.witnessPath !== cfg.kill_switch_witness_path ? rel(ks.witnessPath) : null;
  if (ks.primary === join(ks.root, 'kill-switch') && ks.required && !witness) return null;
  return { dir: rel(ks.primary), required: ks.required, ...(witness ? { witness_path: witness } : {}) };
}
/** the check of the MCP gate and the HTTP surface */
export function gateKillSwitchCheck(dir, cfg, { witnessPath = null, required = false } = {}) {
  let ks = cfg ? gateKillSwitchOf(dir, cfg) : sharedKillSwitch(dir, { gate: cfg });
  if (witnessPath || required) {
    const w = witnessPath ? resolve(witnessPath) : null;
    if (w && ks.witnessPath && w !== ks.witnessPath) throw bad('KILL_SWITCH_CONFIG_BAD', 'the kill switch witness_path differs between the configurations of this workspace');
    ks = { ...ks, witnessPath: ks.witnessPath ?? w, required: ks.required || required === true };
  }
  return (ctx) => checkKillSwitchAll(ks.primary, ks.others, ctx, { witnessPath: ks.witnessPath, requireInitialized: ks.required });
}

/** one check over a primary directory and any other directories the same Broker honours */
export function checkKillSwitchAll(primary, others, ctx, opts) {
  const r = checkKillSwitch(primary, ctx, { ...opts, serverIdentity: true });
  if (r.blocked) return r;
  for (const o of others ?? []) {
    const x = checkKillSwitch(o, ctx, { serverIdentity: true });
    if (x.blocked) return x;
  }
  return r;
}

const fingerprint = (blob) => 'SHA256:' + createHash('sha256').update(Buffer.from(blob, 'base64')).digest('base64').replace(/=+$/, '');

/** a configuration file that names the owner: a regular file of this user or root that nobody else can write */
function ownerFile(p) {
  let s;
  try { s = lstatSync(p); } catch { throw bad('KILL_SWITCH_OWNER_BAD', 'cannot read the owner configuration ' + p); }
  if (!s.isFile() || (s.mode & 0o022) || (s.uid !== process.getuid() && s.uid !== 0) || s.size > 262144) throw bad('KILL_SWITCH_OWNER_BAD', 'the owner configuration is not a safe file: ' + p);
  return readFileSync(p, 'utf8');
}
const ownerJson = (p) => { const t = ownerFile(p); try { return JSON.parse(t); } catch { throw bad('KILL_SWITCH_OWNER_BAD', 'invalid JSON in ' + p); } };
function ownerKey(path, principal, pins) {
  let lines;
  try { lines = parseSigners(ownerFile(path)); } catch (e) { if (e.code === 'KILL_SWITCH_OWNER_BAD') throw e; throw bad('KILL_SWITCH_OWNER_BAD', 'invalid signer list ' + path); }
  const mine = lines.filter((l) => l.principals.length === 1 && l.principals[0] === principal);
  if (mine.length !== 1) throw bad('KILL_SWITCH_OWNER_BAD', 'exactly one owner key is required in ' + path);
  if (pins && !pins.has(mine[0].fingerprint)) throw bad('KILL_SWITCH_OWNER_BAD', 'the owner key in ' + path + ' is not the pinned one');
  return { publicKey: mine[0].keytype + ' ' + mine[0].blob };
}

/** the owner key a workspace, a Broker directory or a gate directory was created with, or null when there is none */
export function derivedOwner(dir) {
  const at = resolve(dir), root = killSwitchRoot(at);
  if (root !== at) return recordedOwner(root) ?? recordedOwner(at);
  return recordedOwner(at);
}
function recordedOwner(d) {
  const ws = d;
  const gj = join(ws, 'guard.json');
  if (present(gj)) {
    let readable = true;
    try { lstatSync(gj); readFileSync(gj); } catch (e) { readable = false; if (e.code !== 'EACCES') throw bad('KILL_SWITCH_OWNER_BAD', 'cannot read guard.json'); }
    if (readable) {
      const w = ownerJson(gj);
      if (!plain(w) || w.format !== 'immune-guard-workspace-v1' || typeof w.owner_fingerprint !== 'string') throw bad('KILL_SWITCH_OWNER_BAD', 'guard.json names no owner');
      const f = join(ws, 'owner', 'charter_signers');
      let lines; try { lines = parseSigners(ownerFile(f)); } catch (e) { if (e.code === 'KILL_SWITCH_OWNER_BAD') throw e; throw bad('KILL_SWITCH_OWNER_BAD', 'invalid owner/charter_signers'); }
      if (lines.length !== 1 || fingerprint(lines[0].blob) !== w.owner_fingerprint) throw bad('KILL_SWITCH_OWNER_BAD', 'the workspace owner key does not match the fingerprint recorded by guard init');
      return { publicKey: lines[0].keytype + ' ' + lines[0].blob };
    }
  }
  // a Broker directory (and the strict layout seen by the Broker user): the Broker's configured approval owner
  const bc = [join(ws, 'broker', 'guard-broker.json'), join(d, 'guard-broker.json')].find(present);
  if (bc) {
    const a = ownerJson(bc)?.approval;
    if (!plain(a) || !absPath(a.allowed_signers) || (a.mode !== 'test' && a.mode !== 'prod')) throw bad('KILL_SWITCH_OWNER_BAD', 'guard-broker.json approval names no owner');
    let principal = PRINCIPAL.TEST, pins = null;
    try {
      if (a.deployment_profile !== undefined) ({ principal, pins } = parseProfile(ownerFile(a.deployment_profile)));
      else if (a.mode === 'prod') { principal = PRINCIPAL.FOUNDER; pins = parsePin(ownerFile(a.founder_pin)); }
    } catch (e) { if (e.code === 'KILL_SWITCH_OWNER_BAD') throw e; throw bad('KILL_SWITCH_OWNER_BAD', 'invalid approval owner pin'); }
    return ownerKey(a.allowed_signers, principal, pins);
  }
  const gc = join(d, 'mcp-gate', 'gate.json');
  if (present(gc)) {
    const g = ownerJson(gc);
    if (!plain(g) || !absPath(g.owner_signers) || typeof g.principal !== 'string') throw bad('KILL_SWITCH_OWNER_BAD', 'gate.json names no owner');
    return ownerKey(g.owner_signers, g.principal, null);
  }
  return null;
}

/**
 * guard kill-switch init: pins the owner key the workspace (Broker or gate directory) was created with. There "given", when passed, must
 * be that same key. Only a new standalone kill switch (no recorded owner and no existing state) takes the given key. An unpinned earlier
 * state is migrated once, and only to a recorded owner; a pinned key never changes.
 */
export function initWorkspaceKillSwitch(dir, { witnessPath = null, given = null, store = null } = {}) {
  const ksDir = killSwitchStore(sharedKillSwitch(dir), store).dir;
  const cur = verifyKillSwitchIntegrity(ksDir, { witnessPath });
  if (!cur.ok) throw bad(cur.code, cur.reason);
  if (cur.initialized && cur.state.owner) throw bad('KILL_SWITCH_OWNER_PINNED', 'the owner key is already pinned and cannot change');
  let owner = derivedOwner(dir);
  if (!owner) {
    if (cur.initialized) throw bad('KILL_SWITCH_OWNER_REQUIRED', 'this kill switch has no pinned owner and no workspace owner is recorded here; a key cannot be added to existing state');
    if (!given) throw bad('KILL_SWITCH_OWNER_REQUIRED', 'no workspace owner found: for a new standalone kill switch pass --owner-pub FILE or --allowed-signers FILE --principal ID');
    owner = given;
  } else if (given) {
    const x = normalizeOwnerPin(given), y = normalizeOwnerPin(owner);
    if (x.format !== y.format || x.key !== y.key) throw bad('KILL_SWITCH_OWNER_MISMATCH', 'the kill switch is pinned to the workspace owner key; run guard kill-switch init without a key');
  }
  if (cur.initialized) return pinKillSwitchOwner(ksDir, { owner, witnessPath });
  const r = initKillSwitch(ksDir, { witnessPath, owner });
  const after = verifyKillSwitchIntegrity(ksDir, { witnessPath, requireInitialized: true });
  if (!after.ok) throw bad(after.code, after.reason);
  if (!after.state.owner || after.state.owner.key !== normalizeOwnerPin(owner).key) throw bad('KILL_SWITCH_OWNER_PINNED', 'the kill switch was created concurrently without this owner key');
  return { seq: r.seq, journalSeq: r.journalSeq };
}
