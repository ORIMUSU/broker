// Backup, restore and compaction of a guard workspace: its Broker journal, the MCP gate and HTTP journal and their state.
// A backup is a directory holding manifest.json, signed by the owner key, and a copy of the files under tree/.
// restore never moves state back. On a workspace whose journals continue the backup it only fills files that are missing,
// and never replaces one that exists. --recover rebuilds an absent workspace only when an external anchor with require "all"
// shows that nothing was executed after the backup, and then retires every earlier card, grant and statement.
import { lstatSync, readdirSync, mkdirSync, openSync, fstatSync, readSync, writeSync, fsyncSync, closeSync, linkSync, unlinkSync, renameSync, rmdirSync, rmSync, chmodSync, realpathSync, constants as FS } from 'node:fs';
import { join, dirname, basename, resolve, relative, isAbsolute, sep } from 'node:path';
import { randomBytes } from 'node:crypto';
import { checkGatePath, readGateFile, sha256, canon, sshSign, sshVerify, chainCheck } from '../mcp/gate-core.mjs';
import { gatePaths, loadGateConfig, pinFiles, spendCard } from '../mcp/generic-gate.mjs';
import { verifyGateHmacJournal, gateJournalSegmentsDir, appendGateHmacJournal, inspectGateHmacJournal } from '../mcp/gate-hmac-journal.mjs';
import { openGateAnchor, resolveGateAnchorConfig, gateAnchorId } from '../mcp/gate-anchor.mjs';
import { loadEvidenceKey } from '../evidence-key.mjs';
import { checkJournalChain, checkJournalAnchor, ANCHOR_DOMAIN } from '../actuate-record-verify.mjs';
import { anchorPathOf, canonLine, parseAnchor } from '../actuator-journal.mjs';
import { ACTUATOR_JOURNAL, ACTUATE_COOLDOWN_FILE, ACTUATE_BUDGET_FILE, retireRestoredJournal } from '../actuate.mjs';
import { GATE_COOLDOWN_FILE, GATE_BUDGET_FILE } from '../mcp/gate-usage.mjs';
import { WEBHOOK_JOURNAL_FILE } from '../webhook-broker.mjs';
import { buildTier2Sinks, buildWitnessSink } from '../anchor/config.mjs';
import { createAnchorPolicy } from '../anchor/policy.mjs';
import { compareWithLocal } from '../anchor/sink.mjs';
import { verifyKillSwitchIntegrity, engageKillSwitch } from './kill-switch.mjs';
import { sharedKillSwitch, parseKillSwitchConfig } from './kill-switch-wiring.mjs';
import { workspaceIfc, retireIfcReleases } from './ifc-taint.mjs';
import { tryHoldProcessLock, isPidAlive } from './process-lock.mjs';
import { acquireInstanceLock } from '../mcp/instance-lock.mjs';
import { EVIDENCE_FILE_MAX, verifyEvidenceFile } from '../evidence.mjs';
import { evidencePathOf } from '../mcp/guard-wiring.mjs';
import { parseGrantStatement, GRANT_V2_NS, GRANT_LIMITS } from '../grant.mjs';

export const BACKUP_FORMAT = 'orimusu-broker-workspace-backup-v1';
export const BACKUP_NS = 'orimusu-broker-backup-v1';
const PRINCIPAL = 'backup@orimusu';
const TOPS = ['guard.json', 'broker', 'mcp-gate', 'mcp', 'kill-switch', 'ifc', 'charter', 'owner', 'bin', 'client', 'agent-sandbox.json'];
const SKIP_DIRS = new Set(['mcp-gate/scratch', 'mcp-gate/anchor-git', 'ifc/scratch', 'broker/ifc/scratch']);
const fail = (code, detail) => Object.assign(Error(code + (detail ? ': ' + detail : '')), { code, detail });
const obj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const present = (p) => { try { lstatSync(p); return true; } catch (e) { if (e.code === 'ENOENT') return false; throw e; } };
const tag = () => randomBytes(6).toString('hex');
const MAX_FILE = 512 * 1024 * 1024;

function bytesOf(p, max = MAX_FILE) {
  const s = lstatSync(p);
  if (!s.isFile()) throw fail('BACKUP_UNSAFE_PATH', p + ' is not a regular file');
  const fd = openSync(p, FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > max) throw fail('BACKUP_UNSAFE_PATH', p);
    const b = Buffer.alloc(st.size); let n = 0;
    while (n < st.size) { const k = readSync(fd, b, n, st.size - n, n); if (!k) break; n += k; }
    return b.subarray(0, n);
  } finally { closeSync(fd); }
}
const jsonOf = (p) => { try { return JSON.parse(bytesOf(p, 16 * 1024 * 1024).toString('utf8')); } catch { throw fail('BACKUP_STATE_BAD', p + ' cannot be read as JSON'); } };
function syncDir(d) { const fd = openSync(d, FS.O_RDONLY | FS.O_DIRECTORY); try { fsyncSync(fd); } finally { closeSync(fd); } }
function writeExcl(p, b, mode = 0o600) {
  const fd = openSync(p, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, mode);
  try { let n = 0; while (n < b.length) n += writeSync(fd, b, n, b.length - n); fsyncSync(fd); } finally { closeSync(fd); }
  chmodSync(p, mode);
}
/** puts a whole new file at p only if nothing is there; never replaces */
function placeNew(p, b, mode) {
  const tmp = join(dirname(p), '.restore-' + tag() + '.tmp');
  writeExcl(tmp, b, mode);
  try { linkSync(tmp, p); } catch (e) { if (e.code === 'EEXIST') throw fail('RESTORE_CONFLICT', p + ' appeared while restoring'); throw e; }
  finally { unlinkSync(tmp); }
  syncDir(dirname(p));
}
function mkdirPrivate(p, mode = 0o700) { mkdirSync(p, { mode: 0o700 }); chmodSync(p, (mode & 0o755) | 0o700); }
const outside = (a, b) => !(a === b || a.startsWith(b + sep) || b.startsWith(a + sep));
const realTarget = (p) => { const d = resolve(p); return present(d) ? realpathSync(d) : join(realpathSync(dirname(d)), basename(d)); };

function okRel(r) {
  if (typeof r !== 'string' || !r || r.length > 1024 || isAbsolute(r) || r.includes('\0') || r.includes('\\')) return false;
  const parts = r.split('/');
  return TOPS.includes(parts[0]) && parts.every((x) => x && x !== '.' && x !== '..');
}
const skippedFile = (n) => n.endsWith('.lock') || n.endsWith('.tmp') || n === 'hmac-journal.jsonl.next' || /^\.[a-z]*-?tmp-/.test(n) || n.startsWith('.denial-') || /\.tmp-\d+-/.test(n);

function workspaceMeta(ws) {
  const f = join(ws, 'guard.json');
  const w = present(f) ? jsonOf(f) : null;
  if (w && w.format !== 'immune-guard-workspace-v1') throw fail('BACKUP_STATE_BAD', f);
  return w;
}
function tree(ws) {
  const w = workspaceMeta(ws);
  const ownerKey = typeof w?.owner_key === 'string' ? relative(ws, w.owner_key).split(sep).join('/') : null;
  const dirs = [], files = [];
  const walk = (rel) => {
    const p = join(ws, rel);
    const s = lstatSync(p);
    if (s.isSymbolicLink()) throw fail('BACKUP_UNSAFE_PATH', p + ' is a symlink');
    if (s.isSocket()) return;
    if (s.uid !== process.getuid()) throw fail('BACKUP_UNSAFE_PATH', p + ' belongs to another user');
    if (s.isDirectory()) {
      if (SKIP_DIRS.has(rel) || rel.endsWith('.git')) return;
      if (s.mode & 0o022) throw fail('BACKUP_UNSAFE_PATH', p + ' is writable by others');
      dirs.push({ path: rel, mode: s.mode & 0o777 });
      for (const n of readdirSync(p).sort()) walk(rel + '/' + n);
    } else if (s.isFile()) {
      if (skippedFile(basename(rel)) || rel === ownerKey || rel === 'owner/owner_ed25519') return;
      if (s.mode & 0o022) throw fail('BACKUP_UNSAFE_PATH', p + ' is writable by others');
      files.push({ path: rel, mode: s.mode & 0o777 });
    } else throw fail('BACKUP_UNSAFE_PATH', p);
  };
  for (const t of TOPS) if (present(join(ws, t))) walk(t);
  return { dirs, files };
}

async function locked(ws, fn) {
  const release = [];
  try {
    const b = join(ws, 'broker');
    if (present(b)) {
      checkGatePath(b, { kind: 'dir' });
      const l = join(b, 'guard-broker.lock');
      if (present(l)) {
        const m = /^(\d{1,10}) (\S+)\n?$/.exec(bytesOf(l, 128).toString('utf8'));
        if (!m || isPidAlive(Number(m[1]))) throw fail('BACKUP_BUSY', 'stop the Broker first (guard down --dir ' + ws + ')');
        unlinkSync(l);
      }
      writeExcl(l, Buffer.from(process.pid + ' ?\n'));
      release.push(() => unlinkSync(l));
    }
    const mc = join(ws, 'mcp', 'guard-mcp.json');
    if (present(mc)) {
      const lp = jsonOf(mc).lock_path;
      if (typeof lp === 'string' && isAbsolute(lp) && present(dirname(lp))) {
        const r = acquireInstanceLock(lp, { ownerUid: process.getuid(), now: Date.now });
        if (!r.ok) throw fail('BACKUP_BUSY', 'stop the MCP shell first (' + r.code + ')');
        release.push(() => r.release());
      }
    }
    const P = gatePaths(ws);
    if (present(P.g)) {
      checkGatePath(P.g, { kind: 'dir', priv: true });
      const r = tryHoldProcessLock(join(P.g, 'admission.lock'));
      if (!r) throw fail('BACKUP_BUSY', 'the gate is admitting a call; try again');
      release.push(r);
    }
    return await fn();
  } finally { for (const r of release.reverse()) r(); }
}

/** the Broker journal of a tree rooted at root whose configs name the workspace ws */
function brokerState(root, ws, keyFallback = null) {
  const b = join(root, 'broker'), cf = join(b, 'guard-broker.json'), jf = join(b, ACTUATOR_JOURNAL);
  if (!present(cf)) { if (present(jf)) throw fail('BACKUP_STATE_BAD', cf + ' is missing'); return null; }
  const cfg = jsonOf(cf);
  if (!obj(cfg) || typeof cfg.evidence_key_path !== 'string') throw fail('BACKUP_STATE_BAD', cf);
  const kp = resolve(cfg.evidence_key_path);
  const rel = kp.startsWith(ws + sep) ? relative(ws, kp).split(sep).join('/') : null;
  let keyPath = rel ? join(root, rel) : kp;
  let recovered = false;
  if (!present(keyPath) && keyFallback) { keyPath = keyFallback; recovered = true; }
  const hmac = loadEvidenceKey(keyPath).hmac;
  let rows = [], macs = [];
  const text = present(jf) ? bytesOf(jf).toString('utf8') : '';
  if (text.split('\n').some(Boolean)) { const ch = checkJournalChain(text, hmac); if (!ch.ok) throw fail('BACKUP_JOURNAL_BAD', jf + ' ' + ch.code); rows = ch.rows; macs = ch.macs; }
  const af = anchorPathOf(jf);
  const hasAnchor = present(af);
  if (hasAnchor || macs.length) {
    if (hasAnchor) { const a = checkJournalAnchor({ rows, macs }, bytesOf(af, 4096).toString('utf8'), hmac); if (!a.ok) throw fail('BACKUP_JOURNAL_BAD', af + ' ' + a.code); }
    else if (!keyFallback) throw fail('BACKUP_JOURNAL_BAD', af + ' JOURNAL_ANCHOR_MISSING');
  }
  const wf = join(b, WEBHOOK_JOURNAL_FILE);
  if (present(wf)) {
    let prev = '0'.repeat(64), seq = 0;
    for (const ln of bytesOf(wf).toString('utf8').split('\n').filter(Boolean)) {
      let o; try { o = JSON.parse(ln); } catch { throw fail('BACKUP_JOURNAL_BAD', wf); }
      const { mac, ...rest } = o;
      if (rest.prev !== prev || rest.seq !== ++seq || hmac(prev + '\u0000' + canonLine(rest), 'wjournal') !== mac) throw fail('BACKUP_JOURNAL_BAD', wf);
      prev = mac;
    }
  }
  return { cfg, jf, af, hasAnchor, rel, keyPath, recovered, hmac, rows, macs };
}
function gateState(root, keyFallback = null) {
  const P = gatePaths(root);
  if (!present(P.g)) return null;
  checkGatePath(P.g, { kind: 'dir', priv: true });
  let kp = P.hmacKey, recovered = false;
  if (!present(kp) && keyFallback && (present(P.hmacJournal) || present(gateJournalSegmentsDir(P.hmacJournal)))) { kp = keyFallback; recovered = true; }
  let head = null;
  if (present(kp) || present(P.hmacJournal) || present(gateJournalSegmentsDir(P.hmacJournal))) {
    let v; try { v = verifyGateHmacJournal(P.hmacJournal, kp, { keepRows: false }); } catch (e) { throw fail('BACKUP_JOURNAL_BAD', P.hmacJournal + ' ' + (e.code ?? '')); }
    if (!v.ok) throw fail('BACKUP_JOURNAL_BAD', P.hmacJournal + ' at seq ' + v.bad_seq);
    head = v.head;
  }
  for (const f of [P.policyJournal, P.memoryLedger]) if (present(f) && !chainCheck(bytesOf(f).toString('utf8')).ok) throw fail('BACKUP_JOURNAL_BAD', f);
  return { P, head, keyPath: kp, recovered };
}
/** the kill switch of a tree rooted at root whose configs name the workspace ws, as sharedKillSwitch resolves it */
function treeKillSwitch(root, ws) {
  if (root === ws) return sharedKillSwitch(ws);
  const cf = join(root, 'broker', 'guard-broker.json');
  const k = parseKillSwitchConfig(present(cf) ? jsonOf(cf).kill_switch : undefined);
  const dir = k.dir && k.dir.startsWith(ws + sep) ? join(root, relative(ws, k.dir)) : k.dir;
  return sharedKillSwitch(root, { broker: { ...k, dir }, brokerDir: join(root, 'broker') });
}
function checkKill(root, ws) {
  let ks;
  try { ks = treeKillSwitch(root, ws); } catch (e) { throw fail('BACKUP_STATE_BAD', e.code ?? 'kill switch'); }
  for (const d of [ks.primary, ...ks.others]) {
    if (!d.startsWith(resolve(root) + sep) || !present(d)) continue;
    const witness = d === ks.primary ? ks.witnessPath : null;
    const r = verifyKillSwitchIntegrity(d, { witnessPath: witness });
    if (!r.ok && !(witness && root !== ws)) throw fail('BACKUP_JOURNAL_BAD', d + ' ' + (r.code ?? ''));
  }
}
function checkShellEvidence(root, ws) {
  const live = join(root, 'mcp', 'guard-mcp.json'), mc = present(live) ? live : live + '.retired';
  if (!present(mc)) return;
  let sc; try { sc = jsonOf(mc); } catch { throw fail('BACKUP_STATE_BAD', mc); }
  const ep = evidencePathOf({ ...sc, block_store: { path: sc?.block_store_path }, nonce_store: { path: sc?.nonce_store_path } });
  if (!ep || !ep.startsWith(ws + sep)) return;
  const p = join(root, relative(ws, ep));
  if (!present(p)) return;
  const b = bytesOf(p);
  if (b.length > EVIDENCE_FILE_MAX) throw fail('BACKUP_JOURNAL_BAD', p + ' STARTUP_EVIDENCE_TOO_LARGE');
  try { verifyEvidenceFile(b); } catch (e) { throw fail('BACKUP_JOURNAL_BAD', p + ' ' + e.code); }
}
export function pubLine(file, principal = PRINCIPAL, ns = BACKUP_NS) {
  const [t, blob] = bytesOf(file, 16384).toString('utf8').trim().split(/\s+/);
  if (!/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$/.test(t ?? '') || !/^[A-Za-z0-9+/]+=*$/.test(blob ?? '')) throw fail('BACKUP_KEY_BAD', file);
  return Buffer.from(principal + ' namespaces="' + ns + '" ' + t + ' ' + blob + '\n');
}
export function signingKey(ws, key) {
  const k = key ? resolve(key) : workspaceMeta(ws)?.owner_key;
  if (typeof k !== 'string' || !present(k)) throw fail('BACKUP_KEY_BAD', 'pass --key FILE (an OpenSSH private key)');
  return k;
}
function anchorOf(ws, launch) { return resolveGateAnchorConfig(ws, launch); }
function anchorSummary(c) { return c ? { require: c.policy.require, sha256: sha256(canon({ policy: c.policy, witness: c.witness ?? null, witness_socket: c.witness_socket ?? null, git: c.git ?? null })) } : null; }

function checkWorkspace(dir) {
  const ws = realpathSync(dir);
  checkGatePath(ws, { kind: 'dir' });
  if (!present(join(ws, 'broker', 'guard-broker.json')) && !present(join(ws, 'mcp-gate', 'gate.json'))) throw fail('BACKUP_STATE_BAD', ws + ' holds no Broker or gate');
  return ws;
}

async function snapshot(ws, out, key, launch) {
  const target = realTarget(out);
  if (present(target)) throw fail('BACKUP_EXISTS', target);
  if (!outside(ws, target)) throw fail('BACKUP_UNSAFE_PATH', 'keep the backup outside the workspace');
  const k = signingKey(ws, key);
  const anchor = anchorOf(ws, launch);
  const stage = join(dirname(target), '.' + basename(target) + '.partial-' + tag());
  mkdirPrivate(stage);
  try {
    const { dirs, files } = tree(ws);
    const t = join(stage, 'tree');
    mkdirPrivate(t);
    for (const d of dirs) mkdirPrivate(join(t, d.path), d.mode);
    for (const f of files) { const b = bytesOf(join(ws, f.path)); writeExcl(join(t, f.path), b, (f.mode & 0o755) | 0o400); f.size = b.length; f.sha256 = sha256(b); }
    const bs = brokerState(t, ws), gs = gateState(t);
    checkKill(t, ws); checkShellEvidence(t, ws);
    await checkAnchors(t, ws, anchor, bs, gs);
    const m = { format: BACKUP_FORMAT, workspace: ws, created_at: new Date().toISOString(), anchor: anchorSummary(anchor),
      heads: { broker: bs?.macs.length ? { seq: bs.macs.length, mac: bs.macs.at(-1) } : null, gate: gs?.head ?? null },
      dirs: dirs.map((d) => ({ ...d, mode: (d.mode & 0o755) | 0o700 })), files: files.map((f) => ({ ...f, mode: (f.mode & 0o755) | 0o400 })) };
    const body = Buffer.from(JSON.stringify(m, null, 1) + '\n');
    writeExcl(join(stage, 'manifest.json'), body);
    writeExcl(join(stage, 'manifest.json.sig'), Buffer.from(sshSign(k, BACKUP_NS, body)));
    for (const d of [...dirs].reverse()) syncDir(join(t, d.path));
    syncDir(t); syncDir(stage);
    rmdirSafe(target);
    renameSync(stage, target);
    syncDir(dirname(target));
    return { ok: true, backup: target, files: files.length, heads: m.heads };
  } catch (e) { rmSync(stage, { recursive: true, force: true }); throw e; }
}
function rmdirSafe(p) { if (present(p)) throw fail('BACKUP_EXISTS', p); }

/** runs fn while the workspace is held still, after its Broker, gate and kill switch journals were checked */
export async function withCheckedJournals(dir, fn) {
  const ws = checkWorkspace(dir);
  return locked(ws, () => { const bs = brokerState(ws, ws), gs = gateState(ws); checkKill(ws, ws); return fn({ ws, bs, gs }); });
}
export async function createWorkspaceBackup({ dir, out, key = null, launch = null }) {
  const ws = checkWorkspace(dir);
  return locked(ws, () => snapshot(ws, out, key, launch));
}

/** copies a backup into a fresh private staging tree, checking the signature and every file */
function openBackup(from, pubkey, near) {
  const src = realpathSync(from);
  checkGatePath(src, { kind: 'dir', priv: true });
  const body = readGateFile(join(src, 'manifest.json'), { max: 64 * 1024 * 1024 });
  const sigText = readGateFile(join(src, 'manifest.json.sig'), { max: 8192 }).toString('utf8');
  const scratch = join(near, '.backup-check-' + tag());
  mkdirPrivate(scratch);
  try {
    const signersBytes = pubLine(resolve(pubkey));
    let good;
    try { good = sshVerify({ signersBytes, principal: PRINCIPAL, ns: BACKUP_NS, bytes: body, sigText, scratchDir: join(scratch, 'v') }); }
    finally { rmSync(join(scratch, 'v'), { recursive: true, force: true }); }
    if (!good) throw fail('BACKUP_SIGNATURE_BAD', 'the backup was not signed by the key of ' + pubkey);
    const m = JSON.parse(body.toString('utf8'));
    if (!obj(m) || m.format !== BACKUP_FORMAT || typeof m.workspace !== 'string' || !isAbsolute(m.workspace) || !Array.isArray(m.dirs) || !Array.isArray(m.files)) throw fail('BACKUP_BAD', 'manifest');
    const t = join(scratch, 'tree'), s = join(src, 'tree');
    checkGatePath(s, { kind: 'dir', priv: true });
    mkdirPrivate(t);
    const made = new Map([['', 0o700]]);
    for (const d of m.dirs) {
      if (!okRel(d?.path) || made.has(d.path) || !made.has(d.path.includes('/') ? dirname(d.path) : '')) throw fail('BACKUP_BAD', 'directory ' + d?.path);
      checkGatePath(join(s, d.path), { kind: 'dir' });
      const mode = (d.mode & 0o755) | 0o700;
      made.set(d.path, mode); mkdirPrivate(join(t, d.path), mode);
    }
    const index = new Map();
    for (const f of m.files) {
      if (!okRel(f?.path) || index.has(f.path) || !made.has(f.path.includes('/') ? dirname(f.path) : '')) throw fail('BACKUP_BAD', 'file ' + f?.path);
      const b = bytesOf(join(s, f.path));
      if (b.length !== f.size || sha256(b) !== f.sha256) throw fail('BACKUP_TAMPERED', f.path);
      writeExcl(join(t, f.path), b, (f.mode & 0o755) | 0o400);
      index.set(f.path, f);
    }
    const bs = brokerState(t, m.workspace), gs = gateState(t);
    checkKill(t, m.workspace); checkShellEvidence(t, m.workspace);
    return { m, t, scratch, index, dirs: made, bs, gs, done: () => rmSync(scratch, { recursive: true, force: true }) };
  } catch (e) { rmSync(scratch, { recursive: true, force: true }); throw e; }
}

export async function verifyWorkspaceBackup({ from, pubkey }) {
  const b = openBackup(from, pubkey, dirname(realpathSync(from)));
  b.done();
  return { ok: true, workspace: b.m.workspace, created_at: b.m.created_at, files: b.m.files.length, heads: b.m.heads };
}

function brokerPolicy(c, cacheDir) {
  const sinks = [];
  if (c.witness !== undefined) sinks.push(buildWitnessSink(c.witness));
  const git = obj(c.git) ? { ...c.git, work: cacheDir } : c.git;
  sinks.push(...buildTier2Sinks({ witness_socket: c.witness_socket, git }));
  return createAnchorPolicy({ sinks, config: c.pol });
}
/** checks a tree's journals against the external anchor without publishing; returns what each sink holds */
async function checkAnchors(root, ws, c, bs, gs) {
  const res = { broker: [], gate: [], gateSinks: 0 };
  if (gs) {
    for (const kind of ['mcp', 'http']) {
      const f = pinFiles(gs.P, kind).pin;
      if (!c && present(f) && jsonOf(f)?.anchor != null) throw fail('MCP_PIN_ANCHOR_REQUIRED', f + ' records an external anchor; pass --anchor-config FILE');
    }
  }
  if (!c) return res;
  if (bs) {
    const cache = join(dirname(root), '.anchor-git-' + tag());
    try {
      const pol = brokerPolicy(c, cache);
      const r = await pol.latest(ACTUATOR_JOURNAL);
      if (!r.ok) throw fail(r.code, 'anchor sink ' + r.sink);
      for (const x of r.latest) {
        if (x.body && !parseAnchor(JSON.stringify(x.body) + '\n', bs.hmac, ANCHOR_DOMAIN)) throw fail('ANCHOR_ROLLBACK_DETECTED', 'anchor sink ' + x.sink + ' holds a record this evidence key did not make');
        const cmp = compareWithLocal(x.body, bs.macs);
        if (!cmp.ok) throw fail(cmp.code, 'the Broker journal does not cover what anchor sink ' + x.sink + ' holds');
        res.broker.push(x.body);
      }
    } finally { rmSync(cache, { recursive: true, force: true }); }
  }
  if (gs) {
    const idDir = join(ws, 'broker');
    const P2 = gs.P;
    const hadKey = present(P2.hmacKey);
    const gitWork = join(P2.g, 'anchor-git'), hadGit = present(gitWork);
    try {
      const a = openGateAnchor(root, P2, { resolved: c }, idDir);
      const h = await a.heldHeads();
      for (const x of h.heads) { const v = verifyGateHmacJournal(P2.hmacJournal, P2.hmacKey, { keepRows: false, pinned: x }); if (!v.ok) throw fail('ANCHOR_ROLLBACK_DETECTED', 'the gate journal does not cover what the anchor holds'); }
      res.gate = h.heads; res.gateSinks = h.sinks;
      for (const kind of ['mcp', 'http']) {
        const f = pinFiles(P2, kind).pin;
        const loaded = present(f) ? (() => { const b = bytesOf(f); return { ok: true, doc: JSON.parse(b.toString('utf8')), sha256: sha256(b) }; })() : { ok: false };
        const n = await a.nextPin(kind, loaded);
        if (!n.current) throw fail('MCP_PIN_ROLLED_BACK', f + ' is older than the anchored pin');
      }
    } finally {
      if (root !== ws) { if (!hadKey) rmSync(P2.hmacKey, { force: true }); if (!hadGit) rmSync(gitWork, { recursive: true, force: true }); }
      else if (!hadKey && !present(P2.hmacJournal)) rmSync(P2.hmacKey, { force: true });
    }
  }
  return res;
}

const gateRel = (r) => r.startsWith('mcp-gate/') ? r.slice(9) : null;
const ONCE = (r) => /^(spent\/[^/]+|idempotency\/[^/]+|remote-nonces\/[^/]+|denied\/[^/]+|denied\/targets\/[^/]+)$/.test(gateRel(r) ?? '');
const LEDGER = (r) => /^mcp-gate\/(grant-usage\/[^/]+|policy-journal\.jsonl|memory-ledger\.jsonl)$|^mcp\/state\/|^broker\/webhook-journal\.jsonl$/.test(r);
const COUNT = (r) => /^broker\/actuate-(cooldown|cumulative-budget|ifc-taint)\.json$|^mcp-gate\/(http-)?(approval-cooldown|cumulative-budget|ifc-taint)\.json$|^(broker\/)?ifc\/state\.json$/.test(r);
const JOURNALISH = (r) => /^broker\/(actuator-journal\.jsonl(\.anchor)?|kill-switch\/)|^kill-switch\/|^mcp-gate\/hmac-journal\.jsonl/.test(r);

async function repair(ws, b, launch) {
  const c = anchorOf(ws, launch);
  if (b.m.anchor && canon(anchorSummary(c)) !== canon(b.m.anchor)) throw fail('RESTORE_ANCHOR_CHANGED', 'the external anchor differs from the one this backup was made under');
  const keyF = b.bs?.rel ? join(b.t, b.bs.rel) : null;
  const gateKeyF = b.gs && present(b.gs.P.hmacKey) ? b.gs.P.hmacKey : null;
  for (const r of ['guard.json', 'broker/guard-broker.json', 'mcp-gate/gate.json', 'mcp/guard-mcp.json']) if (b.index.has(r) && !present(join(ws, r))) throw fail('RESTORE_STATE_MISSING', r + ' is missing; put it back by hand from ' + r);
  const bs = brokerState(ws, ws, keyF), gs = gateState(ws, gateKeyF);
  checkKill(ws, ws); checkShellEvidence(ws, ws);
  const add = [], kept = [];
  const plan = (r) => add.push(r);
  if (b.bs) {
    if (!bs) throw fail('RESTORE_STATE_MISSING', 'broker');
    if (!bytesOf(bs.keyPath).equals(bytesOf(b.bs.keyPath))) throw fail('RESTORE_KEY_MISMATCH', 'the Broker evidence key differs from the backup');
    if (bs.macs.length < b.bs.macs.length || (b.bs.macs.length && bs.macs[b.bs.macs.length - 1] !== b.bs.macs.at(-1))) throw fail('RESTORE_STATE_BEHIND', 'the Broker journal does not continue the backup');
    if (bs.recovered) { if (!bs.macs.length) throw fail('RESTORE_STATE_MISSING', 'the evidence key is missing and there is no journal to check it against'); plan(bs.rel); }
    if (bs.macs.length && !bs.hasAnchor) { if (bs.macs.length !== b.bs.macs.length) throw fail('BACKUP_JOURNAL_BAD', bs.af + ' is missing'); plan('broker/' + ACTUATOR_JOURNAL + '.anchor'); }
  }
  if (b.gs) {
    if (!gs) throw fail('RESTORE_STATE_MISSING', 'mcp-gate');
    if (gateKeyF) {
      if (!present(gs.keyPath) || !bytesOf(gs.keyPath).equals(bytesOf(gateKeyF))) throw fail('RESTORE_KEY_MISMATCH', 'the gate journal key differs from the backup');
      if (b.gs.head && !verifyGateHmacJournal(gs.P.hmacJournal, gs.keyPath, { keepRows: false, pinned: b.gs.head }).ok) throw fail('RESTORE_STATE_BEHIND', 'the gate journal does not continue the backup');
      if (gs.recovered) plan('mcp-gate/journal.hmac.key');
    }
  }
  const gateSame = !b.gs || canon(gs?.head ?? null) === canon(b.gs.head ?? null);
  for (const [r] of b.index) {
    if (add.includes(r)) continue;
    const p = join(ws, r), have = present(p);
    if (JOURNALISH(r)) { if (!have) throw fail('RESTORE_STATE_MISSING', r); continue; }
    if (ONCE(r)) {
      if (!have) {
        const g = gateRel(r); let id = /^(spent|denied)\/([^/]+)$/.exec(g)?.[2];
        if (g.startsWith('remote-nonces/')) { try { id = jsonOf(join(b.t, r)).card_id; } catch {} }
        const oc = typeof id === 'string' && /^[0-9a-f]{32}$/.test(id) ? 'mcp-gate/cards/' + id + '.json' : null;
        if (oc && b.index.has(oc) && !present(join(ws, oc))) { let e = NaN; try { e = Date.parse(jsonOf(join(b.t, oc)).expires_at); } catch {} if (e <= Date.now()) { kept.push(r); continue; } }
        plan(r);
      }
      else if (!bytesOf(p).equals(bytesOf(join(b.t, r)))) throw fail('RESTORE_CONFLICT', r + ' differs from the backup');
    } else if (LEDGER(r)) {
      const old = bytesOf(join(b.t, r));
      if (have) { const now = bytesOf(p); if (now.length < old.length || !now.subarray(0, old.length).equals(old)) throw fail('RESTORE_STATE_BEHIND', r + ' does not continue the backup'); }
      else if (r.startsWith('mcp-gate/grant-usage/')) {
        const id = basename(r, '.jsonl');
        const g = join(gs.P.grants, id + '.grant');
        if (!present(g)) { kept.push(r); continue; }
        const pg = parseGrantStatement(bytesOf(g, 8192).toString('utf8'));
        if (pg.ok && pg.g.expires_ms <= Date.now()) { kept.push(r); continue; }
        if (!gateSame) throw fail('RESTORE_STATE_MISSING', r + ' is missing and this grant may have been used after the backup; remove ' + g);
        plan(r);
      } else if (r.startsWith('mcp-gate/') && gateSame) plan(r);
      else throw fail('RESTORE_STATE_MISSING', r + ' is missing and may have grown after the backup');
    } else if (COUNT(r)) { if (!have) throw fail('RESTORE_STATE_MISSING', r + ' is missing; an older count is not put back'); }
    else if (!have) { if (r.startsWith('mcp-gate/defs/')) plan(r); else kept.push(r); }
  }
  // anchors against the live journals, with a recovered key read from the staging copy only
  if (c && gs?.recovered) await checkAnchors(ws, ws, c, bs, { ...gs, P: { ...gs.P, hmacKey: gs.keyPath } });
  else await checkAnchors(ws, ws, c, bs, gs);
  for (const r of add) {
    const parts = r.split('/').slice(0, -1);
    for (let i = 1; i <= parts.length; i++) { const d = parts.slice(0, i).join('/'); if (!present(join(ws, d))) mkdirPrivate(join(ws, d), b.dirs.get(d) ?? 0o700); else checkGatePath(join(ws, d), { kind: 'dir' }); }
    placeNew(join(ws, r), bytesOf(join(b.t, r)), (b.index.get(r).mode & 0o755) | 0o400);
  }
  return { ok: true, mode: 'repair', restored: add, not_restored: kept };
}

function hold(file, now) {
  const s = present(file) ? jsonOf(file) : { v: 1, buckets: {} };
  if (!obj(s) || !obj(s.buckets)) throw fail('BACKUP_STATE_BAD', file);
  s.hold_from = now;
  rmSync(file, { force: true });
  writeExcl(file, Buffer.from(JSON.stringify(s) + '\n'));
}
const witnesses = (x) => obj(x) ? Object.entries(x).some(([k, v]) => (/witness_?path$/i.test(k) && v) || witnesses(v)) : false;

async function recover(ws, b, launch) {
  if (present(ws) && (!lstatSync(ws).isDirectory() || readdirSync(ws).length)) throw fail('RESTORE_TARGET_IN_USE', '--recover needs an absent or empty ' + ws);
  const t = b.t;
  let c = resolveGateAnchorConfig(t, launch);
  if (launch?.off || !c || c.policy.require !== 'all' || canon(anchorSummary(c)) !== canon(b.m.anchor)) throw fail('RESTORE_ANCHOR_REQUIRED', '--recover needs an external anchor with require "all" that was in force when the backup was made');
  const gcfg = b.gs && present(b.gs.P.config) ? jsonOf(b.gs.P.config) : null;
  if (b.bs && (b.bs.cfg.webhook !== undefined || present(join(t, 'broker', WEBHOOK_JOURNAL_FILE)))) throw fail('RESTORE_UNSAFE', 'the webhook journal has no external anchor');
  if (witnesses(b.bs?.cfg) || witnesses(gcfg)) throw fail('RESTORE_UNSAFE', 'a state witness_path is configured');
  const a = await checkAnchors(t, ws, c, b.bs, b.gs);
  if (b.bs?.macs.length && (!a.broker.length || a.broker.some((x) => !x))) throw fail('RESTORE_ANCHOR_REQUIRED', 'the external anchor holds no head of the Broker journal');
  if (b.gs?.head && (!a.gateSinks || a.gate.length < a.gateSinks)) throw fail('RESTORE_ANCHOR_REQUIRED', 'the external anchor holds no head of the gate journal');
  if (b.bs && !a.broker.length) throw fail('RESTORE_ANCHOR_REQUIRED', 'no anchor sink');
  // an anchor head of the entry the backup does not hold means that entry was used later
  if (!b.bs || !b.gs) {
    const cache = join(dirname(t), 'g-' + tag());
    try {
      const pol = brokerPolicy(c, cache);
      const name = b.gs ? ACTUATOR_JOURNAL : gateAnchorId(join(ws, 'broker')) + '.journal';
      const r = await pol.latest(name);
      if (!r.ok) throw fail(r.code, 'anchor sink ' + r.sink);
      if (r.latest.some((x) => x.body)) throw fail('ANCHOR_ROLLBACK_DETECTED', 'the anchor holds ' + name + ', which this backup does not');
    } finally { rmSync(cache, { recursive: true, force: true }); }
  }
  const now = Date.now();
  const ksRel = relative(resolve(t), treeKillSwitch(t, ws).primary).split(sep).join('/');
  if (!okRel(ksRel)) throw fail('RESTORE_UNSAFE', 'the kill switch lies outside the workspace');
  if (!present(join(t, ksRel))) throw fail('RESTORE_UNSAFE', 'the backup has no kill switch');
  engageKillSwitch(join(t, ksRel), { scope: 'global', reason: 'workspace recovered from a backup', actor: 'guard backup restore' });
  const retired = {};
  if (b.bs) {
    retired.broker = retireRestoredJournal(b.bs.jf, b.bs.hmac, now);
    hold(join(t, 'broker', ACTUATE_BUDGET_FILE), now);
    hold(join(t, 'broker', ACTUATE_COOLDOWN_FILE), now);
  }
  if (b.gs) {
    const P = b.gs.P;
    mkdirSync(P.cards, { recursive: true, mode: 0o700 }); mkdirSync(P.spent, { recursive: true, mode: 0o700 });
    let n = 0;
    for (const f of readdirSync(P.cards)) { const m = /^([0-9a-f]{32})\./.exec(f); if (m && !present(join(P.spent, m[1])) && spendCard(P, m[1])) n++; }
    retired.gate_cards = n;
    if (present(P.grants)) { renameSync(P.grants, P.grants + '.retired-' + tag()); mkdirPrivate(P.grants); }
    hold(join(P.g, GATE_BUDGET_FILE), now);
    hold(join(P.g, GATE_COOLDOWN_FILE), now);
    appendGateHmacJournal(P, { event: 'backup_restore', before_ms: now + GRANT_LIMITS.skew_ms, backup_created_at: b.m.created_at, outcome: 'RESTORED' });
  }
  try {
    const iw = workspaceIfc(t);
    retireIfcReleases(iw, now + GRANT_LIMITS.skew_ms);
  } catch (e) { throw fail('BACKUP_STATE_BAD', e.detail ?? 'ifc'); }
  const mc = join(t, 'mcp', 'guard-mcp.json');
  if (present(mc)) { renameSync(mc, mc + '.retired'); retired.mcp_shell = 'mcp/guard-mcp.json.retired'; }
  mkdirPrivate(join(t, 'run'));
  brokerState(t, ws); gateState(t);
  for (const d of [...b.dirs.keys()].reverse()) if (d && present(join(t, d))) syncDir(join(t, d));
  syncDir(t);
  if (present(ws)) rmdirSync(ws);
  renameSync(t, ws);
  syncDir(dirname(ws));
  return { ok: true, mode: 'recover', retired, kill_switch: 'engaged', issued_after: new Date(now + GRANT_LIMITS.skew_ms).toISOString() };
}

export async function restoreWorkspaceBackup({ dir, from, pubkey = null, launch = null, recover: rec = false }) {
  const ws = realTarget(dir);
  let pk = pubkey;
  if (!pk) {
    if (rec || !present(ws)) throw fail('BACKUP_KEY_BAD', 'pass --pubkey FILE (the OpenSSH public key of the backup signer)');
    const k = workspaceMeta(ws)?.owner_key;
    if (typeof k !== 'string' || !present(k + '.pub')) throw fail('BACKUP_KEY_BAD', 'pass --pubkey FILE');
    pk = k + '.pub';
  }
  if (!outside(ws, realpathSync(from))) throw fail('BACKUP_UNSAFE_PATH', 'the backup lies inside the workspace');
  const b = openBackup(from, pk, dirname(ws));
  try {
    if (b.m.workspace !== ws) throw fail('RESTORE_PATH_MISMATCH', 'this backup belongs to ' + b.m.workspace);
    if (rec) return await recover(ws, b, launch);
    if (!present(ws)) throw fail('RESTORE_STATE_MISSING', ws + ' does not exist; --recover rebuilds a workspace only under an external anchor with require "all"');
    return await locked(ws, () => repair(ws, b, launch));
  } finally { b.done(); }
}

/** expired gate cards and grants that nothing can use any more */
function compactPlan(ws, keepMs, now) {
  const P = gatePaths(ws);
  const out = { cards: [], grants: [] };
  if (!present(P.g)) return out;
  const j = inspectGateHmacJournal(P);
  if (!j.ok) throw fail('BACKUP_JOURNAL_BAD', P.hmacJournal);
  const busy = new Set(j.unfinished.map((x) => x.card_id).filter(Boolean));
  if (present(P.cards)) {
    checkGatePath(P.cards, { kind: 'dir' });
    const names = readdirSync(P.cards);
    const nonces = new Map();
    const nd = join(P.g, 'remote-nonces');
    if (present(nd)) for (const n of readdirSync(nd)) { try { const id = jsonOf(join(nd, n)).card_id; if (typeof id === 'string') nonces.set(id, [...(nonces.get(id) ?? []), join(nd, n)]); } catch {} }
    for (const n of names) {
      const m = /^([0-9a-f]{32})\.json$/.exec(n);
      if (!m || busy.has(m[1])) continue;
      let c; try { c = jsonOf(join(P.cards, n)); } catch { continue; }
      const exp = Date.parse(c?.expires_at);
      if (c?.card_id !== m[1] || !Number.isFinite(exp) || exp + keepMs > now) continue;
      const id = m[1];
      const files = [join(P.cards, n), ...names.filter((x) => x !== n && x.startsWith(id + '.')).map((x) => join(P.cards, x)),
        join(P.spent, id), join(P.denied, id), ...(nonces.get(id) ?? [])].filter(present);
      out.cards.push({ id, files });
    }
  }
  if (present(P.grants) && present(P.config)) {
    const cfg = loadGateConfig(ws);
    for (const n of readdirSync(P.grants)) {
      const m = /^([0-9a-f]{16,64})\.grant$/.exec(n);
      if (!m) continue;
      const f = join(P.grants, n);
      if (!present(f + '.sig')) continue;
      const bytes = readGateFile(f, { max: 8192 });
      const g = parseGrantStatement(bytes.toString('utf8'));
      if (!g.ok || g.g.v !== 2 || g.g.grant_id !== m[1] || g.g.expires_ms + keepMs > now) continue;
      if (!sshVerify({ signersBytes: cfg.owner_signers_bytes, principal: cfg.principal, ns: GRANT_V2_NS, bytes, sigText: readGateFile(f + '.sig', { max: 16384 }).toString('utf8'), scratchDir: P.scratch })) continue;
      out.grants.push({ id: m[1], files: [f, f + '.sig', join(P.grantUsage, m[1] + '.jsonl')].filter(present) });
    }
  }
  return out;
}

export async function compactWorkspace({ dir, out = null, key = null, launch = null, keepDays = 7, dryRun = false }) {
  const ws = checkWorkspace(dir);
  if (!Number.isInteger(keepDays) || keepDays < 1 || keepDays > 3650) throw fail('BACKUP_USAGE', '--keep-days must be 1 to 3650');
  if (!dryRun && !out) throw fail('BACKUP_USAGE', 'pass --out DIR for the backup taken before anything is removed');
  return locked(ws, async () => {
    const p = compactPlan(ws, keepDays * 86400000, Date.now());
    const res = { ok: true, dry_run: dryRun, cards: p.cards.length, grants: p.grants.length, files: [...p.cards, ...p.grants].reduce((n, x) => n + x.files.length, 0) };
    if (dryRun || !res.files) return res;
    const bk = await snapshot(ws, out, key, launch);
    const t = join(bk.backup, 'tree');
    for (const x of [...p.cards, ...p.grants]) for (const f of x.files) {
      if (!bytesOf(f).equals(bytesOf(join(t, relative(ws, f))))) throw fail('BACKUP_BUSY', f + ' changed after the backup');
    }
    for (const x of [...p.cards, ...p.grants]) for (const f of x.files) { unlinkSync(f); syncDir(dirname(f)); }
    return { ...res, backup: bk.backup };
  });
}
