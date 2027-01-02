// IMMUNE Wave 1 (W1-1): Unified Emergency Kill Switch (global / tenant / agent / tool).
// Fail-closed enforcement across all execution paths, cryptographically bound state + hash-chained
// audit journal + independent witness/anchor, and owner-signature-gated release with replay protection.
import { randomPrefixedId } from '../id-random.mjs';
import {
  existsSync, lstatSync, mkdirSync, openSync, readFileSync, writeFileSync,
  renameSync, unlinkSync, chmodSync, closeSync, fstatSync, constants as FS,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  createHash, createHmac, createPrivateKey, createPublicKey,
  randomBytes, sign as cryptoSign, timingSafeEqual, verify as cryptoVerify,
} from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { canon, sha256 } from '../canon.mjs';
import { SSH_KEYGEN } from '../sshsig.mjs';

export const KILL_SWITCH_SCOPES = Object.freeze(['global', 'tenant', 'agent', 'tool']);
export const KILL_SWITCH_RELEASE_MAGIC = 'IMMUNE-KILL-SWITCH-RELEASE-v1\n';
export const KILL_SWITCH_RELEASE_NS = 'immune-guard-kill-switch-release-v1';
export const DEFAULT_MAX_SKEW_MS = 5 * 60 * 1000;

const TARGET_RE = /^[A-Za-z0-9._:@\/-]{1,128}$/;
const NONCE_RE = /^[A-Za-z0-9._-]{16,128}$/;
const ZERO_HASH = '0'.repeat(64);

function fail(code, detail) {
  const e = new Error(detail ? `${code}: ${detail}` : code);
  e.code = code;
  if (detail) e.detail = detail;
  return e;
}

function isPlainObject(v) {
  return !!v && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

function hmacHex(keyHex, dataStr) {
  return createHmac('sha256', Buffer.from(keyHex, 'hex')).update(dataStr, 'utf8').digest('hex');
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || a.length === 0) return false;
  try {
    return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  } catch {
    return false;
  }
}

export function normalizeScopeTarget(scope, target) {
  if (!KILL_SWITCH_SCOPES.includes(scope)) {
    throw fail('KILL_SWITCH_SCOPE_INVALID', `scope must be one of: ${KILL_SWITCH_SCOPES.join(', ')}`);
  }
  if (scope === 'global') {
    if (target !== undefined && target !== null && target !== '' && target !== '*') {
      throw fail('KILL_SWITCH_TARGET_INVALID', 'global scope target must be "*" or omitted');
    }
    return { scope: 'global', target: '*' };
  }
  if (typeof target !== 'string' || !TARGET_RE.test(target) || target === '*' || target.includes('..')) {
    throw fail('KILL_SWITCH_TARGET_INVALID', `invalid target for scope "${scope}"`);
  }
  return { scope, target };
}

export function killSwitchPaths(ksDir, witnessPath = null) {
  const root = resolve(ksDir);
  return Object.freeze({
    dir: root,
    key: join(root, 'state.hmac.key'),
    state: join(root, 'state.json'),
    journal: join(root, 'kill-switch-journal.jsonl'),
    witness: witnessPath ? resolve(witnessPath) : join(root, 'witness.anchor.json'),
  });
}

function checkPrivateDir(dirPath) {
  let st;
  try {
    st = lstatSync(dirPath);
  } catch {
    return { ok: false, reason: `missing directory ${dirPath}` };
  }
  if (st.isSymbolicLink()) return { ok: false, reason: `directory is a symlink: ${dirPath}` };
  if (!st.isDirectory()) return { ok: false, reason: `not a directory: ${dirPath}` };
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    return { ok: false, reason: `directory uid mismatch: ${dirPath}` };
  }
  if ((st.mode & 0o022) !== 0) return { ok: false, reason: `directory is group/world writable: ${dirPath}` };
  return { ok: true, st };
}

function readPrivateFileStrict(filePath, { require0600 = true } = {}) {
  let st;
  try {
    st = lstatSync(filePath);
  } catch {
    return { ok: false, missing: true, reason: `missing file: ${filePath}` };
  }
  if (st.isSymbolicLink()) return { ok: false, reason: `symlink rejected: ${filePath}` };
  if (!st.isFile()) return { ok: false, reason: `not a regular file: ${filePath}` };
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    return { ok: false, reason: `file uid mismatch: ${filePath}` };
  }
  if (require0600 && (st.mode & 0o077) !== 0) {
    return { ok: false, reason: `file permissions too open (expected 0600): ${filePath}` };
  }
  let fd;
  try {
    fd = openSync(filePath, FS.O_RDONLY | (FS.O_NOFOLLOW || 0));
    const fst = fstatSync(fd);
    if (fst.ino !== st.ino || fst.dev !== st.dev) {
      return { ok: false, reason: `file replaced during read: ${filePath}` };
    }
    const raw = readFileSync(fd, 'utf8');
    return { ok: true, raw };
  } catch (err) {
    return { ok: false, reason: `cannot read ${filePath}: ${err.message}` };
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch {}
    }
  }
}

function atomicWrite0600(filePath, content) {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, `.ks-tmp-${process.pid}-${randomBytes(6).toString('hex')}`);
  writeFileSync(tmp, content, { encoding: 'utf8', mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, filePath);
}

function signStateBody(body, keyHex) {
  return hmacHex(keyHex, 'IMMUNE-KS-STATE-v1\n' + canon(body));
}

function signWitnessBody(body, keyHex) {
  return hmacHex(keyHex, 'IMMUNE-KS-WITNESS-v1\n' + canon(body));
}

function signJournalBody(body, keyHex) {
  return hmacHex(keyHex, 'IMMUNE-KS-JOURNAL-v1\n' + canon(body));
}

function computeJournalHash(body) {
  return sha256('IMMUNE-KS-JOURNAL-HASH-v1\n' + canon(body));
}

function verifyJournalChain(raw, keyHex) {
  const lines = raw.split('\n').filter((l) => l.length > 0);
  if (lines.length === 0) {
    return { ok: false, reason: 'kill-switch journal is empty (truncated)' };
  }
  let prev = ZERO_HASH;
  let seq = 0;
  const records = [];
  for (let i = 0; i < lines.length; i++) {
    let rec;
    try {
      rec = JSON.parse(lines[i]);
    } catch {
      return { ok: false, reason: `journal line ${i + 1} is malformed JSON` };
    }
    if (!isPlainObject(rec) || rec.v !== 1) {
      return { ok: false, reason: `journal line ${i + 1} has invalid schema` };
    }
    seq += 1;
    if (rec.seq !== seq) {
      return { ok: false, reason: `journal seq mismatch at line ${i + 1} (expected ${seq}, got ${rec.seq})` };
    }
    if (rec.prev_sha256 !== prev) {
      return { ok: false, reason: `journal hash chain broken at seq ${seq}` };
    }
    const { sha256: recHash, hmac: recHmac, ...body } = rec;
    const expectedHash = computeJournalHash(body);
    if (!timingSafeHexEqual(recHash, expectedHash)) {
      return { ok: false, reason: `journal record digest mismatch at seq ${seq}` };
    }
    const expectedHmac = signJournalBody({ ...body, sha256: recHash }, keyHex);
    if (!timingSafeHexEqual(recHmac, expectedHmac)) {
      return { ok: false, reason: `journal record HMAC mismatch at seq ${seq}` };
    }
    prev = recHash;
    records.push(rec);
  }
  return { ok: true, records, lastSeq: seq, tipHash: prev };
}

/**
 * Initialize a new kill-switch state directory with cryptographic key, empty active state,
 * genesis journal entry, and independent witness anchor. Idempotent if already initialized and valid.
 */
/** the owner key allowed to release: normalised and stored inside the HMAC-protected state */
export function normalizeOwnerPin(owner) {
  if (!isPlainObject(owner)) throw fail('KILL_SWITCH_OWNER_BAD', 'owner pin must be an object');
  if (owner.allowedSigners !== undefined) {
    const lines = String(owner.allowedSigners).split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    const principal = owner.principal;
    if (typeof principal !== 'string' || !/^[A-Za-z0-9._@:+-]{1,128}$/.test(principal)) throw fail('KILL_SWITCH_OWNER_BAD', 'principal is required with allowed_signers');
    const keys = lines.filter((l) => l.split(/\s+/)[0] === principal).map(sshKeyOfLine).filter(Boolean);
    if (keys.length !== 1) throw fail('KILL_SWITCH_OWNER_BAD', 'allowed_signers must hold exactly one key for that principal');
    return { format: 'sshsig', principal, key: keys[0] };
  }
  const k = owner.publicKey;
  if (typeof k === 'string' && /^(ssh-|ecdsa-|sk-)/.test(k.trim())) {
    const key = sshKeyOfLine('x ' + k.trim());
    if (!key) throw fail('KILL_SWITCH_OWNER_BAD', 'invalid SSH public key');
    return { format: 'sshsig', principal: 'owner@guard.local', key };
  }
  try {
    const obj = typeof k === 'string' || Buffer.isBuffer(k) ? createPublicKey(k) : k;
    if (!obj || obj.type !== 'public' || obj.asymmetricKeyType !== 'ed25519') throw Error('bad');
    return { format: 'ed25519', key: obj.export({ type: 'spki', format: 'pem' }).toString() };
  } catch { throw fail('KILL_SWITCH_OWNER_BAD', 'owner key must be an Ed25519 public key or an SSH public key'); }
}

function sshKeyOfLine(line) {
  const parts = line.split(/\s+/);
  const i = parts.findIndex((p) => /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$/.test(p));
  if (i < 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(parts[i + 1] ?? '')) return null;
  return parts[i] + ' ' + parts[i + 1];
}

const ownerField = (state) => (state.owner ? { owner: state.owner } : {});

export function initKillSwitch(ksDir, { witnessPath = null, now = () => Date.now(), owner = null } = {}) {
  const P = killSwitchPaths(ksDir, witnessPath);
  const pin = owner ? normalizeOwnerPin(owner) : null;
  const anyExists = existsSync(P.state) || existsSync(P.witness) || existsSync(P.journal) || existsSync(P.key);
  if (anyExists) {
    const check = verifyKillSwitchIntegrity(ksDir, { witnessPath, requireInitialized: true });
    if (!check.ok) throw fail(check.code, check.reason);
    if (pin && check.state.owner && canon(check.state.owner) !== canon(pin)) throw fail('KILL_SWITCH_OWNER_PINNED', 'a different owner key is already pinned');
    return check;
  }
  mkdirSync(P.dir, { recursive: true, mode: 0o700 });
  chmodSync(P.dir, 0o700);
  const keyHex = randomBytes(32).toString('hex');
  atomicWrite0600(P.key, keyHex + '\n');

  const ts = new Date(now()).toISOString();
  const stateBody = { v: 1, seq: 1, active: [], used_release_nonces: [], ...(pin ? { owner: pin } : {}), updated_at: ts };
  const stateObj = { ...stateBody, hmac: signStateBody(stateBody, keyHex) };
  const stateRaw = JSON.stringify(stateObj, null, 2) + '\n';
  const stateSha = sha256(stateRaw);
  atomicWrite0600(P.state, stateRaw);

  const jBody = {
    v: 1, seq: 1, prev_sha256: ZERO_HASH, ts,
    event: 'init', scope: null, target: null, reason: 'kill-switch initialized',
    actor: 'system', state_sha256: stateSha, detail: null,
  };
  const jHash = computeJournalHash(jBody);
  const jRec = { ...jBody, sha256: jHash, hmac: signJournalBody({ ...jBody, sha256: jHash }, keyHex) };
  atomicWrite0600(P.journal, JSON.stringify(jRec) + '\n');

  const wBody = {
    v: 1, seq: 1, state_sha256: stateSha, journal_seq: 1, journal_tip_sha256: jHash,
    active_count: 0, updated_at: ts,
  };
  const wObj = { ...wBody, hmac: signWitnessBody(wBody, keyHex) };
  atomicWrite0600(P.witness, JSON.stringify(wObj, null, 2) + '\n');

  return verifyKillSwitchIntegrity(ksDir, { witnessPath, requireInitialized: true });
}

/**
 * Strictly verify kill-switch state, HMAC key, hash-chained journal, and independent witness anchor.
 * Any missing component, symlink, permission loosening, corruption, truncation, or rollback fails closed.
 */
export function verifyKillSwitchIntegrity(ksDir, { witnessPath = null, requireInitialized = false } = {}) {
  const P = killSwitchPaths(ksDir, witnessPath);
  // lstat (never existsSync) so a symlink, including one to an empty or missing directory, is seen as present.
  const present = (p) => { try { lstatSync(p); return true; } catch (e) { return !(e && e.code === 'ENOENT'); } };
  const exists = {
    key: present(P.key),
    state: present(P.state),
    journal: present(P.journal),
    witness: present(P.witness),
  };
  const anyExists = exists.key || exists.state || exists.journal || exists.witness;
  const dirPresent = present(P.dir);
  const corrupt = (reason) => ({ ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason });
  // The directory itself is checked BEFORE the uninitialized shortcut: a symlinked or loose-permission kill-switch
  // directory fails closed even when every state file is gone.
  if (dirPresent) {
    const dirChk = checkPrivateDir(P.dir);
    if (!dirChk.ok) return corrupt(dirChk.reason);
  }
  if (!anyExists && !requireInitialized) {
    // A kill-switch directory that exists but holds none of its files was initialized and then wiped: fail closed.
    if (dirPresent) return corrupt('kill-switch directory exists but every state file is missing (deletion detected)');
    // An external witness that still exists proves the kill switch was initialized: fail closed.
    if (witnessPath && exists.witness) return corrupt('kill-switch state files missing while the external witness anchor still exists (deletion detected)');
    return { ok: true, initialized: false, state: null, active: [], seq: 0, journalSeq: 0, witness: null };
  }
  if (!exists.key || !exists.state || !exists.journal || !exists.witness) {
    const missing = Object.entries(exists).filter(([, v]) => !v).map(([k]) => k).join(', ');
    return {
      ok: false, initialized: true, failClosed: true,
      code: 'KILL_SWITCH_STATE_CORRUPT',
      reason: `kill-switch component(s) missing (deletion/rollback detected): ${missing}`,
    };
  }

  const keyRead = readPrivateFileStrict(P.key);
  if (!keyRead.ok) return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: keyRead.reason };
  const keyHex = keyRead.raw.trim();
  if (!/^[0-9a-f]{64}$/.test(keyHex)) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'invalid HMAC key format' };
  }

  const stateRead = readPrivateFileStrict(P.state);
  if (!stateRead.ok) return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: stateRead.reason };
  const stateSha = sha256(stateRead.raw);
  let state;
  try {
    state = JSON.parse(stateRead.raw);
  } catch {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'state.json is malformed JSON' };
  }
  if (!isPlainObject(state) || state.v !== 1 || !Number.isInteger(state.seq) || state.seq < 1 || !Array.isArray(state.active) || !Array.isArray(state.used_release_nonces)) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'state.json schema invalid' };
  }
  const { hmac: stateHmac, ...stateBody } = state;
  if (!timingSafeHexEqual(stateHmac, signStateBody(stateBody, keyHex))) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'state.json HMAC verification failed (tampered)' };
  }

  const witnessRead = readPrivateFileStrict(P.witness);
  if (!witnessRead.ok) return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: witnessRead.reason };
  let witness;
  try {
    witness = JSON.parse(witnessRead.raw);
  } catch {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'witness.anchor.json is malformed JSON' };
  }
  if (!isPlainObject(witness) || witness.v !== 1 || !Number.isInteger(witness.seq) || !Number.isInteger(witness.journal_seq)) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'witness.anchor.json schema invalid' };
  }
  const { hmac: wHmac, ...wBody } = witness;
  if (!timingSafeHexEqual(wHmac, signWitnessBody(wBody, keyHex))) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'witness.anchor.json HMAC verification failed (tampered)' };
  }

  const journalRead = readPrivateFileStrict(P.journal);
  if (!journalRead.ok) return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: journalRead.reason };
  const jChk = verifyJournalChain(journalRead.raw, keyHex);
  if (!jChk.ok) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: jChk.reason };
  }

  // Cross-bind state, witness anchor, and journal tip (detects rollback, rewind, or partial swap)
  if (!timingSafeHexEqual(stateSha, witness.state_sha256)) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'state.json digest does not match witness anchor (tamper or rollback)' };
  }
  if (state.seq !== witness.seq) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: `state seq (${state.seq}) does not match witness seq (${witness.seq})` };
  }
  if (state.active.length !== witness.active_count) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'active kill-switch count disagrees with witness anchor' };
  }
  if (jChk.lastSeq !== witness.journal_seq || !timingSafeHexEqual(jChk.tipHash, witness.journal_tip_sha256)) {
    return { ok: false, initialized: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'journal tip/seq disagrees with witness anchor (truncation or rewind detected)' };
  }

  return {
    ok: true,
    initialized: true,
    state,
    active: state.active,
    seq: state.seq,
    journalSeq: jChk.lastSeq,
    journalTip: jChk.tipHash,
    records: jChk.records,
    witness,
    keyHex,
    stateSha,
  };
}

function appendAndCommit(ksDir, verified, { nextStateBody, event, scope, target, reason, actor, detail = null, witnessPath = null, now = () => Date.now() }) {
  const P = killSwitchPaths(ksDir, witnessPath);
  const ts = new Date(now()).toISOString();
  const keyHex = verified.keyHex;

  let stateRaw = readFileSync(P.state, 'utf8');
  let stateSha = verified.stateSha;
  let stateSeq = verified.seq;
  let activeCount = verified.active.length;

  if (nextStateBody && verified.state?.owner && (!nextStateBody.owner || canon(nextStateBody.owner) !== canon(verified.state.owner))) throw fail('KILL_SWITCH_OWNER_PINNED', 'a pinned owner key cannot change');
  if (nextStateBody) {
    const stateObj = { ...nextStateBody, hmac: signStateBody(nextStateBody, keyHex) };
    stateRaw = JSON.stringify(stateObj, null, 2) + '\n';
    stateSha = sha256(stateRaw);
    stateSeq = nextStateBody.seq;
    activeCount = nextStateBody.active.length;
    atomicWrite0600(P.state, stateRaw);
  }

  const nextJSeq = verified.journalSeq + 1;
  const jBody = {
    v: 1, seq: nextJSeq, prev_sha256: verified.journalTip, ts,
    event, scope, target, reason: String(reason || ''),
    actor: String(actor || 'operator'), state_sha256: stateSha, detail,
  };
  const jHash = computeJournalHash(jBody);
  const jRec = { ...jBody, sha256: jHash, hmac: signJournalBody({ ...jBody, sha256: jHash }, keyHex) };
  const existingJournal = readFileSync(P.journal, 'utf8');
  atomicWrite0600(P.journal, existingJournal + JSON.stringify(jRec) + '\n');

  const wBody = {
    v: 1, seq: stateSeq, state_sha256: stateSha, journal_seq: nextJSeq,
    journal_tip_sha256: jHash, active_count: activeCount, updated_at: ts,
  };
  const wObj = { ...wBody, hmac: signWitnessBody(wBody, keyHex) };
  atomicWrite0600(P.witness, JSON.stringify(wObj, null, 2) + '\n');

  return { seq: stateSeq, journalSeq: nextJSeq, journalTip: jHash, stateSha, record: jRec };
}

/**
 * Engage a kill switch for scope (global | tenant | agent | tool).
 * Immediately persists cryptographically signed state, journal record, and witness anchor.
 */
/**
 * Migration only: fix the owner key of a kill switch that was initialized without one. Once pinned it cannot change.
 */
export function pinKillSwitchOwner(ksDir, { owner, witnessPath = null, now = () => Date.now(), actor = 'operator' } = {}) {
  const pin = normalizeOwnerPin(owner);
  const verified = verifyKillSwitchIntegrity(ksDir, { witnessPath, requireInitialized: true });
  if (!verified.ok) throw fail(verified.code, verified.reason);
  if (verified.state.owner) throw fail('KILL_SWITCH_OWNER_PINNED', 'the owner key is already pinned');
  const ts = new Date(now()).toISOString();
  const nextStateBody = { v: 1, seq: verified.seq + 1, active: verified.state.active, used_release_nonces: verified.state.used_release_nonces, owner: pin, updated_at: ts };
  return { ok: true, owner: pin, ...appendAndCommit(ksDir, verified, { nextStateBody, event: 'owner_pinned', scope: null, target: null, reason: 'owner key pinned', actor, witnessPath, now }) };
}

export function engageKillSwitch(ksDir, { scope, target, reason = 'emergency stop', actor = 'operator', witnessPath = null, now = () => Date.now(), owner = null } = {}) {
  const norm = normalizeScopeTarget(scope, target);
  const verified = initKillSwitch(ksDir, { witnessPath, now, owner });
  const ts = new Date(now()).toISOString();
  const nextSeq = verified.seq + 1;
  const existingIdx = verified.state.active.findIndex((e) => e.scope === norm.scope && e.target === norm.target);
  const entry = {
    id: randomPrefixedId(`ks-${nextSeq}-`, 4),
    scope: norm.scope,
    target: norm.target,
    reason: String(reason || 'emergency stop').slice(0, 512),
    actor: String(actor || 'operator').slice(0, 128),
    engaged_at: ts,
    seq: nextSeq,
  };
  const nextActive = existingIdx >= 0
    ? verified.state.active.map((e, idx) => (idx === existingIdx ? entry : e))
    : [...verified.state.active, entry];
  const nextStateBody = {
    v: 1,
    seq: nextSeq,
    active: nextActive,
    used_release_nonces: verified.state.used_release_nonces,
    ...ownerField(verified.state),
    updated_at: ts,
  };
  const committed = appendAndCommit(ksDir, verified, {
    nextStateBody,
    event: 'engage',
    scope: norm.scope,
    target: norm.target,
    reason: entry.reason,
    actor: entry.actor,
    detail: { id: entry.id },
    witnessPath,
    now,
  });
  return { ok: true, entry, ...committed };
}

/**
 * Build canonical release statement bytes that the owner must cryptographically sign.
 */
export function buildReleaseStatement({ scope, target, seq, nonce, reason, issued_at }) {
  const norm = normalizeScopeTarget(scope, target);
  if (!Number.isInteger(seq) || seq < 1) throw fail('KILL_SWITCH_RELEASE_BAD_SEQ', 'seq must be a positive integer');
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) throw fail('KILL_SWITCH_RELEASE_BAD_NONCE', 'nonce must be 16..128 safe characters');
  if (typeof issued_at !== 'string' || Number.isNaN(Date.parse(issued_at))) throw fail('KILL_SWITCH_RELEASE_BAD_TIME', 'issued_at must be a valid ISO timestamp');
  const obj = {
    v: 1,
    action: 'release',
    scope: norm.scope,
    target: norm.target,
    seq,
    nonce,
    reason: String(reason || ''),
    issued_at,
  };
  return Buffer.from(KILL_SWITCH_RELEASE_MAGIC + canon(obj) + '\n', 'utf8');
}

/**
 * Sign a canonical release statement using an Ed25519 private key (PEM string or KeyObject).
 */
export function signReleaseEd25519(statementBuf, privateKey) {
  const keyObj = typeof privateKey === 'string' || Buffer.isBuffer(privateKey)
    ? createPrivateKey(privateKey)
    : privateKey;
  return cryptoSign(null, Buffer.from(statementBuf), keyObj).toString('base64');
}

function verifySshSig(statementBuf, signatureText, owner, scratchDir) {
  if (typeof signatureText !== 'string' || !signatureText.includes('BEGIN SSH SIGNATURE') || signatureText.length > 16384) return false;
  const tag = `.ks-sig-${process.pid}-${randomBytes(6).toString('hex')}`;
  const tmpSig = join(scratchDir, tag + '.sig'), tmpSigners = join(scratchDir, tag + '.signers');
  try {
    writeFileSync(tmpSig, signatureText, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    writeFileSync(tmpSigners, `${owner.principal} namespaces="${KILL_SWITCH_RELEASE_NS}" ${owner.key}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    const r = spawnSync(SSH_KEYGEN, ['-Y', 'verify', '-f', tmpSigners, '-I', owner.principal, '-n', KILL_SWITCH_RELEASE_NS, '-s', tmpSig],
      { input: statementBuf, encoding: 'utf8', timeout: 5000 });
    return r.status === 0;
  } catch {
    return false;
  } finally {
    for (const f of [tmpSig, tmpSigners]) { try { unlinkSync(f); } catch {} }
  }
}

function verifyOwnerSignature({ statementBuf, signature, signatureFormat, owner, scratchDir }) {
  if (signatureFormat && signatureFormat !== owner.format) return false;
  if (owner.format === 'sshsig') return verifySshSig(statementBuf, signature, owner, scratchDir);
  if (owner.format === 'ed25519') {
    if (typeof signature !== 'string' || !signature.length) return false;
    try {
      const pubObj = createPublicKey(owner.key);
      const sigBuf = Buffer.from(signature, 'base64');
      if (sigBuf.length !== 64) return false;
      return cryptoVerify(null, statementBuf, pubObj, sigBuf);
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * Release an active kill switch. Requires a verified owner cryptographic signature over
 * (scope, target, seq, nonce, reason, issued_at) with strict replay & freshness checks.
 * Any rejected release attempt is logged to the hash-chained audit journal and leaves the kill switch ENGAGED.
 */
export function releaseKillSwitch(ksDir, {
  scope,
  target,
  seq,
  nonce,
  reason = 'owner-verified release',
  issued_at,
  signature,
  signatureFormat,
  ownerPublicKey,
  allowedSignersPath,
  principal,
  verifier,
  actor = 'owner',
  witnessPath = null,
  now = () => Date.now(),
  maxSkewMs = DEFAULT_MAX_SKEW_MS,
} = {}) {
  const norm = normalizeScopeTarget(scope, target);
  const verified = verifyKillSwitchIntegrity(ksDir, { witnessPath, requireInitialized: true });
  if (!verified.ok) throw fail(verified.code, verified.reason);

  const reject = (code, detail) => {
    appendAndCommit(ksDir, verified, {
      nextStateBody: null,
      event: 'release_rejected',
      scope: norm.scope,
      target: norm.target,
      reason: detail,
      actor,
      detail: { code, nonce: typeof nonce === 'string' ? nonce.slice(0, 32) : null, seq },
      witnessPath,
      now,
    });
    throw fail(code, detail);
  };

  if (ownerPublicKey !== undefined || allowedSignersPath !== undefined || principal !== undefined || verifier !== undefined) {
    reject('KILL_SWITCH_RELEASE_KEY_NOT_ACCEPTED', 'the release key is the owner key pinned at initialization; it cannot be passed to release');
  }
  if (!signature || typeof signature !== 'string' || !signature.trim()) {
    reject('KILL_SWITCH_RELEASE_SIGNATURE_REQUIRED', 'owner cryptographic signature is required to release a kill switch');
  }
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) {
    reject('KILL_SWITCH_RELEASE_BAD_NONCE', 'invalid release nonce');
  }
  if (verified.state.used_release_nonces.includes(nonce)) {
    reject('KILL_SWITCH_RELEASE_REPLAY', 'release nonce has already been used');
  }
  if (!Number.isInteger(seq) || seq !== verified.seq) {
    reject('KILL_SWITCH_RELEASE_SEQ_MISMATCH', `release seq (${seq}) does not match current state seq (${verified.seq})`);
  }
  const issuedMs = Date.parse(issued_at);
  if (typeof issued_at !== 'string' || Number.isNaN(issuedMs)) {
    reject('KILL_SWITCH_RELEASE_BAD_TIME', 'invalid issued_at timestamp');
  }
  if (Math.abs(now() - issuedMs) > maxSkewMs) {
    reject('KILL_SWITCH_RELEASE_EXPIRED', 'release statement timestamp outside allowed freshness window');
  }

  const statementBuf = buildReleaseStatement({ scope: norm.scope, target: norm.target, seq, nonce, reason, issued_at });
  const P = killSwitchPaths(ksDir, witnessPath);
  const owner = verified.state.owner;
  if (!isPlainObject(owner) || typeof owner.key !== 'string') {
    reject('KILL_SWITCH_OWNER_NOT_PINNED', 'no owner key is pinned for this kill switch; pin it once with guard kill-switch init');
  }
  const sigOk = verifyOwnerSignature({ statementBuf, signature, signatureFormat, owner, scratchDir: P.dir });
  if (!sigOk) {
    reject('KILL_SWITCH_RELEASE_SIGNATURE_INVALID', 'owner signature verification failed');
  }

  const idx = verified.state.active.findIndex((e) => e.scope === norm.scope && e.target === norm.target);
  if (idx < 0) {
    reject('KILL_SWITCH_NOT_ACTIVE', `no active kill switch for ${norm.scope}:${norm.target}`);
  }

  const ts = new Date(now()).toISOString();
  const nextSeq = verified.seq + 1;
  const nextActive = verified.state.active.filter((_, i) => i !== idx);
  const nextNonces = [...verified.state.used_release_nonces.slice(-511), nonce];
  const nextStateBody = {
    v: 1,
    seq: nextSeq,
    active: nextActive,
    used_release_nonces: nextNonces,
    ...ownerField(verified.state),
    updated_at: ts,
  };
  const committed = appendAndCommit(ksDir, verified, {
    nextStateBody,
    event: 'release',
    scope: norm.scope,
    target: norm.target,
    reason: String(reason || 'owner-verified release').slice(0, 512),
    actor: String(actor || 'owner').slice(0, 128),
    detail: { nonce, verified_seq: seq },
    witnessPath,
    now,
  });
  return { ok: true, released: { scope: norm.scope, target: norm.target }, ...committed };
}

/**
 * Evaluate whether an operation/request is blocked by an active kill switch or corrupt state.
 * Fail-closed: any state corruption, missing file, tamper, or rollback blocks ALL operations.
 */
export function checkKillSwitch(ksDir, ctx = {}, { witnessPath = null, requireInitialized = false, serverIdentity = false } = {}) {
  if (!ksDir) {
    if (requireInitialized) {
      return { blocked: true, failClosed: true, code: 'KILL_SWITCH_STATE_CORRUPT', reason: 'kill-switch directory not configured' };
    }
    return { blocked: false, failClosed: false, initialized: false, code: null, reason: null };
  }
  const v = verifyKillSwitchIntegrity(ksDir, { witnessPath, requireInitialized });
  if (!v.ok) {
    return { blocked: true, failClosed: true, initialized: true, code: v.code, reason: v.reason };
  }
  if (!v.initialized) {
    return { blocked: false, failClosed: false, initialized: false, code: null, reason: null };
  }

  const tenant = typeof ctx.tenant === 'string' ? ctx.tenant : null;
  const agent = typeof ctx.agent === 'string' ? ctx.agent : null;
  const toolCandidates = new Set();
  if (typeof ctx.tool === 'string' && ctx.tool) toolCandidates.add(ctx.tool);
  if (typeof ctx.op_kind === 'string' && ctx.op_kind) toolCandidates.add(ctx.op_kind);
  if (typeof ctx.server === 'string' && ctx.server && typeof ctx.tool === 'string' && ctx.tool) {
    toolCandidates.add(`${ctx.server}/${ctx.tool}`);
  }

  for (const entry of v.active) {
    if (entry.scope === 'global') {
      return { blocked: true, failClosed: true, initialized: true, code: 'KILL_SWITCH_ACTIVE', scope: 'global', target: '*', reason: entry.reason, entry };
    }
    // serverIdentity: tenant and agent come only from the server side. When the server does not know one, any stop of that scope applies.
    if (entry.scope === 'tenant' && (tenant ? entry.target === tenant : serverIdentity === true)) {
      return { blocked: true, failClosed: true, initialized: true, code: 'KILL_SWITCH_ACTIVE', scope: 'tenant', target: entry.target, reason: entry.reason, entry };
    }
    if (entry.scope === 'agent' && (agent ? entry.target === agent : serverIdentity === true)) {
      return { blocked: true, failClosed: true, initialized: true, code: 'KILL_SWITCH_ACTIVE', scope: 'agent', target: entry.target, reason: entry.reason, entry };
    }
    if (entry.scope === 'tool' && toolCandidates.has(entry.target)) {
      return { blocked: true, failClosed: true, initialized: true, code: 'KILL_SWITCH_ACTIVE', scope: 'tool', target: entry.target, reason: entry.reason, entry };
    }
  }
  return { blocked: false, failClosed: false, initialized: true, code: null, reason: null, seq: v.seq };
}

export function getKillSwitchStatus(ksDir, { witnessPath = null, requireInitialized = false } = {}) {
  const v = verifyKillSwitchIntegrity(ksDir, { witnessPath, requireInitialized });
  if (!v.ok) {
    return { ok: false, failClosed: true, code: v.code, reason: v.reason, active: [] };
  }
  return {
    ok: true,
    initialized: v.initialized,
    failClosed: false,
    seq: v.seq,
    journalSeq: v.journalSeq,
    journalTip: v.journalTip ?? null,
    owner_pinned: !!(v.state && v.state.owner),
    active: v.active,
  };
}
