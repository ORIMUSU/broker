// Tamper-evident HMAC-SHA256 journal for the generic MCP gate (Phase 5A).
// Chained JSONL (0600, O_NOFOLLOW, O_APPEND) recording rule decisions, canonical argument digests,
// secret-free summaries, grant usage, card IDs, and execution outcomes. Appends take a cross-process lock and are fsynced.
// An execution is journaled twice: phase 'intent' before it runs, then its outcome naming that row in intent_seq.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { lstatSync, openSync, writeSync, readSync, fsyncSync, fstatSync, closeSync, linkSync, renameSync, unlinkSync, mkdirSync, readdirSync, constants as FS } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { withProcessLock } from '../security/process-lock.mjs';
import { canon, checkGatePath, readGateFile } from './gate-core.mjs';

export const GATE_HMAC_DOMAIN = 'immune-guard-mcp-gate-journal-v1';
// When the active file reaches this size it is sealed into <journal>.segments/ and a new one starts. seq and prev run on
// across segments, and the first row of each later segment names the bytes of the one before in segment_link.
export const GATE_JOURNAL_SEGMENT_BYTES = 256 * 1024;

const SENSITIVE_KEY_RE = /(?:token|secret|password|passwd|api[_-]?key|auth|authorization|bearer|private[_-]?key|webhook|credential|cookie|session)/i;
const SENSITIVE_VAL_RE = /^(?:ghp_|gho_|github_pat_|xoxb-|xoxp-|sk_live_|sk_test_|rk_live_|rk_test_|AKIA[0-9A-Z]{16}|Bearer\s+)/;

function redactSecrets(str, secrets) {
  let out = str;
  if (Array.isArray(secrets)) {
    for (const s of secrets) {
      if (typeof s === 'string' && s.length >= 4 && out.includes(s)) {
        out = out.split(s).join('[REDACTED]');
      }
    }
  }
  if (SENSITIVE_VAL_RE.test(out)) return '[REDACTED]';
  return out.length > 120 ? out.slice(0, 120) + '...' : out;
}

/** Build a bounded, secret-free summary of tool arguments for the HMAC journal. */
export function summarizeArgsSafe(args, secrets = [], depth = 0) {
  if (depth > 4) return '[TRUNCATED]';
  if (args === null || args === undefined) return args;
  if (typeof args === 'number' || typeof args === 'boolean') return args;
  if (typeof args === 'string') return redactSecrets(args, secrets);
  if (Array.isArray(args)) {
    const out = [];
    const lim = Math.min(args.length, 10);
    for (let i = 0; i < lim; i++) out.push(summarizeArgsSafe(args[i], secrets, depth + 1));
    if (args.length > lim) out.push('[' + (args.length - lim) + ' more]');
    return out;
  }
  if (typeof args === 'object') {
    const out = {};
    const keys = Object.getOwnPropertyNames(args).slice(0, 24);
    for (const k of keys) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        out['[POISONED:' + k + ']'] = '[BLOCKED]';
      } else if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = summarizeArgsSafe(args[k], secrets, depth + 1);
      }
    }
    return out;
  }
  return '[UNSUPPORTED]';
}

const err = (code, cause) => Object.assign(Error(code), { code, ...(cause ? { cause } : {}) });
const present = (p) => { try { lstatSync(p); return true; } catch (e) { if (e && e.code === 'ENOENT') return false; throw e; } };
function writeAll(fd, b) { let n = 0; while (n < b.length) { const k = writeSync(fd, b, n, b.length - n); if (k <= 0) throw err('MCP_HMAC_JOURNAL_FAILED'); n += k; } fsyncSync(fd); }
function syncDir(p) { const fd = openSync(dirname(p), FS.O_RDONLY | FS.O_DIRECTORY); try { fsyncSync(fd); } finally { closeSync(fd); } }
const locked = (P, fn) => {
  checkGatePath(dirname(P.hmacJournal), { kind: 'dir' });
  try { return withProcessLock(P.hmacJournal + '.lock', fn, { timeoutMs: 10_000, timeoutCode: 'MCP_HMAC_JOURNAL_BUSY' }); }
  catch (e) { throw e && typeof e.code === 'string' && e.code.startsWith('MCP_') ? e : err('MCP_HMAC_JOURNAL_FAILED', e); }
};
function keyLocked(P) {
  if (!present(P.hmacKey)) {
    // a journal without its key was tampered with or lost its key: a new key would only hide that
    if ((present(P.hmacJournal) && lstatSync(P.hmacJournal).size > 0) || sealedList(P.hmacJournal).length) throw err('MCP_HMAC_KEY_MISSING');
    const fd = openSync(P.hmacKey, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
    try { writeAll(fd, Buffer.from(randomBytes(32).toString('hex') + '\n', 'utf8')); } finally { closeSync(fd); }
    syncDir(P.hmacKey);
  }
  const raw = readGateFile(P.hmacKey, { max: 256, priv: true }).toString('utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(raw)) throw err('MCP_HMAC_KEY_BAD');
  return Buffer.from(raw, 'hex');
}

/** Ensure owner-only 0600 HMAC key exists at P.hmacKey and return its Buffer. */
export function ensureGateHmacKey(P) { return locked(P, () => keyLocked(P)); }

function computeMac(keyBuf, prev, body) {
  return createHmac('sha256', keyBuf)
    .update(GATE_HMAC_DOMAIN + '\u0000' + prev + '\u0000' + canon(body))
    .digest('hex');
}
const HEX64 = /^[0-9a-f]{64}$/;
function rowOk(keyBuf, row) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) return false;
  const { mac, ...body } = row;
  if (!Number.isInteger(body.seq) || body.seq < 1 || typeof body.prev !== 'string' || !HEX64.test(body.prev) || typeof mac !== 'string' || !HEX64.test(mac)) return false;
  return timingSafeEqual(Buffer.from(mac, 'hex'), Buffer.from(computeMac(keyBuf, body.prev, body), 'hex'));
}
function readAt(fd, pos, len) { const b = Buffer.alloc(len); let n = 0; while (n < len) { const k = readSync(fd, b, n, len - n, pos + n); if (k <= 0) break; n += k; } return b.subarray(0, n); }
function sizeOf(fd) { const st = fstatSync(fd); if (!st.isFile() || st.uid !== process.getuid() || (st.mode & 0o077)) throw err('MCP_CONFIG_BAD_MODE'); return st.size; }

const ZERO = '0'.repeat(64);
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
export const gateJournalSegmentsDir = (file) => file + '.segments';
const segName = (i) => String(i).padStart(12, '0') + '.jsonl';
const segPath = (file, i) => join(gateJournalSegmentsDir(file), segName(i));

/** the sealed segment files in order; anything unexpected in that directory is corruption */
function sealedList(file) {
  const d = gateJournalSegmentsDir(file);
  if (!present(d)) return [];
  checkGatePath(d, { kind: 'dir', priv: true });
  const names = readdirSync(d).sort();
  names.forEach((n, i) => { if (n !== segName(i)) throw err('MCP_HMAC_JOURNAL_CORRUPT'); });
  return names.map((n) => join(d, n));
}
const sameFile = (a, b) => { const x = lstatSync(a), y = lstatSync(b); return x.ino === y.ino && x.dev === y.dev; };

/** verifies the rows in buf from state on; rows must end with a newline. Returns the seq that failed, or 0.
 *  st.link: the segment_link the next row must carry, or null when it must carry none. */
function chainRows(keyBuf, buf, st, onRow) {
  let i = 0, j;
  while (i < buf.length) {
    j = buf.indexOf(0x0a, i);
    if (j < 0) return st.seq + 1;
    const line = buf.subarray(i, j).toString('utf8'); i = j + 1;
    if (!line) continue;
    let row;
    try { row = JSON.parse(line); } catch { return st.seq + 1; }
    let ok; try { ok = rowOk(keyBuf, row); } catch { ok = false; }
    if (!ok || row.seq !== st.seq + 1 || row.prev !== st.mac) return st.seq + 1;
    if ((st.link ?? null) === null ? Object.hasOwn(row, 'segment_link') : !Object.hasOwn(row, 'segment_link') || canon(row.segment_link) !== canon(st.link)) return st.seq + 1;
    st.link = null;
    st.seq = row.seq; st.mac = row.mac;
    if (row.event === 'backup_restore') st.cut = Math.max(st.cut ?? 0, Number.isSafeInteger(row.before_ms) ? row.before_ms : Infinity);
    if (st.pin && row.seq === st.pin.seq) st.pinOk = row.mac === st.pin.mac;
    if (onRow) onRow(row);
  }
  return 0;
}
/** verifies [from, size) of fd in chunks; feeds every byte to h when given */
function scan(fd, keyBuf, from, size, st, onRow, h) {
  let rest = Buffer.alloc(0);
  for (let pos = from; pos < size;) {
    const chunk = readAt(fd, pos, Math.min(1 << 20, size - pos));
    if (!chunk.length) return st.seq + 1;
    pos += chunk.length;
    if (h) h.update(chunk);
    const buf = rest.length ? Buffer.concat([rest, chunk]) : chunk;
    const end = buf.lastIndexOf(0x0a) + 1;
    const bad = chainRows(keyBuf, buf.subarray(0, end), st, onRow);
    if (bad) return bad;
    rest = Buffer.from(buf.subarray(end));
    if (rest.length > 16 * 1024 * 1024) return st.seq + 1;
  }
  return rest.length ? st.seq + 1 : 0;
}
/** verifies one whole segment opened by fd; leaves st.link ready for the segment that follows it */
function scanSegment(fd, keyBuf, size, st, index, onRow, h = createHash('sha256')) {
  const bad = scan(fd, keyBuf, 0, size, st, onRow, h);
  if (bad) return bad;
  if (st.link) return st.seq + 1;   // a later segment always begins with its link
  st.next = { index: index + 1, bytes: size, sha256: h.copy().digest('hex') };
  return 0;
}
const identity = (s) => s.dev + ':' + s.ino + ':' + s.size + ':' + s.mtimeNs + ':' + s.ctimeNs;
// A rewrite within one timestamp tick can keep the identity. An identity is kept only when the segment's ctime was already
// this much older than the moment it was looked at; otherwise it is '' and the next check reads the segment again.
const SETTLED_NS = 2000000000n;
function settledIdentity(fd) {
  const at = BigInt(Date.now()) * 1000000n;
  const s = fstatSync(fd, { bigint: true });
  return at - s.ctimeNs >= SETTLED_NS ? identity(s) : '';
}
const baseOf = (st) => ({ seq: st.seq, mac: st.mac, link: st.link ?? null });
function scanSealed(path, keyBuf, st, index, onRow, keep = null) {
  checkGatePath(path, { kind: 'file', priv: true });
  const fd = openSync(path, FS.O_RDONLY | FS.O_NOFOLLOW);
  try {
    const id = keep ? settledIdentity(fd) : null;
    const from = baseOf(st);
    const size = sizeOf(fd), before = st.seq;
    const bad = scanSegment(fd, keyBuf, size, st, index, onRow);
    if (bad) return bad;
    if (st.seq === before) return st.seq + 1;
    st.link = st.next;
    if (keep) keep.push({ path, id, from, to: baseOf(st) });
    return 0;
  } finally { closeSync(fd); }
}
/** sealed segments this process verified: one whose identity changed is verified again and must hold the same bytes */
function sealedIntact(keyBuf, segs) {
  if (!segs.length) return;
  checkGatePath(dirname(segs[0].path), { kind: 'dir', priv: true });
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i];
    const now = lstatSync(s.path, { bigint: true, throwIfNoEntry: false });
    if (!now) throw err('MCP_HMAC_JOURNAL_CORRUPT');
    if (identity(now) === s.id) continue;
    const st = { ...s.from }, again = [];
    if (scanSealed(s.path, keyBuf, st, i, null, again) || st.seq !== s.to.seq || st.mac !== s.to.mac || canon(st.link) !== canon(s.to.link)) throw err('MCP_HMAC_JOURNAL_CORRUPT');
    segs[i] = again[0];
  }
}
/** the first row of fd, unchecked, to learn which segment it is */
function firstRow(fd, size) {
  if (!size) return null;
  let buf = readAt(fd, 0, Math.min(size, 65536));
  for (;;) {
    let a = 0; while (a < buf.length && buf[a] === 0x0a) a++;
    const k = buf.indexOf(0x0a, a);
    if (k >= 0) { try { return JSON.parse(buf.subarray(a, k).toString('utf8')); } catch { return null; } }
    if (buf.length >= size || buf.length > 16 * 1024 * 1024) return null;
    const c = readAt(fd, buf.length, Math.min(size - buf.length, buf.length || 65536));
    if (!c.length) return null;
    buf = Buffer.concat([buf, c]);
  }
}
const indexOf = (row) => { const i = row?.segment_link?.index; return Number.isSafeInteger(i) && i > 0 ? i : 0; };

// What this process has verified of each journal: the active segment's index, length, a hash of its bytes and the head.
const seen = new Map();
const seenOf = (P) => seen.get(resolve(P.hmacJournal));
function remember(P, key, index, h, len, st, segs, base) { const covered = seen.get(resolve(P.hmacJournal))?.covered ?? null; seen.set(resolve(P.hmacJournal), { covered, key, index, segs, base, len, seq: st.seq, mac: st.mac, hash: h, digest: h.copy().digest('hex'), cut: st.cut ?? 0 }); }

function prefixHash(fd, len) {
  const h = createHash('sha256');
  for (let pos = 0; pos < len;) {
    const chunk = readAt(fd, pos, Math.min(1 << 20, len - pos));
    if (!chunk.length) throw err('MCP_HMAC_JOURNAL_TRUNCATED');
    h.update(chunk); pos += chunk.length;
  }
  return h;
}
function checkPin(pin) {
  if (pin === null || pin === undefined) return null;
  if (!Number.isSafeInteger(pin.seq) || pin.seq < 1 || typeof pin.mac !== 'string' || !HEX64.test(pin.mac)) throw err('MCP_HMAC_JOURNAL_ANCHOR_BAD');
  return { seq: pin.seq, mac: pin.mac };
}
function pinHolds(st) {
  if (!st.pin) return;
  if (st.seq < st.pin.seq) throw err('MCP_HMAC_JOURNAL_TRUNCATED');
  if (!st.pinOk) throw err('MCP_HMAC_JOURNAL_FORKED');
}

/** an interrupted rotation left the active file also linked as the next sealed segment */
function settleRotation(file) {
  const tmp = file + '.next';
  if (present(tmp)) { unlinkSync(tmp); syncDir(tmp); }
  // a rotation in progress leaves a second link on the active file
  const st = lstatSync(file, { throwIfNoEntry: false });
  if (!st || !st.isFile() || st.nlink < 2) return;
  const d = gateJournalSegmentsDir(file);
  if (!present(d)) return;
  checkGatePath(d, { kind: 'dir', priv: true });
  const list = sealedList(file);
  const last = list.at(-1);
  if (last && sameFile(last, file)) { unlinkSync(last); syncDir(last); }
}

function verifiedFull(P, fd, size, keyBuf, was) {
  const segs = sealedList(P.hmacJournal);
  const st = { seq: 0, mac: ZERO, link: null, pin: null, pinOk: false };
  const keep = [];
  for (let i = 0; i < segs.length; i++) {
    if (was && was.len && i === was.index) {
      checkGatePath(segs[i], { kind: 'file', priv: true });
      const sfd = openSync(segs[i], FS.O_RDONLY | FS.O_NOFOLLOW);
      try { if (prefixHash(sfd, was.len).digest('hex') !== was.digest) throw err('MCP_HMAC_JOURNAL_CORRUPT'); } finally { closeSync(sfd); }
    }
    if (scanSealed(segs[i], keyBuf, st, i, null, keep)) throw err('MCP_HMAC_JOURNAL_CORRUPT');
  }
  const base = baseOf(st);
  if (was && was.len) {
    if (segs.length < was.index) throw err(indexOf(firstRow(fd, size)) >= was.index ? 'MCP_HMAC_JOURNAL_CORRUPT' : 'MCP_HMAC_JOURNAL_TRUNCATED');
    if (segs.length === was.index && prefixHash(fd, was.len).digest('hex') !== was.digest) throw err('MCP_HMAC_JOURNAL_CORRUPT');
  }
  const h = createHash('sha256');
  if (scan(fd, keyBuf, 0, size, st, null, h) || st.link) throw err('MCP_HMAC_JOURNAL_CORRUPT');
  if (was && st.seq < was.seq) throw err('MCP_HMAC_JOURNAL_TRUNCATED');
  remember(P, keyBuf, segs.length, h, size, st, keep, base);
  return st;
}

/** verifies the whole active segment: the already verified prefix by its hash, new entries by the HMAC chain.
 *  Segments sealed since this process last looked are verified now; all of them on the first look. */
function verified(P, fd, size, keyBuf, { full = false } = {}) {
  const file = P.hmacJournal;
  const was = seenOf(P);
  if (was && was.len && !was.key.equals(keyBuf)) throw err('MCP_HMAC_JOURNAL_CORRUPT');
  if (!was || !was.len || full) return verifiedFull(P, fd, size, keyBuf, was);
  const head = firstRow(fd, size);
  if (!head) throw err(size ? 'MCP_HMAC_JOURNAL_CORRUPT' : 'MCP_HMAC_JOURNAL_TRUNCATED');
  const index = indexOf(head);
  if (index < was.index) throw err('MCP_HMAC_JOURNAL_TRUNCATED');
  sealedIntact(keyBuf, was.segs);
  if (index === was.index) {
    const h = prefixHash(fd, was.len);
    if (h.copy().digest('hex') !== was.digest) throw err('MCP_HMAC_JOURNAL_CORRUPT');
    const st = { seq: was.seq, mac: was.mac, link: null, cut: was.cut };
    if (scan(fd, keyBuf, was.len, size, st, null, h)) throw err('MCP_HMAC_JOURNAL_CORRUPT');
    if (present(segPath(file, index))) throw err('MCP_HMAC_JOURNAL_CORRUPT');
    remember(P, keyBuf, index, h, size, st, was.segs, was.base);
    return st;
  }
  // another process rotated the journal
  const st = { seq: was.seq, mac: was.mac, link: null, cut: was.cut };
  const own = segPath(file, was.index);
  if (!present(own)) throw err('MCP_HMAC_JOURNAL_CORRUPT');
  checkGatePath(own, { kind: 'file', priv: true });
  const ofd = openSync(own, FS.O_RDONLY | FS.O_NOFOLLOW);
  const segs = [...was.segs];
  try {
    const id = settledIdentity(ofd);
    const osize = sizeOf(ofd);
    const h = prefixHash(ofd, was.len);
    if (h.copy().digest('hex') !== was.digest) throw err('MCP_HMAC_JOURNAL_CORRUPT');
    if (scan(ofd, keyBuf, was.len, osize, st, null, h)) throw err('MCP_HMAC_JOURNAL_CORRUPT');
    st.link = { index: was.index + 1, bytes: osize, sha256: h.digest('hex') };
    segs.push({ path: own, id, from: was.base, to: baseOf(st) });
  } finally { closeSync(ofd); }
  for (let i = was.index + 1; i < index; i++) {
    const p = segPath(file, i);
    if (!present(p) || scanSealed(p, keyBuf, st, i, null, segs)) throw err('MCP_HMAC_JOURNAL_CORRUPT');
  }
  if (present(segPath(file, index))) throw err('MCP_HMAC_JOURNAL_CORRUPT');
  const h = createHash('sha256');
  const base = baseOf(st);
  if (scan(fd, keyBuf, 0, size, st, null, h) || st.link) throw err('MCP_HMAC_JOURNAL_CORRUPT');
  remember(P, keyBuf, index, h, size, st, segs, base);
  return st;
}
/** the key of a journal, refusing to start a new chain after this process saw one */
function liveKey(P) {
  const was = seenOf(P);
  if (was?.len && (!present(P.hmacJournal) || !present(P.hmacKey))) throw err(present(P.hmacKey) ? 'MCP_HMAC_JOURNAL_TRUNCATED' : 'MCP_HMAC_KEY_MISSING');
  const key = keyLocked(P);
  settleRotation(P.hmacJournal);
  if (!present(P.hmacJournal) && present(gateJournalSegmentsDir(P.hmacJournal)) && sealedList(P.hmacJournal).length) throw err('MCP_HMAC_JOURNAL_TRUNCATED');
  return key;
}

/** Check the journal without writing an entry. Throws when the next append would fail.
 *  full: also verify every sealed segment (startup). */
export function checkGateHmacJournal(P, { full = false } = {}) {
  locked(P, () => {
    const keyBuf = liveKey(P);
    if (!present(P.hmacJournal)) return;
    checkGatePath(P.hmacJournal, { kind: 'file', priv: true });
    const fd = openSync(P.hmacJournal, FS.O_RDWR | FS.O_NOFOLLOW);
    try { verified(P, fd, sizeOf(fd), keyBuf, { full }); } finally { closeSync(fd); }
  });
}
const cutAfter = (c, row) => row.event === 'backup_restore' ? Math.max(c ?? 0, Number.isSafeInteger(row.before_ms) ? row.before_ms : Infinity) : (c ?? 0);
/** the time (ms) before which grants are void after a restore from backup; 0 when none. Uses what verification already read */
export function gateRestoreCutoff(P) {
  if (!present(P.hmacJournal) && !present(gateJournalSegmentsDir(P.hmacJournal)) && !present(P.hmacKey)) return 0;
  checkGateHmacJournal(P);
  return seenOf(P)?.cut ?? 0;
}

/** the verified head, after checking that pinned {seq, mac} is in the chain without rereading every segment */
export function gateJournalCovering(P, pinned = null) {
  const pin = checkPin(pinned);
  return locked(P, () => {
    const keyBuf = liveKey(P);
    if (!present(P.hmacJournal)) { if (pin) throw err('MCP_HMAC_JOURNAL_TRUNCATED'); return null; }
    checkGatePath(P.hmacJournal, { kind: 'file', priv: true });
    const fd = openSync(P.hmacJournal, FS.O_RDWR | FS.O_NOFOLLOW);
    try {
      const size = sizeOf(fd);
      verified(P, fd, size, keyBuf);
      const s = seenOf(P);
      if (pin && !(s.covered && s.covered.seq === pin.seq && s.covered.mac === pin.mac)) {
        if (pin.seq > s.seq) throw err('MCP_HMAC_JOURNAL_TRUNCATED');
        if (pin.seq === s.seq) { if (pin.mac !== s.mac) throw err('MCP_HMAC_JOURNAL_FORKED'); }
        else if (pin.seq > s.base.seq) {
          const st = { ...s.base, pin, pinOk: false };
          if (scan(fd, keyBuf, 0, size, st, null)) throw err('MCP_HMAC_JOURNAL_CORRUPT');
          pinHolds(st);
        } else {
          const i = s.segs.findIndex((g) => pin.seq > g.from.seq && pin.seq <= g.to.seq);
          if (i < 0) throw err('MCP_HMAC_JOURNAL_CORRUPT');
          const st = { ...s.segs[i].from, pin, pinOk: false };
          if (scanSealed(s.segs[i].path, keyBuf, st, i, null)) throw err('MCP_HMAC_JOURNAL_CORRUPT');
          pinHolds(st);
        }
      }
      if (pin) s.covered = pin;
      return s.seq ? Object.freeze({ seq: s.seq, mac: s.mac }) : null;
    } finally { closeSync(fd); }
  });
}

/** seals the active file and puts a new one holding line in its place */
function rotate(file, index, line) {
  const d = gateJournalSegmentsDir(file);
  if (!present(d)) { mkdirSync(d, { mode: 0o700 }); syncDir(d); }
  checkGatePath(d, { kind: 'dir', priv: true });
  const tmp = file + '.next';
  const tfd = openSync(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
  try { writeAll(tfd, line); } finally { closeSync(tfd); }
  const seg = segPath(file, index);
  linkSync(file, seg);
  syncDir(seg);
  renameSync(tmp, file);
  syncDir(file);
}

/** Append one HMAC-chained entry to P.hmacJournal. Returns { seq, mac } once it is on disk. */
export function appendGateHmacJournal(P, rec) {
  if (rec && typeof rec === 'object' && Object.hasOwn(rec, 'segment_link')) throw err('MCP_HMAC_JOURNAL_FAILED');
  return locked(P, () => {
    const keyBuf = liveKey(P);
    const existed = present(P.hmacJournal);
    if (existed) checkGatePath(P.hmacJournal, { kind: 'file', priv: true });
    const fd = openSync(P.hmacJournal, FS.O_RDWR | FS.O_APPEND | FS.O_CREAT | FS.O_NOFOLLOW, 0o600);
    try {
      const size = sizeOf(fd);
      const last = verified(P, fd, size, keyBuf);
      const s = seenOf(P);
      const prev = last.mac;
      const body = { seq: last.seq + 1, prev, at: new Date().toISOString(), ...rec };
      const seal = size >= GATE_JOURNAL_SEGMENT_BYTES && last.seq > 0;
      if (seal) body.segment_link = { index: s.index + 1, bytes: size, sha256: s.digest };
      const mac = computeMac(keyBuf, prev, body);
      const line = Buffer.from(JSON.stringify({ ...body, mac }) + '\n', 'utf8');
      if (seal) {
        rotate(P.hmacJournal, s.index, line);
        const to = { seq: last.seq, mac: last.mac, link: body.segment_link };
        const path = segPath(P.hmacJournal, s.index);
        // linking has just changed ctime, so no identity is kept and the next call verifies the segment
        const id = '';
        remember(P, keyBuf, s.index + 1, createHash('sha256').update(line), line.length, { seq: body.seq, mac, cut: cutAfter(s.cut, body) }, [...s.segs, { path, id, from: s.base, to }], to);
        return { seq: body.seq, mac };
      }
      writeAll(fd, line);
      remember(P, keyBuf, s.index, s.hash.update(line), size + line.length, { seq: body.seq, mac, cut: cutAfter(s.cut, body) }, s.segs, s.base);
      if (!existed) syncDir(P.hmacJournal);
      return { seq: body.seq, mac };
    } finally { closeSync(fd); }
  });
}

/** Verify every entry and HMAC chain link in a gate HMAC journal, sealed segments included.
 *  keepRows:false keeps memory flat for large journals. pinned: a head recorded elsewhere that must be in the chain. */
export function verifyGateHmacJournal(journalFile, keyFile, { keepRows = true, onRow = null, pinned = null } = {}) {
  const pin = checkPin(pinned);
  const rawKey = readGateFile(keyFile, { max: 256, priv: true }).toString('utf8').trim();
  if (!HEX64.test(rawKey)) return { ok: false, count: 0, bad_seq: 0, rows: [] };
  const keyBuf = Buffer.from(rawKey, 'hex');
  for (let attempt = 0; ; attempt++) {
    const rows = [];
    const st = { seq: 0, mac: ZERO, link: null, pin, pinOk: false };
    const take = (row) => { if (keepRows) rows.push(row); if (onRow) onRow(row); };
    const done = (r) => ({ ...r, sealed_segments: st.segs ?? 0, head: st.seq ? { seq: st.seq, mac: st.mac } : null, rows });
    if (!present(journalFile)) {
      let segs; try { segs = sealedList(journalFile); } catch (e) { if (e.code !== 'MCP_HMAC_JOURNAL_CORRUPT') throw e; segs = [null]; }
      if (segs.length || pin) return done({ ok: false, count: 0, bad_seq: 1 });
      return done({ ok: true, count: 0, bad_seq: null });
    }
    checkGatePath(journalFile, { kind: 'file', priv: true });
    const fd = openSync(journalFile, FS.O_RDONLY | FS.O_NOFOLLOW);
    try {
      const size = sizeOf(fd);
      const me = fstatSync(fd);
      let segs, bad = 0;
      try { segs = sealedList(journalFile); } catch (e) { if (e.code !== 'MCP_HMAC_JOURNAL_CORRUPT') throw e; return done({ ok: false, count: 0, bad_seq: 1 }); }
      // sealed after this file was opened, or a rotation that stopped half way
      const at = segs.findIndex((p) => { const o = lstatSync(p, { throwIfNoEntry: false }); return o && o.ino === me.ino && o.dev === me.dev; });
      const now = lstatSync(journalFile, { throwIfNoEntry: false });
      const moved = !now || now.ino !== me.ino || now.dev !== me.dev;
      if (moved && attempt < 3) continue;
      if (at >= 0) segs = segs.slice(0, at);
      st.segs = segs.length;
      for (let i = 0; i < segs.length && !bad; i++) bad = scanSealed(segs[i], keyBuf, st, i, take);
      if (!bad) bad = scan(fd, keyBuf, 0, size, st, take, null) || (st.link ? st.seq + 1 : 0);
      if (!bad && pin && !st.pinOk) bad = pin.seq;
      return done({ ok: !bad, count: st.seq, bad_seq: bad || null });
    } finally { closeSync(fd); }
  }
}

/** Inspection for the CLI: never throws and creates nothing. */
export function inspectGateHmacJournal(P) {
  let any;
  try { any = present(P.hmacJournal) || present(P.hmacKey) || present(gateJournalSegmentsDir(P.hmacJournal)); } catch (e) { return { present: true, ok: false, code: e?.code ?? 'MCP_HMAC_JOURNAL_UNREADABLE', count: 0, bad_seq: null, unfinished: [] }; }
  if (!any) return { present: false, ok: true, code: null, count: 0, bad_seq: null, unfinished: [] };
  const open = new Map();
  try {
    const v = verifyGateHmacJournal(P.hmacJournal, P.hmacKey, { keepRows: false, onRow: (r) => {
      if (r.phase === 'intent') open.set(r.seq, { seq: r.seq, at: r.at, server: r.server ?? null, tool: r.tool ?? null, card_id: r.card_id ?? null });
      else if (Number.isInteger(r.intent_seq)) open.delete(r.intent_seq);
    } });
    return { present: true, ok: v.ok, code: v.ok ? null : (v.bad_seq === 0 ? 'MCP_HMAC_KEY_BAD' : 'MCP_HMAC_JOURNAL_CORRUPT'), count: v.count, bad_seq: v.bad_seq, sealed_segments: v.sealed_segments ?? 0, head: v.ok ? v.head ?? null : null, unfinished: [...open.values()] };
  } catch (e) {
    const code = e?.code === 'MCP_CONFIG_MISSING' ? 'MCP_HMAC_KEY_MISSING' : (typeof e?.code === 'string' ? e.code : 'MCP_HMAC_JOURNAL_UNREADABLE');
    return { present: true, ok: false, code, count: 0, bad_seq: null, unfinished: [] };
  }
}
