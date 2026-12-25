// ORIMUSU Broker Wave 3: Independent External Witness Anchor (HMAC-SHA256)
// Zero external dependencies. Modeled on src/security/kill-switch.mjs witness integrity.
// Detects tail truncation, state rollback, tampering, and primary file deletion fail-closed.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeFileSync,
  constants as FS,
} from 'node:fs';
import { dirname, join } from 'node:path';

function canon(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  const ks = Object.keys(v).sort();
  return '{' + ks.map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
}

function hmacHex(keyHex, msg) {
  return createHmac('sha256', Buffer.from(keyHex, 'hex')).update(msg).digest('hex');
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  if (!/^[0-9a-f]+$/i.test(a) || !/^[0-9a-f]+$/i.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function atomicWrite0600(filePath, content) {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, '.w-tmp-' + process.pid + '-' + randomBytes(6).toString('hex'));
  writeFileSync(tmp, content, { encoding: 'utf8', mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, filePath);
}

function readStrictFile(filePath) {
  let st;
  try {
    st = lstatSync(filePath);
  } catch {
    return { ok: false, missing: true, reason: 'missing file' };
  }
  if (st.isSymbolicLink()) return { ok: false, reason: 'symlink rejected' };
  if (!st.isFile()) return { ok: false, reason: 'not a regular file' };
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    return { ok: false, reason: 'file uid mismatch' };
  }
  if ((st.mode & 0o077) !== 0) {
    return { ok: false, reason: 'file permissions too open (expected 0600)' };
  }
  let fd;
  try {
    fd = openSync(filePath, FS.O_RDONLY | (FS.O_NOFOLLOW || 0));
    const fst = fstatSync(fd);
    if (fst.ino !== st.ino || fst.dev !== st.dev) {
      return { ok: false, reason: 'file replaced during read' };
    }
    return { ok: true, raw: readFileSync(fd, 'utf8') };
  } catch (err) {
    return { ok: false, reason: 'unreadable: ' + (err?.message || 'io error') };
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch {}
    }
  }
}

export function defaultWitnessKeyPath(witnessPath) {
  return witnessPath + '.key';
}

export function ensureWitnessKey(witnessPath, { witnessKeyHex = null, witnessKeyPath = null } = {}) {
  if (typeof witnessKeyHex === 'string' && /^[0-9a-f]{64}$/i.test(witnessKeyHex)) {
    return witnessKeyHex.toLowerCase();
  }
  const kp = witnessKeyPath || defaultWitnessKeyPath(witnessPath);
  if (existsSync(kp)) {
    const r = readStrictFile(kp);
    if (!r.ok) {
      const err = new Error('WITNESS_KEY_CORRUPT: ' + r.reason);
      err.code = 'WITNESS_KEY_CORRUPT';
      throw err;
    }
    const key = r.raw.trim();
    if (!/^[0-9a-f]{64}$/i.test(key)) {
      const err = new Error('WITNESS_KEY_CORRUPT: invalid witness key format');
      err.code = 'WITNESS_KEY_CORRUPT';
      throw err;
    }
    return key.toLowerCase();
  }
  const key = randomBytes(32).toString('hex');
  atomicWrite0600(kp, key + '\n');
  return key;
}

export function writeWitnessAnchor(witnessPath, payload, opts = {}) {
  if (!witnessPath || typeof witnessPath !== 'string') return null;
  const keyHex = ensureWitnessKey(witnessPath, opts);
  const body = { v: 1, ...payload, updated_at: new Date().toISOString() };
  const hmac = hmacHex(keyHex, 'ORIMUSU-WITNESS-v1\n' + canon(body));
  const record = { ...body, hmac };
  atomicWrite0600(witnessPath, JSON.stringify(record, null, 2) + '\n');
  return record;
}

export function readWitnessAnchor(witnessPath, opts = {}) {
  if (!witnessPath || typeof witnessPath !== 'string') {
    return { ok: true, missing: true, record: null };
  }
  if (!existsSync(witnessPath)) {
    return { ok: true, missing: true, record: null };
  }
  let keyHex;
  try {
    if (typeof opts.witnessKeyHex === 'string' && /^[0-9a-f]{64}$/i.test(opts.witnessKeyHex)) {
      keyHex = opts.witnessKeyHex.toLowerCase();
    } else {
      const kp = opts.witnessKeyPath || defaultWitnessKeyPath(witnessPath);
      const kr = readStrictFile(kp);
      if (!kr.ok) return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'witness key: ' + kr.reason };
      keyHex = kr.raw.trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(keyHex)) {
        return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'invalid witness key' };
      }
    }
  } catch (err) {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: err?.message || 'witness key error' };
  }

  const wr = readStrictFile(witnessPath);
  if (!wr.ok) {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: wr.reason };
  }
  let parsed;
  try {
    parsed = JSON.parse(wr.raw);
  } catch {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'malformed JSON' };
  }
  if (!parsed || typeof parsed !== 'object' || typeof parsed.hmac !== 'string') {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'missing hmac' };
  }
  const { hmac, ...body } = parsed;
  const expected = hmacHex(keyHex, 'ORIMUSU-WITNESS-v1\n' + canon(body));
  if (!safeEqualHex(hmac, expected)) {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'hmac mismatch' };
  }
  return { ok: true, missing: false, record: body };
}
