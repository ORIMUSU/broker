// Tamper-evident HMAC-SHA256 journal for the generic MCP gate (Phase 5A).
// Chained JSONL (0600, O_NOFOLLOW, O_APPEND) recording rule decisions, canonical argument digests,
// secret-free summaries, grant usage, card IDs, and execution outcomes.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, openSync, writeSync, closeSync, readFileSync, constants as FS } from 'node:fs';
import { canon, checkGatePath, readGateFile } from './gate-core.mjs';

export const GATE_HMAC_DOMAIN = 'immune-guard-mcp-gate-journal-v1';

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

/** Ensure owner-only 0600 HMAC key exists at P.hmacKey and return its Buffer. */
export function ensureGateHmacKey(P) {
  if (!existsSync(P.hmacKey)) {
    const keyHex = randomBytes(32).toString('hex') + '\n';
    try {
      const fd = openSync(P.hmacKey, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
      try {
        writeSync(fd, Buffer.from(keyHex, 'utf8'));
      } finally {
        closeSync(fd);
      }
    } catch (e) {
      if (!e || e.code !== 'EEXIST') throw e;
    }
  }
  const raw = readGateFile(P.hmacKey, { max: 256, priv: true }).toString('utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(raw)) throw Object.assign(Error('MCP_HMAC_KEY_BAD'), { code: 'MCP_HMAC_KEY_BAD' });
  return Buffer.from(raw, 'hex');
}

function computeMac(keyBuf, prev, body) {
  return createHmac('sha256', keyBuf)
    .update(GATE_HMAC_DOMAIN + '\u0000' + prev + '\u0000' + canon(body))
    .digest('hex');
}

/** Append one HMAC-chained entry to P.hmacJournal. Returns { seq, mac }. */
export function appendGateHmacJournal(P, rec) {
  const keyBuf = ensureGateHmacKey(P);
  let prev = '0'.repeat(64);
  let seq = 0;
  if (existsSync(P.hmacJournal)) {
    checkGatePath(P.hmacJournal, { kind: 'file', priv: true });
    const text = readFileSync(P.hmacJournal, 'utf8');
    const lines = text.split('\n').filter(Boolean);
    if (lines.length) {
      const last = JSON.parse(lines[lines.length - 1]);
      if (!last || typeof last.mac !== 'string' || !/^[0-9a-f]{64}$/.test(last.mac) || !Number.isInteger(last.seq)) {
        throw Object.assign(Error('MCP_HMAC_JOURNAL_CORRUPT'), { code: 'MCP_HMAC_JOURNAL_CORRUPT' });
      }
      prev = last.mac;
      seq = last.seq;
    }
  }
  const body = { seq: seq + 1, prev, at: new Date().toISOString(), ...rec };
  const mac = computeMac(keyBuf, prev, body);
  const fd = openSync(P.hmacJournal, FS.O_WRONLY | FS.O_APPEND | FS.O_CREAT | FS.O_NOFOLLOW, 0o600);
  try {
    const b = Buffer.from(JSON.stringify({ ...body, mac }) + '\n', 'utf8');
    let n = 0;
    while (n < b.length) n += writeSync(fd, b, n, b.length - n);
  } finally {
    closeSync(fd);
  }
  return { seq: body.seq, mac };
}

/** Verify every entry and HMAC chain link in a gate HMAC journal. */
export function verifyGateHmacJournal(journalFile, keyFile) {
  const rawKey = readGateFile(keyFile, { max: 256, priv: true }).toString('utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(rawKey)) return { ok: false, count: 0, bad_seq: 0, rows: [] };
  const keyBuf = Buffer.from(rawKey, 'hex');
  if (!existsSync(journalFile)) return { ok: true, count: 0, bad_seq: null, rows: [] };
  const text = readGateFile(journalFile, { max: 16 * 1024 * 1024, priv: true }).toString('utf8');
  const rows = [];
  let prev = '0'.repeat(64);
  let seq = 0;
  for (const line of text.split('\n').filter(Boolean)) {
    let row;
    try { row = JSON.parse(line); } catch { return { ok: false, count: rows.length, bad_seq: seq + 1, rows }; }
    const { mac, ...body } = row;
    if (body.seq !== seq + 1 || body.prev !== prev || typeof mac !== 'string' || !/^[0-9a-f]{64}$/.test(mac)) {
      return { ok: false, count: rows.length, bad_seq: seq + 1, rows };
    }
    const want = computeMac(keyBuf, prev, body);
    if (!timingSafeEqual(Buffer.from(mac, 'hex'), Buffer.from(want, 'hex'))) {
      return { ok: false, count: rows.length, bad_seq: seq + 1, rows };
    }
    rows.push(row);
    prev = mac;
    seq = body.seq;
  }
  return { ok: true, count: rows.length, bad_seq: null, rows };
}
