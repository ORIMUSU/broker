// Redacted, owner-signed evidence bundle of a workspace's journals. Every journal is chain-checked before it is exported.
// The bundle holds a redacted copy of each row, so a reader checks the owner's signature and file hashes, not the journals' own chains.
import { randomBytes } from 'node:crypto';
import { chmodSync, closeSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readdirSync, readSync, realpathSync, renameSync, rmSync, writeSync, constants as FS } from 'node:fs';
import { basename, dirname, join, relative, resolve, isAbsolute, sep } from 'node:path';
import { canon, sha256 } from '../canon.mjs';
import { checkJournalChain, checkJournalAnchor } from '../actuate-record-verify.mjs';
import { canonLine } from '../actuator-journal.mjs';
import { DLP_JOURNAL } from '../actuate.mjs';
import { WEBHOOK_JOURNAL_FILE } from '../webhook-broker.mjs';
import { chainCheck, sshSign, sshVerify } from '../mcp/gate-core.mjs';
import { verifyGateHmacJournal } from '../mcp/gate-hmac-journal.mjs';
import { gateDlpWitness, loadGateConfig, gateIfcSettings } from '../mcp/generic-gate.mjs';
import { readLedger } from '../mcp/memory-ops.mjs';
import { loadConfigForStartup } from '../mcp/config.mjs';
import { evidencePathOf } from '../mcp/guard-wiring.mjs';
import { checkBlockStoreBytes } from '../mcp/block-store-core.mjs';
import { checkNonceStoreBytes } from '../mcp/nonce-store-core.mjs';
import { checkReceiverJournal } from '../mcp/approval-receiver.mjs';
import { EVIDENCE_FILE_MAX, verifyEvidenceFile } from '../evidence.mjs';
import { inspectOutboundDlp, luhnValid, verifyDlpAuditIntegrity } from './dlp.mjs';
import { parseBrokerSafety } from './broker-safety-config.mjs';
import { killSwitchPaths, verifyKillSwitchIntegrity } from './kill-switch.mjs';
import { killSwitchStore, sharedKillSwitch } from './kill-switch-wiring.mjs';
import { pubLine, signingKey, withCheckedJournals } from './workspace-backup.mjs';

export const EVIDENCE_FORMAT = 'orimusu-broker-evidence-bundle-v2';
export const EVIDENCE_NS = 'orimusu-broker-evidence-bundle-v2';
const PRINCIPAL = 'evidence@orimusu';
const MANIFEST = 'evidence-manifest.json';
const MAX = 512 * 1024 * 1024;
const ZERO = '0'.repeat(64);
const REDACTED = '[REDACTED]';
const fail = (code, detail) => Object.assign(Error(code + (detail ? ': ' + detail : '')), { code, detail });
const obj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const present = (p) => { try { lstatSync(p); return true; } catch (e) { if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return false; throw e; } };

const JOURNALS = Object.freeze(['broker', 'webhook', 'broker_dlp', 'broker_kill_switch', 'kill_switch', 'kill_switch_default',
  'gate', 'gate_policy', 'gate_memory', 'gate_dlp', 'gate_monitor', 'shell_blocks', 'shell_clear_nonces', 'shell_approvals', 'shell_guard']);
const fileOf = (name) => name + '.jsonl';
const CHAIN = new Set(['mac', 'prev', 'hash', 'hmac', 'h', 'chain', 'segment_link']);

const SENSITIVE_KEY_RE =
  /(^|[_-])(nonce|nonces|signature|signatures|sig|statement|proof|credentials?|authorization|auth[_-]?header|password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|private[_-]?key[_-]?pem|access[_-]?key|client[_-]?secret|key[_-]?hex|cookie|credential|credentials|session[_-]?id|webhook[_-]?secret)($|[_-])/i;

function isSensitiveKey(key) {
  if (typeof key !== 'string' || !key) return false;
  const normalized = key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2');
  return SENSITIVE_KEY_RE.test(normalized);
}

const SECRET_VALUE_PATTERNS = Object.freeze([
  { name: 'pem_private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: 'pem_private_header', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: 'bearer_or_basic_auth', re: /\b(Bearer|Basic)\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{8,}/gi },
  { name: 'stripe_secret_key', re: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}\b/g },
  { name: 'github_classic_token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}\b/g },
  { name: 'github_fine_grained_pat', re: /\bgithub_pat_[A-Za-z0-9_]{10,}\b/g },
  { name: 'slack_token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: 'aws_access_key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'jwt_token', re: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g },
  {
    name: 'inline_secret_assignment',
    re: /\b(?:authorization|password|passwd|secret|token|api_key|apikey)\s*[:=]\s*(?!\[REDACTED\])['"]?[A-Za-z0-9._~+/=-]{8,}['"]?/gi,
  },
]);

const KEEP_KEYS = new Set(['proof_k', 'statement_k', 'sig_k', 'secret_scan', 'check_secrets', 'dlp_finding_count', 'injection_signals']);
function redactKey(k) {
  if (KEEP_KEYS.has(k)) return false;
  const n = k.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  return isSensitiveKey(k) || /(^|[_-])(token|secret|password|passwd|credential|apikey|api_key|private_key|cookie|bearer|passphrase|otp)s?$/.test(n) || n === 'key_material' || n === 'idempotency_key';
}
export function redactSecretString(s) {
  let out = s;
  for (const { re } of SECRET_VALUE_PATTERNS) out = out.replace(new RegExp(re.source, re.flags), REDACTED);
  return out.replace(/-----BEGIN SSH SIGNATURE-----[\s\S]*?(?:-----END SSH SIGNATURE-----|$)/g, REDACTED);
}
const DLP = { mode: 'sanitize', check_secrets: true, check_pii: true };
/** known nonce values, to mask where another field repeats one */
function masker(values) {
  const words = new Set(values), other = [...values].filter((v) => !/^[0-9a-f]+$/.test(v));
  return (s) => {
    let out = s.replace(/[0-9a-f]{12,}/g, (w) => words.has(w) ? REDACTED : w);
    if (words.has(out)) out = REDACTED;
    for (const w of other) if (out.includes(w)) out = out.split(w).join(REDACTED);
    return out;
  };
}
function cleanString(s, mask) { return mask(redactSecretString(s)); }
function noncesOf(v, into, depth = 0) {
  if (!v || typeof v !== 'object' || depth > 64) return;
  if (Array.isArray(v)) { for (const x of v) noncesOf(x, into, depth + 1); return; }
  for (const [k, x] of Object.entries(v)) {
    if (/nonce/i.test(k) && !/_(h|k|sha256|hash)$/.test(k) && typeof x === 'string' && x.length >= 12) into.add(x);
    else noncesOf(x, into, depth + 1);
  }
}
// M-S3R5-01: only digest fields can be exempt from PII redaction, and only when the value has the exact digest form.
// ID and time fields get normal PII redaction, so a card number in any field is redacted.
const DIGEST_FIELD = /^(?:sha(1|256|384|512)?|md5|digest|hash|fingerprint|[a-z0-9_]+_(sha(?:1|256|384|512)?|md5|digest|hash|fingerprint))$/;
const DIGEST_HEX_LENGTH = { sha1: 40, sha256: 64, sha384: 96, sha512: 128, md5: 32 };
const ANY_DIGEST_LENGTHS = new Set([32, 40, 64, 96, 128]);
/** a digest field whose whole value is a digest of the expected length; secrets are still redacted */
function structuralEvidenceValue(key, value) {
  const k = key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/-/g, '_').toLowerCase();
  const m = DIGEST_FIELD.exec(k);
  if (!m) return false;
  const v = /^(?:(sha1|sha256|sha384|sha512|md5|hmac-sha256):)?([0-9a-fA-F]+)$/.exec(value);
  if (!v) return false;
  let named = '';
  if (m[1]) named = 'sha' + m[1];
  else if (m[2]) named = m[2];
  else if (k === 'md5' || k.endsWith('_md5')) named = 'md5';
  const prefix = v[1] === 'hmac-sha256' ? 'sha256' : v[1];
  if (prefix && named && prefix !== named) return false;
  const hex = v[2].length;
  if (named) return hex === DIGEST_HEX_LENGTH[named];
  if (prefix) return hex === DIGEST_HEX_LENGTH[prefix];
  return ANY_DIGEST_LENGTHS.has(hex);
}
/** one row as the bundle keeps it */
export function redactRow(row, mask = (s) => s, stats = { redacted: 0 }) {
  const walk = (v, depth, free) => {
    if (depth > 64) return '[TRUNCATED]';
    if (typeof v === 'string') { const o = cleanString(v, mask); if (o !== v) stats.redacted++; return o; }
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1, free));
    if (!obj(v)) return v;
    const out = {};
    for (const [k, x] of Object.entries(v)) {
      const nk = cleanString(k, mask);
      if (nk === '__proto__') continue;
      const inArgs = free || k === 'args_summary' || k === 'args';
      if (x !== null && (redactKey(k) || (free && ARG_KEY.test(k)))) { out[nk] = REDACTED; stats.redacted++; }
      else out[nk] = walk(x, depth + 1, inArgs);
    }
    return out;
  };
  const top = Object.fromEntries(Object.entries(row).filter(([k]) => !CHAIN.has(k)));
  const r = walk(top, 0, false);
  const d = inspectOutboundDlp(r, DLP, {}, { preservePii: structuralEvidenceValue });
  if (!d.findings.length) return r;
  if (d.sanitized === null || d.sanitized === undefined || d.findings.some((f) => f.category === 'dlp_node_limit_exceeded' || f.category === 'dlp_scan_error')) throw fail('EVIDENCE_REDACTION_FAILED', 'a journal row could not be scanned');
  stats.redacted += d.findings.length;
  return d.sanitized;
}
const ARG_KEY = /(?:token|secret|password|passwd|api[_-]?key|auth|bearer|private[_-]?key|webhook|credential|cookie|session|nonce|pin)$/i;

function leaked(v, depth = 0) {
  if (depth > 70) return true;
  if (typeof v === 'string') return redactSecretString(v) !== v;
  if (Array.isArray(v)) return v.some((x) => leaked(x, depth + 1));
  if (!obj(v)) return false;
  return Object.entries(v).some(([k, x]) => redactSecretString(k) !== k || (redactKey(k) ? x !== null && x !== REDACTED : leaked(x, depth + 1)));
}

// Same rule as the DLP credit_card detector: 13 to 19 digits, optionally separated by spaces or hyphens, with a card prefix and a valid Luhn checksum.
const CARD_RE = /(?<![0-9A-Za-z])(?:\d[ -]?){13,19}(?![0-9A-Za-z])/g;
function cardInText(text) {
  for (const m of String(text).matchAll(CARD_RE)) {
    const trimmed = m[0].trim();
    if (/^\d{4}-\d{2}-\d{2}/.test(trimmed)) continue;
    const digits = trimmed.replace(/[^0-9]/g, '');
    if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) return true;
  }
  return false;
}
/** a card number left anywhere in an exported value, including JSON numbers, which redaction does not scan */
function cardLeft(v, depth = 0) {
  if (depth > 70) return true;
  if (typeof v === 'string') return cardInText(v);
  if (typeof v === 'number') return Number.isFinite(v) && cardInText(String(v));
  if (typeof v === 'bigint') return cardInText(String(v));
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) return cardInText(Buffer.from(v).toString('utf8'));
  if (Array.isArray(v)) return v.some((x) => cardLeft(x, depth + 1));
  if (!obj(v)) return false;
  return Object.entries(v).some(([k, x]) => cardInText(k) || cardLeft(x, depth + 1));
}

function bytesOf(p, max = MAX) {
  const s = lstatSync(p);
  if (!s.isFile()) throw fail('EVIDENCE_UNSAFE_PATH', p + ' is not a regular file');
  const fd = openSync(p, FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.ino !== s.ino || st.dev !== s.dev || st.size > max) throw fail('EVIDENCE_UNSAFE_PATH', p);
    const b = Buffer.alloc(st.size); let n = 0;
    while (n < st.size) { const k = readSync(fd, b, n, st.size - n, n); if (!k) break; n += k; }
    if (n !== st.size) throw fail('EVIDENCE_JOURNAL_BAD', p + ' changed while it was read');
    return b;
  } finally { closeSync(fd); }
}
function jsonl(b, p) { try { return b.toString('utf8').split('\n').filter(Boolean).map((l) => { const o = JSON.parse(l); if (!obj(o)) throw 0; return o; }); } catch { throw fail('EVIDENCE_JOURNAL_BAD', p); } }
/** every component of p below ws (the whole path for a journal kept elsewhere) is free of symlinks */
function noLinks(ws, p) {
  const inside = p.startsWith(ws + sep);
  let cur = inside ? ws : sep;
  for (const part of (inside ? relative(ws, p) : p.slice(1)).split(sep)) { cur = join(cur, part); if (lstatSync(cur).isSymbolicLink()) throw fail('EVIDENCE_UNSAFE_PATH', cur + ' is a symlink'); }
}
const labelOf = (ws, p) => p.startsWith(ws + sep) ? relative(ws, p).split(sep).join('/') : 'outside workspace: ' + basename(p);
const configBad = (e) => { throw fail('EVIDENCE_CONFIG_BAD', (e?.code ?? 'config') + (e?.detail ? ': ' + e.detail : '')); };

function shellConfig(ws, only) {
  const live = join(ws, 'mcp', 'guard-mcp.json');
  // a restore renames the shell config; its journals stay where that config put them
  const mc = present(live) ? live : live + '.retired';
  if (!present(mc)) return null;
  noLinks(ws, mc);
  const r = loadConfigForStartup(mc);
  if (r.ok) return r.config;
  if (only && !only.some((n) => n.startsWith('shell_'))) return null;
  throw fail('EVIDENCE_CONFIG_BAD', mc + ' does not load (' + r.code + '); use --only to export the other journals');
}

function collect({ ws, bs, gs }, only) {
  const out = [];
  const take = (name, p, rows, head) => { if (rows.length) out.push({ name, rel: labelOf(ws, p), rows, head }); };
  const bad = (p, why) => fail('EVIDENCE_JOURNAL_BAD', p + (why ? ' ' + why : ''));
  const bytes = (p, max) => { if (!present(p)) return null; noLinks(ws, p); return bytesOf(p, max); };
  const chained = (name, p, check = chainCheck) => {
    const b = bytes(p); if (!b) return null;
    const c = check(b.toString('utf8'));
    if (!c.ok) throw bad(p, 'at seq ' + c.bad_seq);
    const rows = c.rows;
    const head = { seq: rows.length, chain: rows.at(-1)?.hash ?? ZERO };
    take(name, p, rows, head);
    return head;
  };
  const dlp = (name, p, witnessPath) => {
    const head = chained(name, p);
    if (!witnessPath) return;
    const c = verifyDlpAuditIntegrity(p, { witnessPath });
    if (!c.ok) throw bad(p, c.code);
    if (head && c.tip_hash !== head.chain) throw bad(p, 'changed while it was read');
  };
  if (bs) {
    const d = dirname(bs.jf);
    const b = bytes(bs.jf);
    if (b) {
      const ch = checkJournalChain(b.toString('utf8'), bs.hmac);
      if (!ch.ok && ch.code !== 'JOURNAL_EMPTY') throw bad(bs.jf, ch.code);
      if (ch.ok) {
        const an = checkJournalAnchor(ch, bytesOf(bs.af, 4096).toString('utf8'), bs.hmac);
        if (!an.ok) throw bad(bs.jf, an.code);
        take('broker', bs.jf, ch.rows, { seq: ch.macs.length, chain: ch.macs.at(-1) });
      }
    }
    const wp = join(d, WEBHOOK_JOURNAL_FILE), w = bytes(wp);
    if (w) {
      const rows = jsonl(w, wp); let prev = ZERO, seq = 0;
      for (const { mac, ...rest } of rows) { if (rest.prev !== prev || rest.seq !== ++seq || bs.hmac(prev + '\u0000' + canonLine(rest), 'wjournal') !== mac) throw bad(wp); prev = mac; }
      take('webhook', wp, rows, { seq, chain: prev });
    }
    let safety; try { safety = parseBrokerSafety(bs.cfg); } catch (e) { configBad(e); }
    dlp('broker_dlp', join(d, DLP_JOURNAL), safety.dlp?.witness_path ?? null);
  }

  const ks = sharedKillSwitch(ws);
  const own = join(ws, 'broker', 'kill-switch');
  for (const dir of [ks.primary, ...ks.others]) {
    const s = killSwitchStore(ks, dir);
    const v = verifyKillSwitchIntegrity(s.dir, { witnessPath: s.witnessPath, requireInitialized: s.required });
    const p = killSwitchPaths(s.dir).journal;
    if (!v.ok) throw bad(p, v.code);
    if (!v.initialized) continue;
    const name = s.dir === own ? 'broker_kill_switch' : s.dir === ks.primary || ks.primary === own ? 'kill_switch' : 'kill_switch_default';
    take(name, p, v.records.map(({ sha256: _, prev_sha256: __, ...r }) => r), { seq: v.journalSeq, chain: v.journalTip });
  }

  if (gs) {
    const P = gs.P;
    if (gs.head) {
      noLinks(ws, P.g);
      const v = verifyGateHmacJournal(P.hmacJournal, gs.keyPath, { pinned: gs.head });
      if (!v.ok) throw bad(P.hmacJournal, 'at seq ' + v.bad_seq);
      take('gate', P.hmacJournal, v.rows, { seq: v.head.seq, chain: v.head.mac });
    }
    chained('gate_policy', P.policyJournal);
    chained('gate_memory', P.memoryLedger, readLedger);
    if (present(P.config) || present(P.dlpAudit)) {
      let cfg, settings; try { cfg = loadGateConfig(ws); settings = gateIfcSettings(ws, cfg).settings; } catch (e) { configBad(e); }
      dlp('gate_dlp', P.dlpAudit, gateDlpWitness(settings));
    }
    chained('gate_monitor', P.runtimeMonitor);
  }

  const sc = shellConfig(ws, only);
  if (sc) {
    for (const [name, p, check] of [['shell_blocks', sc.block_store.path, checkBlockStoreBytes], ['shell_clear_nonces', sc.nonce_store.path, checkNonceStoreBytes]]) {
      const b = bytes(p); if (!b) continue;
      const c = check(b);
      if (!c.ok) throw bad(p, c.code);
      const rows = jsonl(b, p);
      take(name, p, rows, { seq: rows.length, chain: c.last_h });
    }
    const ap = sc.approval_receiver?.journal_path, ab = ap ? bytes(ap) : null;
    if (ab) {
      const c = checkReceiverJournal(ab.toString('utf8'));
      if (!c.ok) throw bad(ap);
      take('shell_approvals', ap, c.rows, { seq: c.rows.length, chain: c.rows.at(-1)?.chain ?? ZERO });
    }
    const ep = evidencePathOf(sc), eb = ep ? bytes(ep, EVIDENCE_FILE_MAX) : null;
    if (eb) {
      let c; try { c = verifyEvidenceFile(eb); } catch (e) { throw bad(ep, e.code); }
      const rows = jsonl(eb, ep).map((l) => { const { hash, prev, seq, ...r } = l.row; return { at: l.at, guard_row: seq, ...r }; });
      take('shell_guard', ep, rows, { seq: c.seq, chain: c.head ?? ZERO });
    }
  }
  return out;
}

function writeNew(p, b) {
  const fd = openSync(p, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
  try { let n = 0; while (n < b.length) n += writeSync(fd, b, n, b.length - n); fsyncSync(fd); } finally { closeSync(fd); }
  chmodSync(p, 0o600);
}
function mkdirPrivate(p) { mkdirSync(p, { mode: 0o700 }); chmodSync(p, 0o700); }
function syncDir(d) { const fd = openSync(d, FS.O_RDONLY | FS.O_DIRECTORY); try { fsyncSync(fd); } finally { closeSync(fd); } }
const tag = () => randomBytes(6).toString('hex');

export async function exportEvidenceBundle({ dir, out, key = null, only = null }) {
  if (only && (!only.length || only.some((n) => !JOURNALS.includes(n)))) throw fail('EVIDENCE_JOURNAL_UNKNOWN', 'choose from ' + JOURNALS.join(', '));
  if (present(resolve(out))) throw fail('EVIDENCE_EXISTS', resolve(out));
  return withCheckedJournals(dir, (j) => {
    const target = join(realpathSync(dirname(resolve(out))), basename(resolve(out)));
    if (target === j.ws || target.startsWith(j.ws + sep)) throw fail('EVIDENCE_UNSAFE_PATH', 'write the bundle outside the workspace');
    const k = signingKey(j.ws, key);
    const all = collect(j, only);
    const hidden = new Set(); for (const x of all) for (const r of x.rows) noncesOf(r, hidden);
    const mask = masker(hidden);
    const picked = only ? all.filter((x) => only.includes(x.name)) : all;
    if (!picked.length) throw fail('EVIDENCE_EMPTY', 'there is no journal row to export');
    const stage = join(dirname(target), '.' + basename(target) + '.partial-' + tag());
    mkdirPrivate(stage);
    try {
      const files = []; let redacted = 0;
      for (const x of picked) {
        const stats = { redacted: 0 };
        const body = Buffer.from(x.rows.map((r) => { const o = redactRow(r, mask, stats); if (leaked(o)) throw fail('EVIDENCE_REDACTION_FAILED', x.rel); if (cardLeft(o)) throw fail('EVIDENCE_CARD_LEAK', 'a card number remained in ' + x.rel); const line = canon(o) + '\n'; if (cardInText(line)) throw fail('EVIDENCE_CARD_LEAK', 'a card number remained in ' + x.rel); return line; }).join(''));
        writeNew(join(stage, fileOf(x.name)), body);
        redacted += stats.redacted;
        files.push({ journal: x.name, source: x.rel, path: fileOf(x.name), rows: x.rows.length, head: x.head, redacted: stats.redacted, size: body.length, sha256: sha256(body) });
      }
      const m = { format: EVIDENCE_FORMAT, created_at: new Date().toISOString(), redaction: 'secrets-nonces-personal-data', files };
      const mb = Buffer.from(JSON.stringify(m, null, 2) + '\n');
      if (cardInText(mb.toString('utf8'))) throw fail('EVIDENCE_CARD_LEAK', 'a card number remained in ' + MANIFEST);
      writeNew(join(stage, MANIFEST), mb);
      writeNew(join(stage, MANIFEST + '.sig'), Buffer.from(sshSign(k, EVIDENCE_NS, mb)));
      syncDir(stage);
      if (present(target)) throw fail('EVIDENCE_EXISTS', target);
      renameSync(stage, target); syncDir(dirname(target));
      return { ok: true, bundle: target, journals: files.map((f) => ({ journal: f.journal, rows: f.rows, redacted: f.redacted })), redacted };
    } catch (e) { rmSync(stage, { recursive: true, force: true }); throw e; }
  });
}

export function verifyEvidenceBundle({ from, pubkey }) {
  const src = resolve(from);
  if (!lstatSync(src).isDirectory()) throw fail('EVIDENCE_UNSAFE_PATH', src + ' is not a directory');
  const mb = bytesOf(join(src, MANIFEST), 4 << 20), sigText = bytesOf(join(src, MANIFEST + '.sig'), 8192).toString('utf8');
  const signersBytes = pubLine(resolve(pubkey), PRINCIPAL, EVIDENCE_NS);
  const scratch = join(realpathSync(dirname(src)), '.evidence-check-' + tag());
  let good;
  try { good = sshVerify({ signersBytes, principal: PRINCIPAL, ns: EVIDENCE_NS, bytes: mb, sigText, scratchDir: scratch }); } finally { rmSync(scratch, { recursive: true, force: true }); }
  if (!good) throw fail('EVIDENCE_SIGNATURE_BAD', 'the bundle was not signed by the key of ' + pubkey);
  let m; try { m = JSON.parse(mb.toString('utf8')); } catch { throw fail('EVIDENCE_BUNDLE_BAD', 'manifest'); }
  if (!obj(m) || m.format !== EVIDENCE_FORMAT || !Array.isArray(m.files) || !m.files.length) throw fail('EVIDENCE_BUNDLE_BAD', 'manifest');
  const want = new Set([MANIFEST, MANIFEST + '.sig']);
  for (const f of m.files) {
    if (!obj(f) || typeof f.journal !== 'string' || !JOURNALS.includes(f.journal) || typeof f.source !== 'string' || !f.source || isAbsolute(f.source) || f.path !== fileOf(f.journal) || want.has(f.path)) throw fail('EVIDENCE_BUNDLE_BAD', 'manifest');
    want.add(f.path);
    const p = join(src, f.path);
    if (!present(p)) throw fail('EVIDENCE_TAMPERED', f.path + ' is missing');
    const b = bytesOf(p);
    if (b.length !== f.size || sha256(b) !== f.sha256) throw fail('EVIDENCE_TAMPERED', f.path);
    const rows = jsonl(b, f.path);
    if (rows.length !== f.rows) throw fail('EVIDENCE_BUNDLE_BAD', f.path);
    if (rows.some((r) => leaked(r))) throw fail('EVIDENCE_SECRET_LEAK', f.path);
  }
  for (const n of readdirSync(src)) if (!want.has(n)) throw fail('EVIDENCE_TAMPERED', n + ' does not belong to the bundle');
  return { ok: true, created_at: m.created_at, journals: m.files.map((f) => ({ journal: f.journal, rows: f.rows, redacted: f.redacted, head: f.head })) };
}
