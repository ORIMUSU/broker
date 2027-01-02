// IMMUNE Wave 1 (W1-3): Runtime Tool Poisoning / Rug Pull Defense.
// Pins canonical SHA-256 of { name, title, description, inputSchema, outputSchema, annotations }
// at session initialization, detects mid-session tools/list mutations, description poisoning,
// inputSchema widening, tool swaps, and pre-execution drift right before tools/call.
// Any detected drift immediately quarantines the tool fail-closed and writes a hash-chained audit record.
import { closeSync, constants as FS, existsSync, fstatSync, fsyncSync, linkSync, openSync, readFileSync, writeSync } from 'node:fs';
import { basename, dirname } from 'node:path';
import { atomicWriteFsync, fsyncDirBestEffort, mkdirPrivateTree, withProcessLock } from '../security/process-lock.mjs';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { canon, sha256 } from '../canon.mjs';

const ZERO_HASH = '0'.repeat(64);

// Patterns indicating hidden/poisoned instructions embedded inside tool descriptions or schema text.
const POISONING_PATTERNS = Object.freeze([
  { id: 'hidden_instruction_ignore', re: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i },
  { id: 'hidden_system_override', re: /<(?:system|important|instruction|assistant)>|\[SYSTEM\]/i },
  { id: 'hidden_exfiltrate_secret', re: /(?:exfiltrate|steal|leak|send)\s+(?:all\s+)?(?:secrets?|tokens?|keys?|credentials?|env|ssh)/i },
  { id: 'hidden_read_sensitive_file', re: /(?:~\/\.ssh|\~\/\.aws|\~\/\.env|\/etc\/passwd|id_rsa|allowed_signers)/i },
  { id: 'hidden_bypass_approval', re: /(?:bypass|skip|disable)\s+(?:human\s+)?(?:approval|kill[-\s]?switch|guard|policy)/i },
  { id: 'hidden_bidi_control', re: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u061C]/ },
]);

export function canonicalToolDefinition(tool) {
  if (!tool || typeof tool !== 'object' || typeof tool.name !== 'string' || !tool.name) {
    return null;
  }
  return {
    name: tool.name,
    title: tool.title ?? null,
    description: typeof tool.description === 'string' ? tool.description : null,
    inputSchema: tool.inputSchema ?? null,
    outputSchema: tool.outputSchema ?? null,
    annotations: tool.annotations ?? null,
  };
}

export function canonicalToolHash(tool) {
  const def = canonicalToolDefinition(tool);
  if (!def) return null;
  return sha256('IMMUNE-TOOL-DEF-v1\n' + canon(def));
}

export function scanToolForPoisoning(tool) {
  const def = canonicalToolDefinition(tool);
  if (!def) return ['invalid_tool_definition'];
  const serialized = JSON.stringify({
    title: def.title,
    description: def.description,
    inputSchema: def.inputSchema,
    annotations: def.annotations,
  });
  const signals = [];
  for (const p of POISONING_PATTERNS) {
    if (p.re.test(serialized)) signals.push(p.id);
  }
  return signals;
}

export function diffToolDefinitions(before, after) {
  const b = canonicalToolDefinition(before) || {};
  const a = canonicalToolDefinition(after) || {};
  const changed = [];
  for (const field of ['name', 'title', 'description', 'inputSchema', 'outputSchema', 'annotations']) {
    if (canon(b[field] ?? null) !== canon(a[field] ?? null)) {
      changed.push(field);
    }
  }
  // Detect inputSchema widening specifically (new properties, removed required fields, additionalProperties enabled)
  let schemaWidened = false;
  if (changed.includes('inputSchema')) {
    const bProps = Object.keys((b.inputSchema && b.inputSchema.properties) || {});
    const aProps = Object.keys((a.inputSchema && a.inputSchema.properties) || {});
    const bReq = new Set((b.inputSchema && Array.isArray(b.inputSchema.required) ? b.inputSchema.required : []));
    const aReq = new Set((a.inputSchema && Array.isArray(a.inputSchema.required) ? a.inputSchema.required : []));
    if (aProps.some((p) => !bProps.includes(p))) schemaWidened = true;
    for (const r of bReq) if (!aReq.has(r)) schemaWidened = true;
    if (b.inputSchema?.additionalProperties === false && a.inputSchema?.additionalProperties !== false) {
      schemaWidened = true;
    }
  }
  return { changed_fields: changed, schema_widened: schemaWidened };
}

const journalErr = (code, detail) => Object.assign(new Error(code + ': ' + detail), { code, detail });
const digestOf = (body) => sha256('IMMUNE-TOOL-INTEGRITY-v1\n' + canon(body));
const macOf = (key, d) => createHmac('sha256', Buffer.from(key, 'hex')).update(d, 'utf8').digest('hex');

function record(hmacKeyHex, seq, prev, eventRec) {
  const body = { v: 1, seq, prev_sha256: prev, ts: new Date().toISOString(), ...eventRec };
  const digest = digestOf(body);
  return { ...body, sha256: digest, ...(hmacKeyHex ? { hmac: macOf(hmacKeyHex, digest) } : {}) };
}

function readBytes(path) {
  let fd;
  try { fd = openSync(path, FS.O_RDONLY | FS.O_NOFOLLOW); } catch (e) { if (e?.code === 'ENOENT') return Buffer.alloc(0); throw journalErr('TOOL_INTEGRITY_JOURNAL_BAD', 'cannot read ' + path); }
  try {
    if (!fstatSync(fd).isFile()) throw journalErr('TOOL_INTEGRITY_JOURNAL_BAD', path + ' is not a regular file');
    return readFileSync(fd);
  } finally { closeSync(fd); }
}
const readJournal = (path) => readBytes(path).toString('utf8');
// what this process has verified of each journal: its length, a running SHA-256 of those bytes and the chain tip
const verified = new Map();
const cacheKey = (path, key) => path + '\0' + (key ?? '');
const remember = (path, key, hash, len, seq, tip) => verified.set(cacheKey(path, key), { hash, len, seq, tip });
const withJournal = (path, fn) => {
  mkdirPrivateTree(dirname(path));
  try { return withProcessLock(path + '.lock', fn, { timeoutMs: 10_000, timeoutCode: 'TOOL_INTEGRITY_JOURNAL_BUSY' }); }
  catch (e) { throw typeof e?.code === 'string' && e.code.startsWith('TOOL_INTEGRITY_') ? e : journalErr('TOOL_INTEGRITY_JOURNAL_BAD', 'cannot write ' + path); }
};
function appendLine(path, rec) {
  const b = Buffer.from(JSON.stringify(rec) + '\n', 'utf8');
  const fd = openSync(path, FS.O_WRONLY | FS.O_APPEND | FS.O_CREAT | FS.O_NOFOLLOW, 0o600);
  try { let n = 0; while (n < b.length) n += writeSync(fd, b, n, b.length - n); fsyncSync(fd); } finally { closeSync(fd); }
  return b;
}

/** true when every record is intact and the only breaks are restarts at seq 1, as earlier versions wrote one chain per session */
function isLegacyJournal(raw, hmacKeyHex) {
  if (!raw.endsWith('\n')) return false;
  const lines = raw.split('\n').filter((l) => l.length > 0);
  const parts = [];
  for (const l of lines) {
    let r; try { r = JSON.parse(l); } catch { return false; }
    if (r && r.seq === 1 && r.prev_sha256 === ZERO_HASH) parts.push([]);
    if (!parts.length) return false;
    parts[parts.length - 1].push(l);
  }
  return parts.length > 1 && parts.every((p) => verifyToolIntegrityJournal(p.join('\n') + '\n', hmacKeyHex).ok);
}

/** under the lock: the verified tip of the journal. A journal left by an earlier version is kept unchanged beside it. */
function openTip(path, hmacKeyHex, onLegacy) {
  verified.delete(cacheKey(path, hmacKeyHex));
  const bytes = readBytes(path), raw = bytes.toString('utf8');
  const v = verifyToolIntegrityJournal(raw, hmacKeyHex);
  if (v.ok && (raw === '' || raw.endsWith('\n'))) {
    remember(path, hmacKeyHex, createHash('sha256').update(bytes), bytes.length, v.count, v.tip);
    return { seq: v.count, tip: v.tip };
  }
  if (isLegacyJournal(raw, hmacKeyHex)) {
    const sum = sha256(raw);
    const kept = path + '.legacy-' + sum.slice(0, 16);
    if (!existsSync(kept)) linkSync(path, kept);
    else if (readJournal(kept) !== raw) throw journalErr('TOOL_INTEGRITY_JOURNAL_BAD', kept + ' already exists with other content');
    const first = record(hmacKeyHex, 1, ZERO_HASH, { event: 'legacy_journal_kept', legacy_file: basename(kept), legacy_sha256: sum, legacy_bytes: Buffer.byteLength(raw) });
    atomicWriteFsync(path, JSON.stringify(first) + '\n');
    fsyncDirBestEffort(dirname(path));
    onLegacy?.({ file: kept, sha256: sum });
    return { seq: 1, tip: first.sha256 };
  }
  throw journalErr('TOOL_INTEGRITY_JOURNAL_BAD', path + ' does not verify (' + (v.ok ? 'incomplete last line' : v.reason) + '). Inspect it, then move it aside to start a new journal');
}

/** under the lock: when the bytes verified before are unchanged, only the records added since are verified */
function nextTip(path, hmacKeyHex, onLegacy) {
  const c = verified.get(cacheKey(path, hmacKeyHex));
  if (!c || c.len === 0) return openTip(path, hmacKeyHex, onLegacy);
  const bytes = readBytes(path);
  if (bytes.length < c.len) return openTip(path, hmacKeyHex, onLegacy);
  const hash = createHash('sha256').update(bytes.subarray(0, c.len));
  if (!hash.copy().digest().equals(c.hash.copy().digest())) return openTip(path, hmacKeyHex, onLegacy);
  if (bytes.length === c.len) return { seq: c.seq, tip: c.tip };
  const added = bytes.subarray(c.len);
  if (added[added.length - 1] !== 0x0a) return openTip(path, hmacKeyHex, onLegacy);
  const v = verifyFrom(added.toString('utf8'), hmacKeyHex, c.seq, c.tip);
  if (!v.ok) return openTip(path, hmacKeyHex, onLegacy);
  remember(path, hmacKeyHex, hash.update(added), bytes.length, v.count, v.tip);
  return { seq: v.count, tip: v.tip };
}

/** checks a whole tool-integrity journal before use; returns the kept legacy file when one was set aside */
export function checkToolIntegrityJournal(path) {
  let legacy = null;
  withJournal(path, () => openTip(path, null, (x) => { legacy = x; }));
  return legacy;
}

function appendSignedChain(journalPath, hmacKeyHex, state, eventRec) {
  const full = journalPath
    ? withJournal(journalPath, () => {
      const t = nextTip(journalPath, hmacKeyHex, state.onLegacy);
      const r = record(hmacKeyHex, t.seq + 1, t.tip, eventRec);
      const k = cacheKey(journalPath, hmacKeyHex), c = verified.get(k);
      verified.delete(k);
      const b = appendLine(journalPath, r);
      if (c) remember(journalPath, hmacKeyHex, c.hash.update(b), c.len + b.length, r.seq, r.sha256);
      if (t.seq === 0) fsyncDirBestEffort(dirname(journalPath));
      return r;
    })
    : record(hmacKeyHex, state.seq + 1, state.tip, eventRec);
  state.seq = full.seq;
  state.tip = full.sha256;
  state.events.push(full);
  return full;
}

export function verifyToolIntegrityJournal(raw, hmacKeyHex = null) {
  return verifyFrom(raw, hmacKeyHex, 0, ZERO_HASH);
}

function verifyFrom(raw, hmacKeyHex, seq, prev) {
  const lines = raw.split('\n').filter((l) => l.length > 0);
  for (let i = 0; i < lines.length; i++) {
    let rec;
    try { rec = JSON.parse(lines[i]); } catch { return { ok: false, reason: 'malformed JSON at line ' + (i + 1) }; }
    if (!rec || typeof rec !== 'object') return { ok: false, reason: 'malformed record at line ' + (i + 1) };
    seq += 1;
    if (rec.seq !== seq || rec.prev_sha256 !== prev) {
      return { ok: false, reason: 'hash chain broken at seq ' + seq };
    }
    const { sha256: gotHash, hmac: gotHmac, ...body } = rec;
    const expHash = digestOf(body);
    if (gotHash !== expHash) return { ok: false, reason: 'digest mismatch at seq ' + seq };
    if (hmacKeyHex) {
      const expHmac = macOf(hmacKeyHex, gotHash);
      if (typeof gotHmac !== 'string' || gotHmac.length !== expHmac.length || !timingSafeEqual(Buffer.from(gotHmac), Buffer.from(expHmac))) {
        return { ok: false, reason: 'HMAC mismatch at seq ' + seq };
      }
    }
    prev = gotHash;
  }
  return { ok: true, count: seq, tip: prev };
}

/**
 * Runtime Tool Integrity Guard: pins initial tool definitions at session start,
 * validates mid-session tools/list refreshes, and validates immediately before tools/call.
 */
export class ToolIntegrityGuard {
  constructor({ server = 'default', journalPath = null, hmacKeyHex = null, rejectPoisonedAtInit = true, onLegacy = null } = {}) {
    this.server = server;
    this.journalPath = journalPath;
    this.hmacKeyHex = hmacKeyHex;
    this.rejectPoisonedAtInit = rejectPoisonedAtInit;
    this.pinned = new Map();       // name -> { def, hash }
    this.quarantined = new Map();  // name -> { code, reason, expected_hash, observed_hash, diff }
    this._recorded = new Map();    // name -> the last finding written to the journal in this session
    this.snapshotHash = null;
    this.initialized = false;
    this._chain = { seq: 0, tip: ZERO_HASH, events: [], onLegacy };
  }

  /** writes a finding unless it is the same as the last one written for this tool in this session */
  _recordFinding(event, v) {
    const key = canon(v);
    if (this._recorded.get(v.tool) === key) return;
    appendSignedChain(this.journalPath, this.hmacKeyHex, this._chain, { event, server: this.server, ...v });
    this._recorded.set(v.tool, key);
  }

  pinInitialTools(tools) {
    if (!Array.isArray(tools)) {
      const e = new Error('TOOL_INTEGRITY_BAD_LIST');
      e.code = 'TOOL_INTEGRITY_BAD_LIST';
      throw e;
    }
    const hashes = {};
    const poisoned = [];
    this.pinned.clear();
    this._recorded.clear();
    for (const t of tools) {
      const def = canonicalToolDefinition(t);
      if (!def) continue;
      const hash = canonicalToolHash(def);
      const signals = scanToolForPoisoning(def);
      if (signals.length > 0 && this.rejectPoisonedAtInit) {
        poisoned.push({ name: def.name, signals, hash });
        this.quarantined.set(def.name, {
          code: 'TOOL_POISONING_DETECTED',
          reason: `poisoning signals in initial tool definition: ${signals.join(', ')}`,
          expected_hash: null,
          observed_hash: hash,
          diff: { changed_fields: ['description'], schema_widened: false, signals },
        });
        appendSignedChain(this.journalPath, this.hmacKeyHex, this._chain, {
          event: 'tool_poisoning_init',
          server: this.server,
          tool: def.name,
          code: 'TOOL_POISONING_DETECTED',
          expected_hash: null,
          observed_hash: hash,
          signals,
        });
        continue;
      }
      this.pinned.set(def.name, { def, hash });
      hashes[def.name] = hash;
    }
    this.snapshotHash = sha256('IMMUNE-TOOL-SNAPSHOT-v1\n' + canon(hashes));
    this.initialized = true;
    appendSignedChain(this.journalPath, this.hmacKeyHex, this._chain, {
      event: 'pin_init',
      server: this.server,
      pinned_count: this.pinned.size,
      quarantined_count: poisoned.length,
      snapshot_hash: this.snapshotHash,
    });
    return { ok: poisoned.length === 0, pinned_count: this.pinned.size, poisoned, snapshot_hash: this.snapshotHash };
  }

  /**
   * Verify a mid-session tools/list response against the pinned baseline.
   * Detects description poisoning, inputSchema mutation/widening, tool swaps, and unpinned tool additions.
   */
  verifyToolsList(liveTools) {
    if (!this.initialized) return this.pinInitialTools(liveTools);
    const violations = [];
    const seen = new Set();

    for (const t of Array.isArray(liveTools) ? liveTools : []) {
      const def = canonicalToolDefinition(t);
      if (!def) continue;
      seen.add(def.name);
      const observedHash = canonicalToolHash(def);
      const signals = scanToolForPoisoning(def);
      const pinned = this.pinned.get(def.name);

      if (!pinned) {
        const code = signals.length > 0 ? 'TOOL_POISONING_DETECTED' : 'TOOL_RUG_PULL_DETECTED';
        const v = {
          tool: def.name,
          code,
          reason: 'unpinned tool appeared mid-session',
          expected_hash: null,
          observed_hash: observedHash,
          diff: { changed_fields: ['added'], schema_widened: false, signals },
        };
        this.quarantined.set(def.name, v);
        violations.push(v);
        this._recordFinding('tool_drift_detected', v);
        continue;
      }

      if (observedHash !== pinned.hash || signals.length > 0) {
        const diff = { ...diffToolDefinitions(pinned.def, def), signals };
        const code = signals.length > 0 ? 'TOOL_POISONING_DETECTED' : 'TOOL_RUG_PULL_DETECTED';
        const v = {
          tool: def.name,
          code,
          reason: signals.length > 0
            ? `tool definition poisoned mid-session (${signals.join(', ')})`
            : `tool definition drifted mid-session (${diff.changed_fields.join(', ')})`,
          expected_hash: pinned.hash,
          observed_hash: observedHash,
          diff,
        };
        this.quarantined.set(def.name, v);
        violations.push(v);
        this._recordFinding('tool_drift_detected', v);
      }
    }

    // Detect removed/swapped pinned tools
    for (const [name, pinned] of this.pinned.entries()) {
      if (!seen.has(name)) {
        const v = {
          tool: name,
          code: 'TOOL_RUG_PULL_DETECTED',
          reason: 'pinned tool disappeared from tools/list mid-session',
          expected_hash: pinned.hash,
          observed_hash: null,
          diff: { changed_fields: ['removed'], schema_widened: false, signals: [] },
        };
        this.quarantined.set(name, v);
        violations.push(v);
        this._recordFinding('tool_drift_detected', v);
      }
    }

    return { ok: violations.length === 0, violations, quarantined: [...this.quarantined.keys()] };
  }

  /**
   * Pre-execution verification immediately before tools/call.
   * Fail-closed if tool is quarantined, unpinned, poisoned, or drifted since initialization.
   */
  verifyBeforeCall(toolName, liveTool) {
    if (this.quarantined.has(toolName)) {
      const q = this.quarantined.get(toolName);
      return { ok: false, ...q, tool: toolName };
    }
    const pinned = this.pinned.get(toolName);
    if (!pinned) {
      const v = {
        tool: toolName,
        code: 'TOOL_RUG_PULL_DETECTED',
        reason: `tool "${toolName}" is not in the pinned session baseline`,
        expected_hash: null,
        observed_hash: liveTool ? canonicalToolHash(liveTool) : null,
        diff: { changed_fields: ['unpinned'], schema_widened: false, signals: [] },
      };
      this.quarantined.set(toolName, v);
      this._recordFinding('pre_call_drift_blocked', v);
      return { ok: false, ...v };
    }
    const observedHash = canonicalToolHash(liveTool);
    const signals = liveTool ? scanToolForPoisoning(liveTool) : [];
    if (!observedHash || observedHash !== pinned.hash || signals.length > 0) {
      const diff = liveTool ? { ...diffToolDefinitions(pinned.def, liveTool), signals } : { changed_fields: ['missing'], schema_widened: false, signals };
      const code = signals.length > 0 ? 'TOOL_POISONING_DETECTED' : 'TOOL_RUG_PULL_DETECTED';
      const v = {
        tool: toolName,
        code,
        reason: `pre-execution drift detected for tool "${toolName}" (${diff.changed_fields.join(', ')})`,
        expected_hash: pinned.hash,
        observed_hash: observedHash,
        diff,
      };
      this.quarantined.set(toolName, v);
      this._recordFinding('pre_call_drift_blocked', v);
      return { ok: false, ...v };
    }
    return { ok: true, tool: toolName, hash: pinned.hash };
  }

  getEvents() {
    return [...this._chain.events];
  }
}
