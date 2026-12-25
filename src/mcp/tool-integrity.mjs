// IMMUNE Wave 1 (W1-3): Runtime Tool Poisoning / Rug Pull Defense.
// Pins canonical SHA-256 of { name, title, description, inputSchema, outputSchema, annotations }
// at session initialization, detects mid-session tools/list mutations, description poisoning,
// inputSchema widening, tool swaps, and pre-execution drift right before tools/call.
// Any detected drift immediately quarantines the tool fail-closed and writes a hash-chained audit record.
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { createHmac, timingSafeEqual } from 'node:crypto';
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

function appendSignedChain(journalPath, hmacKeyHex, state, eventRec) {
  const seq = state.seq + 1;
  const body = {
    v: 1,
    seq,
    prev_sha256: state.tip,
    ts: new Date().toISOString(),
    ...eventRec,
  };
  const digest = sha256('IMMUNE-TOOL-INTEGRITY-v1\n' + canon(body));
  const hmac = hmacKeyHex
    ? createHmac('sha256', Buffer.from(hmacKeyHex, 'hex')).update(digest, 'utf8').digest('hex')
    : null;
  const full = { ...body, sha256: digest, ...(hmac ? { hmac } : {}) };
  state.seq = seq;
  state.tip = digest;
  state.events.push(full);
  if (journalPath) {
    mkdirSync(dirname(journalPath), { recursive: true, mode: 0o700 });
    appendFileSync(journalPath, JSON.stringify(full) + '\n', { encoding: 'utf8', mode: 0o600 });
    try { chmodSync(journalPath, 0o600); } catch {}
  }
  return full;
}

export function verifyToolIntegrityJournal(raw, hmacKeyHex = null) {
  const lines = raw.split('\n').filter((l) => l.length > 0);
  let prev = ZERO_HASH;
  let seq = 0;
  for (let i = 0; i < lines.length; i++) {
    let rec;
    try { rec = JSON.parse(lines[i]); } catch { return { ok: false, reason: `malformed JSON at line ${i + 1}` }; }
    seq += 1;
    if (rec.seq !== seq || rec.prev_sha256 !== prev) {
      return { ok: false, reason: `hash chain broken at seq ${seq}` };
    }
    const { sha256: gotHash, hmac: gotHmac, ...body } = rec;
    const expHash = sha256('IMMUNE-TOOL-INTEGRITY-v1\n' + canon(body));
    if (gotHash !== expHash) return { ok: false, reason: `digest mismatch at seq ${seq}` };
    if (hmacKeyHex) {
      const expHmac = createHmac('sha256', Buffer.from(hmacKeyHex, 'hex')).update(gotHash, 'utf8').digest('hex');
      if (typeof gotHmac !== 'string' || gotHmac.length !== expHmac.length || !timingSafeEqual(Buffer.from(gotHmac), Buffer.from(expHmac))) {
        return { ok: false, reason: `HMAC mismatch at seq ${seq}` };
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
  constructor({ server = 'default', journalPath = null, hmacKeyHex = null, rejectPoisonedAtInit = true } = {}) {
    this.server = server;
    this.journalPath = journalPath;
    this.hmacKeyHex = hmacKeyHex;
    this.rejectPoisonedAtInit = rejectPoisonedAtInit;
    this.pinned = new Map();       // name -> { def, hash }
    this.quarantined = new Map();  // name -> { code, reason, expected_hash, observed_hash, diff }
    this.snapshotHash = null;
    this.initialized = false;
    this._chain = { seq: 0, tip: ZERO_HASH, events: [] };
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
        appendSignedChain(this.journalPath, this.hmacKeyHex, this._chain, {
          event: 'tool_drift_detected', server: this.server, ...v,
        });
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
        appendSignedChain(this.journalPath, this.hmacKeyHex, this._chain, {
          event: 'tool_drift_detected', server: this.server, ...v,
        });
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
        appendSignedChain(this.journalPath, this.hmacKeyHex, this._chain, {
          event: 'tool_drift_detected', server: this.server, ...v,
        });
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
      appendSignedChain(this.journalPath, this.hmacKeyHex, this._chain, {
        event: 'pre_call_drift_blocked', server: this.server, ...v,
      });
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
      appendSignedChain(this.journalPath, this.hmacKeyHex, this._chain, {
        event: 'pre_call_drift_blocked', server: this.server, ...v,
      });
      return { ok: false, ...v };
    }
    return { ok: true, tool: toolName, hash: pinned.hash };
  }

  getEvents() {
    return [...this._chain.events];
  }
}
