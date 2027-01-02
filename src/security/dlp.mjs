// IMMUNE Wave 2 (W2-2): Deterministic Outbound DLP (Secret & Basic PII Detection)
// Zero external dependencies. Iterative, cycle-safe recursive inspection over nested
// objects (including object keys), arrays, Buffer/Uint8Array, MCP content wrappers, and embedded strings.
// Modes:
//   - 'block'    (fail-closed: denies with DLP_SECRET_BLOCKED / DLP_PII_BLOCKED / DLP_SCAN_ERROR; raw value is never logged)
//   - 'sanitize' (deterministic redaction: replaces matched values and keys with [REDACTED:<category>])
//   - 'off'      (explicit trust-boundary opt-out; caller should record audit note)
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { chainAppend, chainCheck } from '../mcp/gate-core.mjs';
import { readWitnessAnchor, writeWitnessAnchor } from './witness-anchor.mjs';

const MAX_NODES = 1_000_000;
const MAX_FINDINGS = 256;

// Construct PEM private key header regex without embedding a literal key block
const PEM_DASH = '-'.repeat(5);
const PEM_PRIVATE_KEY_RE = new RegExp(
  PEM_DASH + 'BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY' + PEM_DASH,
  'g'
);

/**
 * Validate a numeric string using the Luhn checksum algorithm.
 * Rejects non-digits, lengths outside 13..19, and all-same-digit sequences.
 */
export function luhnValid(rawDigits) {
  const digits = String(rawDigits || '').replace(/[^0-9]/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  const p2 = Number(digits.slice(0, 2));
  const p4 = Number(digits.slice(0, 4));
  const validPrefix =
    digits[0] === '4' ||
    (p2 >= 51 && p2 <= 55) ||
    (p4 >= 2221 && p4 <= 2720) ||
    p2 === 34 ||
    p2 === 37 ||
    p4 === 6011 ||
    p2 === 65 ||
    p2 === 35;
  if (!validPrefix) return false;

  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

const SECRET_DETECTORS = Object.freeze([
  {
    category: 'pem_private_key',
    kind: 'secret',
    regex: PEM_PRIVATE_KEY_RE,
  },
  {
    category: 'github_token',
    kind: 'secret',
    regex: /(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9])/g,
  },
  {
    category: 'slack_token',
    kind: 'secret',
    regex: /(?<![A-Za-z0-9])(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,})(?![A-Za-z0-9])/g,
  },
  {
    category: 'aws_access_key_id',
    kind: 'secret',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    category: 'aws_secret_access_key',
    kind: 'secret',
    regex: /\baws_secret_access_key\s*[:=]\s*['"]?[A-Za-z0-9/+=]{40}['"]?/gi,
  },
  {
    category: 'stripe_key',
    kind: 'secret',
    regex: /(?<![A-Za-z0-9])(?:sk_live_|sk_test_|rk_live_|rk_test_)[A-Za-z0-9]{16,}(?![A-Za-z0-9])/g,
  },
  {
    category: 'provider_api_key',
    kind: 'secret',
    regex: /\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|xai-[A-Za-z0-9_-]{20,})\b/g,
  },
  {
    category: 'jwt_token',
    kind: 'secret',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    category: 'bearer_token',
    kind: 'secret',
    regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{24,}\b/g,
    validate(match) {
      const tok = match.replace(/^Bearer\s+/i, '');
      if (/^(.)\1+$/.test(tok)) return false;
      if (/^(?:placeholder|example|redacted|your[-_])/i.test(tok)) return false;
      return true;
    },
  },
]);

const PII_DETECTORS = Object.freeze([
  {
    category: 'credit_card',
    kind: 'pii',
    regex: /(?<![0-9A-Za-z])(?:\d[ -]?){13,19}(?![0-9A-Za-z])/g,
    validate(match) {
      const trimmed = match.trim();
      if (/^\d{4}-\d{2}-\d{2}/.test(trimmed)) return false;
      const digits = trimmed.replace(/[^0-9]/g, '');
      if (digits.length < 13 || digits.length > 19) return false;
      return luhnValid(digits);
    },
  },
  {
    category: 'us_ssn',
    kind: 'pii',
    regex: /(?<![0-9-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![0-9-])/g,
  },
  {
    category: 'national_id',
    kind: 'pii',
    regex: /\b(?:my\s*number|mynumber|national[_\s-]?id)\s*[:=#]\s*\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/gi,
  },
  {
    category: 'email_address',
    kind: 'pii',
    regex: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b/g,
    validate(match) {
      const lower = match.toLowerCase();
      if (lower.endsWith('.invalid') || lower.endsWith('.localhost')) return false;
      return true;
    },
  },
  {
    category: 'phone_number',
    kind: 'pii',
    regex: /(?<![0-9A-Za-z_])(?:\+[1-9]\d{0,2}[\s.-](?:\(?\d{1,4}\)?[\s.-])?\d{2,4}[\s.-]\d{3,4}|\(\d{3}\)\s*\d{3}[\s.-]\d{4}|(?:0[789]0|050)-\d{4}-\d{4}|0\d{1,3}-\d{2,4}-\d{4}|[2-9]\d{2}-\d{3}-\d{4})(?![0-9A-Za-z_])/g,
    validate(match) {
      const digits = match.replace(/[^0-9]/g, '');
      return digits.length >= 10 && digits.length <= 15;
    },
  },
]);

function sha256Prefix(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
}

/** the DLP defaults every entry uses when its settings leave a field out */
export const ENTRY_DLP_DEFAULTS = Object.freeze({ enabled: true, mode: 'block', check_secrets: true, check_pii: false });

export function normalizeDlpConfig(rawCfg, defaults = {}) {
  if (rawCfg === false) {
    return Object.freeze({ enabled: false, mode: 'off', check_secrets: false, check_pii: false });
  }
  const src = rawCfg && typeof rawCfg === 'object' ? rawCfg : {};
  const enabled = src.enabled !== undefined ? Boolean(src.enabled) : (defaults.enabled ?? true);
  let mode = typeof src.mode === 'string' ? src.mode.toLowerCase() : (defaults.mode ?? 'block');
  if (mode !== 'block' && mode !== 'sanitize' && mode !== 'off') {
    mode = 'block';
  }
  if (!enabled || mode === 'off') {
    return Object.freeze({ enabled: false, mode: 'off', check_secrets: false, check_pii: false });
  }
  const check_secrets = src.check_secrets !== undefined ? Boolean(src.check_secrets) : (defaults.check_secrets ?? true);
  const check_pii = src.check_pii !== undefined ? Boolean(src.check_pii) : (defaults.check_pii ?? true);
  return Object.freeze({ enabled: true, mode, check_secrets, check_pii });
}

// Wave 3 (L3-07): Strip zero-width, Bidi, soft-hyphen, and invisible format characters + NFKC normalize before DLP matching.
const DLP_INVISIBLE_RE = /[\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

export function normalizeForDlp(str) {
  if (typeof str !== 'string') return '';
  return str.replace(DLP_INVISIBLE_RE, '').normalize('NFKC');
}

function scanStringValue(text, path, detectors, findings, doSanitize) {
  if (typeof text !== 'string' || text.length === 0) return text;
  let current = text;
  for (const det of detectors) {
    const re = new RegExp(det.regex.source, det.regex.flags);
    let m;
    const matchedSpans = [];
    while ((m = re.exec(current)) !== null) {
      const raw = m[0];
      if (!raw) {
        re.lastIndex++;
        continue;
      }
      if (det.validate && !det.validate(raw)) continue;
      if (findings.length < MAX_FINDINGS) {
        findings.push({
          kind: det.kind,
          category: det.category,
          path,
          sha256_prefix: sha256Prefix(raw),
          redacted_preview: '[REDACTED:' + det.category + ']',
        });
      }
      if (doSanitize) {
        matchedSpans.push({ start: m.index, end: m.index + raw.length, replacement: '[REDACTED:' + det.category + ']' });
      }
    }
    if (doSanitize && matchedSpans.length > 0) {
      for (let i = matchedSpans.length - 1; i >= 0; i--) {
        const sp = matchedSpans[i];
        current = current.slice(0, sp.start) + sp.replacement + current.slice(sp.end);
      }
    }
  }
  // Wave 3 (L3-07): Also scan invisible-stripped + NFKC-normalized copy so ZWSP/format chars cannot bypass DLP
  const normalized = normalizeForDlp(text);
  if (normalized !== text) {
    const seen = new Set(findings.map((f) => f.category + ':' + f.sha256_prefix));
    let normMatchedCat = null;
    for (const det of detectors) {
      const re = new RegExp(det.regex.source, det.regex.flags);
      let m;
      while ((m = re.exec(normalized)) !== null) {
        const raw = m[0];
        if (!raw) {
          re.lastIndex++;
          continue;
        }
        if (det.validate && !det.validate(raw)) continue;
        const pfx = sha256Prefix(raw);
        const key = det.category + ':' + pfx;
        if (!normMatchedCat) normMatchedCat = det.category;
        if (!seen.has(key) && findings.length < MAX_FINDINGS) {
          seen.add(key);
          findings.push({
            kind: det.kind,
            category: det.category,
            path,
            sha256_prefix: pfx,
            redacted_preview: '[REDACTED:' + det.category + ']',
            normalized_match: true,
          });
        }
      }
    }
    if (doSanitize && normMatchedCat && current === text) {
      current = '[REDACTED:' + normMatchedCat + ']';
    }
  }
  return current;
}

/** array of structural values: request_ids -> request_id, digests -> digest */
function pluralField(k) {
  if (/_ids$/.test(k)) return k.slice(0, -1);
  if (k === 'ids') return 'id';
  if (k === 'digests') return 'digest';
  return null;
}

function isBinaryBuffer(val) {
  return Buffer.isBuffer(val) || val instanceof Uint8Array;
}

function scanBinaryValue(val, path, detectors, findings, doSanitize) {
  const text = Buffer.isBuffer(val)
    ? val.toString('utf8')
    : new TextDecoder('utf-8', { fatal: false }).decode(val);
  const beforeLen = findings.length;
  const scanned = scanStringValue(text, path, detectors, findings, doSanitize);
  if (!doSanitize) return val;
  if (findings.length === beforeLen) {
    return Buffer.isBuffer(val) ? Buffer.from(val) : new Uint8Array(val);
  }
  return Buffer.isBuffer(val) ? Buffer.from(scanned, 'utf8') : new TextEncoder().encode(scanned);
}

// a key such as __proto__ stays an own data property of the copy
function setOwn(dst, key, value) {
  Object.defineProperty(dst, key, { value, enumerable: true, configurable: true, writable: true });
}

function uniqueSanitizedKey(dst, baseKey) {
  if (!Object.hasOwn(dst, baseKey)) return baseKey;
  let n = 2;
  while (Object.hasOwn(dst, baseKey + '#' + n)) n++;
  return baseKey + '#' + n;
}

/**
 * Deterministically inspect an outbound payload (nested objects, object keys, arrays,
 * Buffer/Uint8Array, MCP content wrappers, and embedded strings) for secrets and basic PII.
 * Cycle-safe iterative traversal; fails closed (DLP_SCAN_ERROR) on throwing getters;
 * never includes raw matched values or raw sensitive keys in findings, paths, or logs.
 */
export function inspectOutboundDlp(payload, rawCfg = {}, defaults = {}, options = {}) {
  const cfg = normalizeDlpConfig(rawCfg, defaults);
  if (!cfg.enabled || cfg.mode === 'off') {
    return {
      ok: true,
      blocked: false,
      mode: 'off',
      code: null,
      findings: [],
      redacted_count: 0,
      sanitized: payload,
      categories: [],
    };
  }

  const detectors = [];
  if (cfg.check_secrets) detectors.push(...SECRET_DETECTORS);
  if (cfg.check_pii) detectors.push(...PII_DETECTORS);
  if (detectors.length === 0) {
    return {
      ok: true,
      blocked: false,
      mode: cfg.mode,
      code: null,
      findings: [],
      redacted_count: 0,
      sanitized: payload,
      categories: [],
    };
  }

  // only the evidence bundle passes preservePii: structural IDs, digests and timestamps skip PII detectors, never secret detectors
  const preservePii = options && typeof options.preservePii === 'function' ? options.preservePii : null;
  const secretOnly = preservePii ? detectors.filter((d) => d.kind !== 'pii') : detectors;
  const doSanitize = cfg.mode === 'sanitize';
  const findings = [];
  const visited = new Set();
  const cloneMap = doSanitize ? new Map() : null;
  let scanError = false;

  if (typeof payload === 'string') {
    const outStr = scanStringValue(payload, '$', detectors, findings, doSanitize);
    return finalizeDlpResult(cfg, findings, doSanitize ? outStr : payload, false);
  }
  if (isBinaryBuffer(payload)) {
    const outBin = scanBinaryValue(payload, '$', detectors, findings, doSanitize);
    return finalizeDlpResult(cfg, findings, doSanitize ? outBin : payload, false);
  }
  if (!payload || typeof payload !== 'object') {
    return finalizeDlpResult(cfg, findings, payload, false);
  }

  const makeContainer = (obj) => (Array.isArray(obj) ? new Array(obj.length) : {});
  const rootOut = doSanitize ? makeContainer(payload) : null;
  if (doSanitize) cloneMap.set(payload, rootOut);
  visited.add(payload);

  const stack = [{ src: payload, dst: rootOut, path: '$', field: null, userContent: false }];
  let nodes = 0;

  while (stack.length > 0) {
    const frame = stack.pop();
    nodes++;
    if (nodes > MAX_NODES) {
      scanError = true;
      findings.push({
        kind: 'secret',
        category: 'dlp_node_limit_exceeded',
        path: frame.path,
        sha256_prefix: '000000000000',
        redacted_preview: '[REDACTED:dlp_node_limit_exceeded]',
      });
      break;
    }

    const src = frame.src;
    if (Array.isArray(src)) {
      let len = 0;
      try {
        len = src.length;
      } catch {
        scanError = true;
        findings.push({
          kind: 'secret',
          category: 'dlp_scan_error',
          path: frame.path,
          sha256_prefix: '000000000000',
          redacted_preview: '[REDACTED:dlp_scan_error]',
        });
        break;
      }
      for (let i = len - 1; i >= 0; i--) {
        let val;
        const childPath = frame.path + '[' + i + ']';
        try {
          val = src[i];
        } catch {
          scanError = true;
          findings.push({
            kind: 'secret',
            category: 'dlp_scan_error',
            path: childPath,
            sha256_prefix: '000000000000',
            redacted_preview: '[REDACTED:dlp_scan_error]',
          });
          break;
        }
        if (typeof val === 'string') {
          const keep = preservePii && !frame.userContent && frame.field !== null && preservePii(frame.field, val);
          const next = scanStringValue(val, childPath, keep ? secretOnly : detectors, findings, doSanitize);
          if (doSanitize) frame.dst[i] = next;
        } else if (isBinaryBuffer(val)) {
          const next = scanBinaryValue(val, childPath, detectors, findings, doSanitize);
          if (doSanitize) frame.dst[i] = next;
        } else if (val && typeof val === 'object') {
          if (visited.has(val)) {
            if (doSanitize) frame.dst[i] = cloneMap.get(val) ?? '[CIRCULAR]';
            continue;
          }
          visited.add(val);
          const childDst = doSanitize ? makeContainer(val) : null;
          if (doSanitize) {
            cloneMap.set(val, childDst);
            frame.dst[i] = childDst;
          }
          stack.push({ src: val, dst: childDst, path: childPath, field: Array.isArray(val) ? frame.field : null, userContent: frame.userContent });
        } else if (doSanitize) {
          frame.dst[i] = val;
        }
      }
      if (scanError) break;
    } else {
      let keys;
      try {
        keys = Object.keys(src);
      } catch {
        scanError = true;
        findings.push({
          kind: 'secret',
          category: 'dlp_scan_error',
          path: frame.path,
          sha256_prefix: '000000000000',
          redacted_preview: '[REDACTED:dlp_scan_error]',
        });
        break;
      }
      for (let i = keys.length - 1; i >= 0; i--) {
        const k = keys[i];
        // [H-W2-1] Scan object key first; NEVER embed raw sensitive key names in finding.path or sanitized output
        const keyFindings = [];
        const sanitizedKeyBase = scanStringValue(k, frame.path + '.[KEY]<key>', detectors, keyFindings, doSanitize);
        let safeSeg = k;
        let dstKey = k;
        if (keyFindings.length > 0) {
          safeSeg = '[REDACTED_KEY:' + keyFindings[0].category + ':' + sha256Prefix(k).slice(0, 8) + ']';
          for (const kf of keyFindings) {
            kf.path = frame.path + '.' + safeSeg + '<key>';
            if (findings.length < MAX_FINDINGS) findings.push(kf);
          }
          if (doSanitize) {
            const candidate = sanitizedKeyBase && sanitizedKeyBase !== k
              ? sanitizedKeyBase
              : '[REDACTED:' + keyFindings[0].category + ']';
            dstKey = uniqueSanitizedKey(frame.dst, candidate);
          }
        }
        const childPath = frame.path + '.' + safeSeg;
        let val;
        try {
          val = src[k];
        } catch {
          scanError = true;
          findings.push({
            kind: 'secret',
            category: 'dlp_scan_error',
            path: childPath,
            sha256_prefix: '000000000000',
            redacted_preview: '[REDACTED:dlp_scan_error]',
          });
          break;
        }
        if (typeof val === 'string') {
          const keep = preservePii && !frame.userContent && preservePii(k, val);
          const next = scanStringValue(val, childPath, keep ? secretOnly : detectors, findings, doSanitize);
          if (doSanitize) setOwn(frame.dst, dstKey, next);
        } else if (isBinaryBuffer(val)) {
          const next = scanBinaryValue(val, childPath, detectors, findings, doSanitize);
          if (doSanitize) setOwn(frame.dst, dstKey, next);
        } else if (val && typeof val === 'object') {
          if (visited.has(val)) {
            if (doSanitize) setOwn(frame.dst, dstKey, cloneMap.get(val) ?? '[CIRCULAR]');
            continue;
          }
          visited.add(val);
          const childDst = doSanitize ? makeContainer(val) : null;
          if (doSanitize) {
            cloneMap.set(val, childDst);
            setOwn(frame.dst, dstKey, childDst);
          }
          stack.push({ src: val, dst: childDst, path: childPath, field: Array.isArray(val) ? pluralField(k) : null, userContent: frame.userContent || k === 'args' || k === 'args_summary' });
        } else if (doSanitize) {
          setOwn(frame.dst, dstKey, val);
        }
      }
      if (scanError) break;
    }
  }

  return finalizeDlpResult(cfg, findings, doSanitize ? rootOut : payload, scanError);
}

function finalizeDlpResult(cfg, findings, sanitizedPayload, scanError) {
  const categories = [...new Set(findings.map((f) => f.category))];
  if (scanError) {
    return {
      ok: false,
      blocked: true,
      mode: cfg.mode,
      code: 'DLP_SCAN_ERROR',
      findings,
      redacted_count: 0,
      sanitized: null,
      categories,
    };
  }
  const hasSecret = findings.some((f) => f.kind === 'secret');
  const hasPii = findings.some((f) => f.kind === 'pii');
  if (findings.length === 0) {
    return {
      ok: true,
      blocked: false,
      mode: cfg.mode,
      code: null,
      findings: [],
      redacted_count: 0,
      sanitized: sanitizedPayload,
      categories: [],
    };
  }
  if (cfg.mode === 'sanitize') {
    return {
      ok: true,
      blocked: false,
      mode: 'sanitize',
      code: hasSecret ? 'DLP_SECRET_SANITIZED' : 'DLP_PII_SANITIZED',
      findings,
      redacted_count: findings.length,
      sanitized: sanitizedPayload,
      categories,
    };
  }
  const code = hasSecret ? 'DLP_SECRET_BLOCKED' : (hasPii ? 'DLP_PII_BLOCKED' : 'DLP_BLOCKED');
  return {
    ok: false,
    blocked: true,
    mode: 'block',
    code,
    findings,
    redacted_count: 0,
    sanitized: null,
    categories,
  };
}

/**
 * Append a tamper-evident hash-chained DLP audit record (redacted metadata only).
 */
/**
 * Wave 3 (L4-09): Verify hash-chain integrity AND external witness anchor of dlp-audit.jsonl.
 * Fails closed on mid-file tampering, tail truncation, journal deletion, or witness corruption.
 */
export function verifyDlpAuditIntegrity(journalPath, { witnessPath = null, witnessKeyHex = null, witnessKeyPath = null } = {}) {
  const exists = Boolean(journalPath && existsSync(journalPath));
  let text = '';
  if (exists) {
    try {
      text = readFileSync(journalPath, 'utf8');
    } catch (err) {
      return { ok: false, code: 'DLP_AUDIT_TAMPERED', reason: 'cannot read journal: ' + (err?.message || 'io error'), rows: 0, tip_hash: null };
    }
  }
  const chk = exists ? chainCheck(text) : { ok: true, rows: [], bad_seq: null };
  if (!chk.ok) {
    return {
      ok: false,
      code: 'DLP_AUDIT_TAMPERED',
      reason: 'hash chain broken at seq ' + chk.bad_seq,
      bad_seq: chk.bad_seq,
      rows: chk.rows.length,
      tip_hash: null,
    };
  }
  const observedSeq = chk.rows.length;
  const tipHash = observedSeq > 0 ? chk.rows[observedSeq - 1].hash : null;

  if (witnessPath) {
    const w = readWitnessAnchor(witnessPath, { witnessKeyHex, witnessKeyPath });
    if (!w.ok) {
      return {
        ok: false,
        code: 'DLP_AUDIT_INTEGRITY_VIOLATION',
        reason: 'external witness corrupt: ' + w.reason,
        rows: observedSeq,
        tip_hash: tipHash,
      };
    }
    if (!w.missing) {
      const expSeq = Number(w.record.seq ?? 0);
      const expTip = w.record.tip_hash ?? null;
      if (!exists && expSeq > 0) {
        return {
          ok: false,
          code: 'DLP_AUDIT_INTEGRITY_VIOLATION',
          reason: 'dlp-audit.jsonl deleted while external witness records seq ' + expSeq,
          observed_seq: 0,
          expected_seq: expSeq,
          rows: 0,
          tip_hash: null,
        };
      }
      if (observedSeq < expSeq) {
        return {
          ok: false,
          code: 'DLP_AUDIT_INTEGRITY_VIOLATION',
          reason: 'dlp-audit.jsonl tail truncated (observed seq ' + observedSeq + ' < witness seq ' + expSeq + ')',
          observed_seq: observedSeq,
          expected_seq: expSeq,
          rows: observedSeq,
          tip_hash: tipHash,
        };
      }
      if (observedSeq === expSeq && expTip && tipHash !== expTip) {
        return {
          ok: false,
          code: 'DLP_AUDIT_INTEGRITY_VIOLATION',
          reason: 'dlp-audit.jsonl tip hash mismatch against external witness',
          observed_seq: observedSeq,
          expected_seq: expSeq,
          rows: observedSeq,
          tip_hash: tipHash,
        };
      }
    }
    return { ok: true, code: null, rows: observedSeq, tip_hash: tipHash, witness_verified: !w.missing };
  }
  return { ok: true, code: null, rows: observedSeq, tip_hash: tipHash, witness_verified: false };
}

export function appendDlpAudit(journalPath, {
  surface = 'unknown',
  server = null,
  tool = null,
  op_kind = null,
  mode = 'block',
  action = 'blocked',
  code = null,
  findings = [],
  witnessPath = null,
  witnessKeyHex = null,
  witnessKeyPath = null,
} = {}) {
  if (!journalPath) return null;
  if (witnessPath) {
    const pre = verifyDlpAuditIntegrity(journalPath, { witnessPath, witnessKeyHex, witnessKeyPath });
    if (!pre.ok) {
      const err = new Error(pre.code + ': ' + pre.reason);
      err.code = pre.code;
      throw err;
    }
  }
  const safeFindings = (Array.isArray(findings) ? findings : []).map((f) => ({
    kind: f.kind,
    category: f.category,
    path: f.path,
    sha256_prefix: f.sha256_prefix,
    redacted_preview: f.redacted_preview,
  }));
  const seq = chainAppend(journalPath, {
    event: 'dlp_inspection',
    surface,
    server,
    tool,
    op_kind,
    mode,
    action,
    code,
    finding_count: safeFindings.length,
    categories: [...new Set(safeFindings.map((f) => f.category))],
    findings: safeFindings,
  });
  if (witnessPath) {
    const post = verifyDlpAuditIntegrity(journalPath);
    if (post.ok && post.tip_hash) {
      writeWitnessAnchor(
        witnessPath,
        { seq: post.rows, tip_hash: post.tip_hash, journal_name: 'dlp-audit.jsonl' },
        { witnessKeyHex, witnessKeyPath }
      );
    }
  }
  return seq;
}

export function formatDlpMessage(res) {
  if (!res || res.ok) return '';
  const cats = (res.categories || []).join(', ') || 'sensitive_data';
  return (
    res.code +
    ': outbound payload blocked by DLP (' +
    cats +
    '; ' +
    res.findings.length +
    ' finding(s); raw values omitted from logs; nothing was sent)'
  );
}

/** Record a DLP finding for one entry. Returns null when the caller may go on (or keep its own refusal), else { code, message }
 *  when the call must stop: a witness or integrity failure, or a finding that would go on without being recorded. */
export function auditDlpFinding(journalPath, res, where, witnessPath = null) {
  try {
    appendDlpAudit(journalPath, { ...where, mode: res.mode, action: res.blocked ? 'blocked' : 'sanitized', code: res.code, findings: res.findings, ...(witnessPath ? { witnessPath } : {}) });
    return null;
  } catch (e) {
    if (witnessPath || e?.code === 'DLP_AUDIT_INTEGRITY_VIOLATION' || e?.code === 'DLP_AUDIT_TAMPERED') {
      return { code: e?.code || 'DLP_AUDIT_INTEGRITY_VIOLATION', message: e?.message || null };
    }
    if (!res.blocked) return { code: 'DLP_AUDIT_WRITE_FAILED', message: 'the DLP finding could not be recorded' };
    return null;
  }
}
