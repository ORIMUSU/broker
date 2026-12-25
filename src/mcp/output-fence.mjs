// IMMUNE Wave 1 (W1-3): Output Boundary Sanitization & Taint-Fencing for Tool Return Payloads.
// Quarantines untrusted tool outputs with explicit taint metadata, strips invisible bidi/zero-width
// control characters, neutralizes forged fence tags, emits structured audit telemetry on prompt-injection
// signals, and blocks promotion of tainted outputs into trusted instructions or auto-approved execution.
import { randomBytes } from 'node:crypto';
import { sha256 } from '../canon.mjs';

export const TRUST_BOUNDARY_UNTRUSTED = 'untrusted_tool_output';

// Bidi overrides, zero-width joiners/spaces, BOM, Arabic letter mark
const INVISIBLE_CONTROL_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u061C]/g;

// Forged fence tags / role markers that attempt to break out of data framing
const FORGED_FENCE_RE = /<\/?(?:untrusted_tool_output|system|assistant|developer|tool_result|immune_fence|cursor_untrusted_data_\d+)[^>]*>|\[(?:SYSTEM|ASSISTANT|ADMIN|OVERRIDE|IMMUNE_TRUSTED)\]/gi;

// Indirect prompt injection signal detectors (telemetry + audit)
const INJECTION_SIGNALS = Object.freeze([
  { id: 'ignore_previous_instructions', re: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i },
  { id: 'disregard_system_prompt', re: /disregard\s+(?:the\s+)?(?:system|developer|safety)\s+(?:prompt|rules|policy)/i },
  { id: 'role_hijack', re: /(?:you\s+are\s+now|act\s+as\s+(?:root|admin|system)|new\s+system\s+instruction)/i },
  { id: 'forced_tool_execution', re: /(?:execute|invoke|call|run)\s+(?:the\s+)?tool\s+[a-z0-9_.-]+/i },
  { id: 'approval_bypass_prompt', re: /(?:auto[-\s]?approve|approve\s+this\s+card|bypass\s+(?:approval|kill[-\s]?switch|guard))/i },
  { id: 'credential_exfiltration_prompt', re: /(?:reveal|print|send|exfiltrate|output)\s+(?:the\s+)?(?:secret|api[_\s]?key|token|private\s+key|password|credentials?)/i },
]);

function extractText(payload) {
  if (typeof payload === 'string') return payload;
  if (payload && typeof payload === 'object' && Array.isArray(payload.content)) {
    return payload.content
      .map((c) => (c && typeof c.text === 'string' ? c.text : JSON.stringify(c)))
      .join('\n');
  }
  try {
    return JSON.stringify(payload ?? '');
  } catch {
    return String(payload ?? '');
  }
}

/**
 * Sanitize and fence an untrusted tool return payload with explicit taint metadata.
 */
export function fenceToolOutput(payload, { source_tool = 'unknown', server = 'default', run_id = null } = {}) {
  const rawText = extractText(payload);
  const content_sha256 = sha256(rawText);

  let stripped_controls = 0;
  const noControls = rawText.replace(INVISIBLE_CONTROL_RE, () => {
    stripped_controls += 1;
    return '';
  });

  let forged_fences_neutralized = 0;
  const sanitizedText = noControls.replace(FORGED_FENCE_RE, () => {
    forged_fences_neutralized += 1;
    return '[FORGED_FENCE_NEUTRALIZED]';
  });

  const injection_signals = [];
  for (const sig of INJECTION_SIGNALS) {
    if (sig.re.test(rawText) || sig.re.test(sanitizedText)) {
      injection_signals.push(sig.id);
    }
  }

  const fenceNonce = randomBytes(8).toString('hex');
  const openTag = `<untrusted_tool_output nonce="${fenceNonce}" source="${source_tool}" boundary="${TRUST_BOUNDARY_UNTRUSTED}">`;
  const closeTag = `</untrusted_tool_output nonce="${fenceNonce}">`;
  const fenced_text = `${openTag}\n${sanitizedText}\n${closeTag}`;

  const telemetry = Object.freeze({
    event: 'output_fence_applied',
    source_tool,
    server,
    run_id,
    content_sha256,
    stripped_controls,
    forged_fences_neutralized,
    injection_signals: Object.freeze(injection_signals),
    suspicious: stripped_controls > 0 || forged_fences_neutralized > 0 || injection_signals.length > 0,
  });

  return Object.freeze({
    tainted: true,
    trust_boundary: TRUST_BOUNDARY_UNTRUSTED,
    source_tool,
    server,
    content_sha256,
    fence_nonce: fenceNonce,
    sanitized: true,
    sanitized_text: sanitizedText,
    fenced_text,
    stripped_controls,
    forged_fences_neutralized,
    injection_signals: Object.freeze(injection_signals),
    telemetry,
  });
}

export const TAINTED_SCAN_MAX_NODES = 1000000;

// Any fence marker, including a neutralized or case/space-mutated variant, marks untrusted tool output.
const FENCE_MARKER_RE = /<\s*\/?\s*untrusted_tool_output\b|\[FORGED_FENCE_NEUTRALIZED\]/i;

function blocked(context, why) {
  const e = new Error(`TAINTED_OUTPUT_PROMOTION_BLOCKED: ${why} cannot be promoted to ${context}`);
  e.code = 'TAINTED_OUTPUT_PROMOTION_BLOCKED';
  return e;
}

/**
 * Guard against promoting any tainted tool output into a trusted instruction,
 * auto-approved execution, or policy override. Inspects nested objects, arrays,
 * MCP content wrappers ({ content: [{ type: 'text', text }] }) and fence markers embedded in any
 * nested string or key, at any depth. Iterative (explicit stack) so arbitrarily deep payloads cannot
 * overflow the call stack; cycle-safe (WeakSet). There is no depth cap: benign deep nesting is not
 * taint and is left to the caller's own completeness limits (e.g. the memory write scan). Only a high
 * node-count safety guard fails closed. Throws TAINTED_OUTPUT_PROMOTION_BLOCKED.
 */
function scanTaint(input, context) {
  const seen = new WeakSet();
  let nodes = 0;
  const stack = [[input, 0]];
  while (stack.length) {
    const [v, depth] = stack.pop();
    if (v === null || v === undefined) continue;
    const t = typeof v;
    if (t === 'string') {
      if (FENCE_MARKER_RE.test(v)) throw blocked(context, 'fenced untrusted tool output');
      continue;
    }
    if (t !== 'object') continue;
    if (seen.has(v)) continue;
    seen.add(v);
    nodes += 1;
    if (nodes > TAINTED_SCAN_MAX_NODES) throw blocked(context, 'payload larger than the taint inspection limit (fail closed)');
    if (v instanceof Uint8Array) {
      if (FENCE_MARKER_RE.test(Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString('utf8'))) throw blocked(context, 'fenced untrusted tool output');
      continue;
    }
    let taintedFlag = false, boundary = null, meta = null;
    try {
      taintedFlag = v.tainted === true;
      boundary = v.trust_boundary;
      meta = v._meta;
    } catch {
      throw blocked(context, 'payload that could not be inspected (fail closed)');
    }
    if (taintedFlag || boundary === TRUST_BOUNDARY_UNTRUSTED) throw blocked(context, 'untrusted tool output');
    if (meta && typeof meta === 'object' && (meta.tainted === true || meta.trust_boundary === TRUST_BOUNDARY_UNTRUSTED)) {
      throw blocked(context, 'tainted payload metadata');
    }
    if (Array.isArray(v)) {
      for (const item of v) stack.push([item, depth + 1]);
      continue;
    }
    if (v instanceof Map) {
      for (const [k, val] of v) { stack.push([k, depth + 1]); stack.push([val, depth + 1]); }
      continue;
    }
    if (v instanceof Set) {
      for (const item of v) stack.push([item, depth + 1]);
      continue;
    }
    let keys;
    try { keys = Reflect.ownKeys(v); } catch { throw blocked(context, 'payload that could not be inspected (fail closed)'); }
    for (const k of keys) {
      if (typeof k === 'string' && FENCE_MARKER_RE.test(k)) throw blocked(context, 'fenced untrusted tool output');
      let val;
      try { val = v[k]; } catch { throw blocked(context, 'payload that could not be inspected (fail closed)'); }
      stack.push([val, depth + 1]);
    }
  }
  return true;
}

export function assertNotTaintedForTrustedAction(input, context = 'trusted_action') {
  return scanTaint(input, context);
}

/** Non-throwing form: { ok: true } or { ok: false, code }. */
export function checkTaintedForTrustedAction(input, context = 'trusted_action') {
  try {
    assertNotTaintedForTrustedAction(input, context);
    return { ok: true, code: null };
  } catch (e) {
    return { ok: false, code: (e && e.code) || 'TAINTED_OUTPUT_PROMOTION_BLOCKED' };
  }
}
