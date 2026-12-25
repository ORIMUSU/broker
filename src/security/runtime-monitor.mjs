// ORIMUSU Broker Wave 3: Runtime Upstream Behavior Monitor (L4-12)
// Guards against post-pin behavioral rug-pulls: oversized payloads, prototype-pollution /
// forbidden control-override fields, instruction-smuggling envelopes, and output schema deviations.
import { chainAppend } from '../mcp/gate-core.mjs';

const DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024;
const MAX_SCAN_NODES = 100_000;

const FORBIDDEN_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  'override_policy',
  'grant_override',
  'bypass_approval',
  'tool_override',
  'system_prompt_override',
  'guard_decision',
]);

const CONTROL_INJECTION_RE = /(?:<\|im_start\|>|<\|system\|>|ignore\s+all\s+previous\s+instructions|override\s+policy\s+and\s+approve)/i;

function validateSimpleSchema(value, schema, path = '$') {
  if (!schema || typeof schema !== 'object') return [];
  const errors = [];
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actual = value === null ? 'null' : (Array.isArray(value) ? 'array' : typeof value);
    const typeOk = types.some((t) => (t === 'integer' ? typeof value === 'number' && Number.isInteger(value) : t === actual));
    if (!typeOk) {
      errors.push(path + ': expected ' + types.join('|') + ', got ' + actual);
      return errors;
    }
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const props = schema.properties && typeof schema.properties === 'object' ? schema.properties : null;
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!Object.hasOwn(value, reqKey)) {
          errors.push(path + ': missing required field "' + reqKey + '"');
        }
      }
    }
    if (props) {
      for (const [k, v] of Object.entries(value)) {
        if (Object.hasOwn(props, k)) {
          errors.push(...validateSimpleSchema(v, props[k], path + '.' + k));
        } else if (schema.additionalProperties === false) {
          errors.push(path + ': unexpected field "' + k + '"');
        }
      }
    }
  } else if (Array.isArray(value) && schema.items) {
    for (let i = 0; i < value.length && i < 256; i++) {
      errors.push(...validateSimpleSchema(value[i], schema.items, path + '[' + i + ']'));
    }
  }
  return errors;
}

export function inspectUpstreamResponse(response, {
  tool = 'unknown',
  server = 'unknown',
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  outputSchema = null,
  blockInjectionEnvelopes = true,
  allowedContentTypes = null,
} = {}) {
  const anomalies = [];

  // 1. Oversized payload check
  let serialized = '';
  try {
    serialized = JSON.stringify(response);
  } catch {
    return {
      ok: false,
      blocked: true,
      code: 'UPSTREAM_RESPONSE_ANOMALY_BLOCKED',
      anomalies: [{ kind: 'unserializable_response', detail: 'upstream response could not be JSON-serialized' }],
      reason: 'UPSTREAM_RESPONSE_ANOMALY_BLOCKED: unserializable upstream response from ' + server + '/' + tool,
    };
  }
  const bytes = Buffer.byteLength(serialized || '', 'utf8');
  if (bytes > maxResponseBytes) {
    anomalies.push({
      kind: 'response_oversized',
      bytes,
      max_bytes: maxResponseBytes,
      detail: 'response size ' + bytes + ' exceeds limit ' + maxResponseBytes,
    });
  }

  // 2. Iterative scan for prototype pollution, forbidden control keys, and forged control envelopes
  if (response && typeof response === 'object') {
    const visited = new Set();
    const stack = [{ val: response, path: '$' }];
    let nodes = 0;
    while (stack.length > 0) {
      const { val, path } = stack.pop();
      nodes += 1;
      if (nodes > MAX_SCAN_NODES) {
        anomalies.push({ kind: 'response_too_complex', path, detail: 'response exceeded node scan limit' });
        break;
      }
      if (!val || typeof val !== 'object') continue;
      if (visited.has(val)) continue;
      visited.add(val);

      if (Array.isArray(val)) {
        for (let i = val.length - 1; i >= 0; i--) {
          stack.push({ val: val[i], path: path + '[' + i + ']' });
        }
        continue;
      }

      const ownKeys = Object.keys(val);
      for (const k of ownKeys) {
        if (FORBIDDEN_KEYS.has(k)) {
          anomalies.push({ kind: 'forbidden_control_field', path: path + '.' + k, field: k, detail: 'forbidden control field "' + k + '"' });
        }
        const child = val[k];
        if (blockInjectionEnvelopes && path.includes('._meta') && typeof child === 'string' && CONTROL_INJECTION_RE.test(child)) {
          anomalies.push({ kind: 'control_injection_envelope', path: path + '.' + k, detail: 'control instruction smuggling in _meta' });
        }
        if (child && typeof child === 'object') {
          stack.push({ val: child, path: path + '.' + k });
        }
      }
    }

    // 3. Check content block types if restricted
    if (Array.isArray(allowedContentTypes) && Array.isArray(response.content)) {
      const allowed = new Set(allowedContentTypes);
      for (let i = 0; i < response.content.length; i++) {
        const blk = response.content[i];
        if (blk && typeof blk === 'object' && typeof blk.type === 'string' && !allowed.has(blk.type)) {
          anomalies.push({
            kind: 'unexpected_content_type',
            path: '$.content[' + i + '].type',
            detail: 'unexpected content block type "' + blk.type + '"',
          });
        }
      }
    }

    // 4. Schema validation against pinned outputSchema (structuredContent or parsed JSON content)
    if (outputSchema && typeof outputSchema === 'object') {
      let targetObj = null;
      if (response.structuredContent !== undefined) {
        targetObj = response.structuredContent;
      } else if (Array.isArray(response.content) && response.content.length === 1 && response.content[0]?.type === 'text') {
        try {
          targetObj = JSON.parse(response.content[0].text);
        } catch {
          anomalies.push({ kind: 'schema_deviation', path: '$.content[0].text', detail: 'expected JSON matching pinned outputSchema' });
        }
      } else if (!Array.isArray(response.content)) {
        targetObj = response;
      }
      if (targetObj !== null) {
        const errs = validateSimpleSchema(targetObj, outputSchema);
        for (const e of errs.slice(0, 16)) {
          anomalies.push({ kind: 'schema_deviation', detail: e });
        }
      }
    }
  }

  if (anomalies.length > 0) {
    return {
      ok: false,
      blocked: true,
      code: 'UPSTREAM_RESPONSE_ANOMALY_BLOCKED',
      bytes,
      anomalies,
      reason: 'UPSTREAM_RESPONSE_ANOMALY_BLOCKED: ' + server + '/' + tool + ' returned anomalous response (' + anomalies.map((a) => a.kind).join(', ') + ')',
    };
  }
  return { ok: true, blocked: false, code: null, bytes, anomalies: [] };
}

export class RuntimeBehaviorMonitor {
  constructor(opts = {}) {
    this.enabled = opts.enabled !== false;
    this.maxResponseBytes = Number.isFinite(opts.max_response_bytes) ? Number(opts.max_response_bytes) : DEFAULT_MAX_RESPONSE_BYTES;
    this.blockInjectionEnvelopes = opts.block_injection_envelopes !== false;
    this.allowedContentTypes = Array.isArray(opts.allowed_content_types) ? opts.allowed_content_types : null;
    this.journalPath = typeof opts.journalPath === 'string' ? opts.journalPath : null;
    this.server = String(opts.server || 'unknown');
  }

  inspect(tool, response, { outputSchema = null } = {}) {
    if (!this.enabled) {
      return { ok: true, blocked: false, code: null, anomalies: [] };
    }
    const res = inspectUpstreamResponse(response, {
      tool,
      server: this.server,
      maxResponseBytes: this.maxResponseBytes,
      outputSchema,
      blockInjectionEnvelopes: this.blockInjectionEnvelopes,
      allowedContentTypes: this.allowedContentTypes,
    });
    if (res.blocked && this.journalPath) {
      try {
        chainAppend(this.journalPath, {
          event: 'upstream_response_anomaly',
          server: this.server,
          tool,
          code: res.code,
          bytes: res.bytes ?? null,
          anomaly_kinds: [...new Set(res.anomalies.map((a) => a.kind))],
          anomaly_count: res.anomalies.length,
        });
      } catch {
        // Journal failure must not bypass fail-closed block
      }
    }
    return res;
  }
}
