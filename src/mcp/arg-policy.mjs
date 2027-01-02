// Deterministic argument-level policy engine for the generic MCP gate (Phase 5A).
// Zero external dependencies. Fail-closed on config errors, type mismatches, non-finite numbers,
// prototype-pollution keys, and unknown operators.
import { SERVER_ID, TOOL_NAME, TIERS } from './gate-core.mjs';
import { enforceAssuranceFloor, ACTUATOR_ASSURANCE_MANIFEST, ASSURANCE_FLOOR_RANK, getActuatorAssurance, normalizeAssuranceLevel } from '../actuators/manifest.mjs';

/**
 * The actuator operation kind an argument policy is bound to: a top-level "op_kind", else "grant.op_kind"
 * (the form used by gate.json and the built-in presets). null when the policy names no operation kind.
 */
export function argPolicyOpKind(toolPolicy) {
  if (!toolPolicy || typeof toolPolicy !== 'object') return null;
  if (typeof toolPolicy.op_kind === 'string' && toolPolicy.op_kind) return toolPolicy.op_kind;
  if (toolPolicy.grant && typeof toolPolicy.grant === 'object' && typeof toolPolicy.grant.op_kind === 'string' && toolPolicy.grant.op_kind) return toolPolicy.grant.op_kind;
  return null;
}

/**
 * Startup check: a policy bound to a REGISTERED actuator may not configure any non-DENY outcome
 * (rule action, default_action APPROVE is fine only if at/above floor) below that actuator's 3-axis floor.
 * Throws ASSURANCE_DOWNGRADE_REJECTED. A grant.op_kind that names no registered actuator is an MCP-gate-local
 * grant label (the gate never executes an actuator), so no actuator floor applies to it.
 */
export function checkArgPolicyAssurance(toolPolicy, ctx = 'arg_rules') {
  const opKind = argPolicyOpKind(toolPolicy);
  if (!opKind || !Object.hasOwn(ACTUATOR_ASSURANCE_MANIFEST, opKind)) return { ok: true, op_kind: opKind, checked: false };
  const floor = getActuatorAssurance(opKind).floor;
  const check = (level, where) => {
    if (level === 'DENY' || level === 'TOOL_DEFAULT' || level === undefined || level === null) return;
    let norm;
    try { norm = normalizeAssuranceLevel(level); } catch { throw bad('MCP_ARG_POLICY_BAD', where + ': unknown level'); }
    if (ASSURANCE_FLOOR_RANK[norm] < ASSURANCE_FLOOR_RANK[floor]) {
      const e = bad('ASSURANCE_DOWNGRADE_REJECTED', where + ': "' + level + '" is below the 3-axis assurance floor "' + floor + '" of ' + opKind);
      throw e;
    }
  };
  for (const [i, r] of (Array.isArray(toolPolicy.rules) ? toolPolicy.rules : []).entries()) check(r && r.action, ctx + '.rules[' + i + '].action');
  check(toolPolicy.default_action, ctx + '.default_action');
  if (toolPolicy.axes_override !== undefined && toolPolicy.axes_override !== null) {
    try { enforceAssuranceFloor({ op_kind: opKind, requested_level: 'DENY', axes_override: toolPolicy.axes_override }); }
    catch (err) { throw bad(err.code || 'ASSURANCE_DOWNGRADE_REJECTED', ctx + '.axes_override weakens the 3-axis manifest of ' + opKind); }
  }
  return { ok: true, op_kind: opKind, checked: true, floor };
}

function assuranceDowngrade(toolPolicy, level) {
  const opKind = argPolicyOpKind(toolPolicy);
  if (!opKind || !Object.hasOwn(ACTUATOR_ASSURANCE_MANIFEST, opKind)) return null;
  if (level === 'DENY') return null;
  try {
    enforceAssuranceFloor({ op_kind: opKind, requested_level: level, axes_override: toolPolicy.axes_override ?? null });
    return null;
  } catch (err) {
    return { action: 'DENY', code: err.code || 'ASSURANCE_DOWNGRADE_REJECTED', rule_id: '_assurance_floor', reason: err.detail || ('outcome below the 3-axis assurance floor of ' + opKind), risk: 'HIGH' };
  }
}

export const POISONED_KEYS = Object.freeze(new Set(['__proto__', 'constructor', 'prototype']));
export const ARG_LIMITS = Object.freeze({
  maxDepth: 16,
  maxNodes: 1024,
  maxPathDepth: 8,
  maxGlobLen: 128,
  maxGlobStars: 8,
  maxGlobTextLen: 4096,
  maxRulesPerTool: 128,
});

const DEFAULT_ACTIONS = Object.freeze(['DENY', 'APPROVE', 'TOOL_DEFAULT']);
const RISKS = Object.freeze(['normal', 'HIGH']);
const RULE_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const SEG_RE = /^[A-Za-z0-9_-]{1,64}$/;
const OP_KIND_RE = /^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$/;
const TARGET_KIND_RE = /^[a-z][a-z0-9_.-]{0,31}$/;
const METRIC_RE = /^[a-z][a-z0-9_]{0,31}$/;
const UNIT_RE = /^[A-Za-z0-9_.-]{1,32}$/;

const NUMERIC_OPS = Object.freeze(new Set(['lt', 'lte', 'gt', 'gte', 'num_eq']));
const ALL_OPS = Object.freeze(new Set(['lt', 'lte', 'gt', 'gte', 'num_eq', 'eq', 'in', 'not_in', 'prefix', 'glob', 'contains']));

const bad = (code, detail) => Object.assign(Error(code + (detail ? ': ' + detail : '')), { code, detail });
const isPlainObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const isFiniteNum = (v) => typeof v === 'number' && Number.isFinite(v);
const normNum = (v) => (v === 0 ? 0 : v);

/** The first prototype-pollution key anywhere in parsed JSON arguments, or null. Iterative and without a size limit. */
export function findPoisonedKey(value) {
  const stack = [value];
  while (stack.length) {
    const v = stack.pop();
    if (v === null || typeof v !== 'object') continue;
    if (Array.isArray(v)) { for (const x of v) stack.push(x); continue; }
    for (const k of Object.getOwnPropertyNames(v)) {
      if (POISONED_KEYS.has(k)) return k;
      stack.push(v[k]);
    }
  }
  return null;
}

/** Check whether a raw object (e.g. from JSON.parse) contains prototype-pollution keys,
 *  non-finite numbers, or exceeds structural depth/node limits. */
export function inspectArgStructure(value, depth = 0, state = { nodes: 0 }) {
  if (depth > ARG_LIMITS.maxDepth) return { ok: false, code: 'MCP_ARG_SCHEMA_INVALID', reason: 'arguments exceed maximum nesting depth' };
  state.nodes += 1;
  if (state.nodes > ARG_LIMITS.maxNodes) return { ok: false, code: 'MCP_ARG_SCHEMA_INVALID', reason: 'arguments exceed maximum node count' };

  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return { ok: false, code: 'MCP_ARG_NON_FINITE_NUMBER', reason: 'non-finite number is not permitted' };
    return { ok: true };
  }
  if (value === null || typeof value !== 'object') return { ok: true };

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const r = inspectArgStructure(value[i], depth + 1, state);
      if (!r.ok) return r;
    }
    return { ok: true };
  }

  for (const k of Object.getOwnPropertyNames(value)) {
    if (POISONED_KEYS.has(k)) {
      return { ok: false, code: 'MCP_ARG_PROTOTYPE_POLLUTION', reason: 'forbidden prototype-pollution key: ' + k };
    }
    const r = inspectArgStructure(value[k], depth + 1, state);
    if (!r.ok) return r;
  }
  return { ok: true };
}

/** Validate a dot-separated field path (no empty segments, no poisoned keys, bounded depth). */
export function validatePath(path, ctx = 'path') {
  if (typeof path !== 'string' || !path.length || path.length > 256) throw bad('MCP_ARG_POLICY_BAD', ctx + ': invalid path');
  const segs = path.split('.');
  if (segs.length > ARG_LIMITS.maxPathDepth) throw bad('MCP_ARG_POLICY_BAD', ctx + ': path depth exceeds ' + ARG_LIMITS.maxPathDepth);
  for (const s of segs) {
    if (!SEG_RE.test(s) || POISONED_KEYS.has(s)) throw bad('MCP_ARG_POLICY_BAD', ctx + ': invalid path segment "' + s + '"');
  }
  return segs;
}

/** Safe own-property dot-path lookup; never traverses prototype chain. Returns { found, value }. */
export function getPathValue(obj, path) {
  const segs = typeof path === 'string' ? path.split('.') : path;
  let cur = obj;
  for (const s of segs) {
    if (POISONED_KEYS.has(s) || !isPlainObj(cur) || !Object.hasOwn(cur, s)) return { found: false, value: undefined };
    cur = cur[s];
  }
  return { found: true, value: cur };
}

/** Linear-time, zero-regex glob matcher supporting '*' and '?'. Immune to ReDoS. */
export function safeGlobMatch(pattern, text) {
  if (typeof pattern !== 'string' || typeof text !== 'string') return false;
  if (pattern.length > ARG_LIMITS.maxGlobLen || text.length > ARG_LIMITS.maxGlobTextLen) return false;
  let pi = 0;
  let ti = 0;
  let starPi = -1;
  let starTi = -1;
  while (ti < text.length) {
    if (pi < pattern.length && (pattern[pi] === '?' || pattern[pi] === text[ti])) {
      pi++;
      ti++;
    } else if (pi < pattern.length && pattern[pi] === '*') {
      starPi = pi++;
      starTi = ti;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      ti = ++starTi;
    } else {
      return false;
    }
  }
  while (pi < pattern.length && pattern[pi] === '*') pi++;
  return pi === pattern.length;
}

function validatePrimitive(v, ctx) {
  if (typeof v === 'string' || typeof v === 'boolean') return v;
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw bad('MCP_ARG_POLICY_BAD', ctx + ': non-finite number');
    return normNum(v);
  }
  throw bad('MCP_ARG_POLICY_BAD', ctx + ': expected string, boolean, or finite number');
}

function validateCondition(cond, ctx) {
  if (!isPlainObj(cond)) throw bad('MCP_ARG_POLICY_BAD', ctx + ': condition must be an object');
  const keys = Object.getOwnPropertyNames(cond);
  if (!keys.length) throw bad('MCP_ARG_POLICY_BAD', ctx + ': empty condition');
  const out = {};
  for (const op of keys) {
    if (POISONED_KEYS.has(op) || !ALL_OPS.has(op)) throw bad('MCP_ARG_POLICY_BAD', ctx + ': unknown operator "' + op + '"');
    const v = cond[op];
    if (NUMERIC_OPS.has(op)) {
      if (!isFiniteNum(v)) throw bad('MCP_ARG_POLICY_BAD', ctx + '.' + op + ': must be a finite number');
      out[op] = normNum(v);
    } else if (op === 'eq' || op === 'contains') {
      out[op] = validatePrimitive(v, ctx + '.' + op);
    } else if (op === 'in' || op === 'not_in') {
      if (!Array.isArray(v) || !v.length || v.length > 256) throw bad('MCP_ARG_POLICY_BAD', ctx + '.' + op + ': must be a non-empty array (max 256)');
      out[op] = v.map((item, idx) => validatePrimitive(item, ctx + '.' + op + '[' + idx + ']'));
    } else if (op === 'prefix') {
      if (typeof v !== 'string' || !v.length || v.length > 256) throw bad('MCP_ARG_POLICY_BAD', ctx + '.prefix: must be a non-empty string (max 256)');
      out[op] = v;
    } else if (op === 'glob') {
      if (typeof v !== 'string' || !v.length || v.length > ARG_LIMITS.maxGlobLen) throw bad('MCP_ARG_POLICY_BAD', ctx + '.glob: must be a non-empty string (max ' + ARG_LIMITS.maxGlobLen + ')');
      let stars = 0;
      for (let i = 0; i < v.length; i++) if (v[i] === '*') stars++;
      if (stars > ARG_LIMITS.maxGlobStars) throw bad('MCP_ARG_POLICY_BAD', ctx + '.glob: too many wildcards (max ' + ARG_LIMITS.maxGlobStars + ')');
      out[op] = v;
    }
  }
  return out;
}

function validateGrantBinding(g, ctx) {
  if (g === undefined) return undefined;
  if (!isPlainObj(g)) throw bad('MCP_ARG_POLICY_BAD', ctx + '.grant: must be an object');
  const allowed = new Set(['op_kind', 'target_kind', 'target_path', 'amount_path', 'unit', 'metric']);
  for (const k of Object.getOwnPropertyNames(g)) {
    if (POISONED_KEYS.has(k) || !allowed.has(k)) throw bad('MCP_ARG_POLICY_BAD', ctx + '.grant: unknown field "' + k + '"');
  }
  if (typeof g.op_kind !== 'string' || !OP_KIND_RE.test(g.op_kind)) throw bad('MCP_ARG_POLICY_BAD', ctx + '.grant.op_kind');
  if (typeof g.target_kind !== 'string' || !TARGET_KIND_RE.test(g.target_kind)) throw bad('MCP_ARG_POLICY_BAD', ctx + '.grant.target_kind');
  validatePath(g.target_path, ctx + '.grant.target_path');
  if (g.amount_path !== undefined) validatePath(g.amount_path, ctx + '.grant.amount_path');
  if (g.unit !== undefined && (typeof g.unit !== 'string' || !UNIT_RE.test(g.unit))) throw bad('MCP_ARG_POLICY_BAD', ctx + '.grant.unit');
  if (g.metric !== undefined && (typeof g.metric !== 'string' || !METRIC_RE.test(g.metric))) throw bad('MCP_ARG_POLICY_BAD', ctx + '.grant.metric');
  return {
    op_kind: g.op_kind,
    target_kind: g.target_kind,
    target_path: g.target_path,
    ...(g.amount_path !== undefined ? { amount_path: g.amount_path } : {}),
    ...(g.unit !== undefined ? { unit: g.unit } : {}),
    ...(g.metric !== undefined ? { metric: g.metric } : {}),
  };
}

/** Validate gate.json arg_rules strictly (fail-closed at config load / startup).
 *  Returns a normalized object (empty {} when arg_rules is omitted). */
export function checkArgRules(argRules) {
  if (argRules === undefined || argRules === null) return {};
  if (!isPlainObj(argRules)) throw bad('MCP_ARG_POLICY_BAD', 'arg_rules must be an object');
  const out = {};
  for (const key of Object.getOwnPropertyNames(argRules)) {
    if (POISONED_KEYS.has(key)) throw bad('MCP_ARG_POLICY_BAD', 'poisoned key in arg_rules');
    const slash = key.indexOf('/');
    if (slash <= 0 || slash !== key.lastIndexOf('/')) throw bad('MCP_ARG_POLICY_BAD', 'arg_rules key must be "server/tool": ' + key);
    const srv = key.slice(0, slash);
    const tool = key.slice(slash + 1);
    if (!SERVER_ID.test(srv) || !TOOL_NAME.test(tool)) throw bad('MCP_ARG_POLICY_BAD', 'invalid server/tool key: ' + key);

    const spec = argRules[key];
    if (!isPlainObj(spec)) throw bad('MCP_ARG_POLICY_BAD', key + ': must be an object');
    const allowedTop = new Set(['required_keys', 'forbidden_keys', 'allow_unknown_keys', 'allowed_keys', 'default_action', 'rules', 'grant', 'op_kind', 'axes_override', 'cumulative_budget']);
    for (const k of Object.getOwnPropertyNames(spec)) {
      if (POISONED_KEYS.has(k) || !allowedTop.has(k)) throw bad('MCP_ARG_POLICY_BAD', key + ': unknown field "' + k + '"');
    }

    const default_action = spec.default_action ?? 'DENY';
    if (!DEFAULT_ACTIONS.includes(default_action)) throw bad('MCP_ARG_POLICY_BAD', key + ': invalid default_action "' + default_action + '"');

    const checkKeyList = (arr, label) => {
      if (arr === undefined) return [];
      if (!Array.isArray(arr) || arr.length > 128) throw bad('MCP_ARG_POLICY_BAD', key + '.' + label + ': must be an array');
      return arr.map((p) => { validatePath(p, key + '.' + label); return p; });
    };
    const required_keys = checkKeyList(spec.required_keys, 'required_keys');
    const forbidden_keys = checkKeyList(spec.forbidden_keys, 'forbidden_keys');
    const allowed_keys = checkKeyList(spec.allowed_keys, 'allowed_keys');
    for (const ak of allowed_keys) {
      if (ak.includes('.')) throw bad('MCP_ARG_POLICY_BAD', key + '.allowed_keys: must be top-level key names, got "' + ak + '"');
    }

    const allow_unknown_keys = spec.allow_unknown_keys ?? true;
    if (typeof allow_unknown_keys !== 'boolean') throw bad('MCP_ARG_POLICY_BAD', key + '.allow_unknown_keys: must be boolean');

    if (!Array.isArray(spec.rules) || !spec.rules.length || spec.rules.length > ARG_LIMITS.maxRulesPerTool) {
      throw bad('MCP_ARG_POLICY_BAD', key + '.rules: must be a non-empty array (max ' + ARG_LIMITS.maxRulesPerTool + ')');
    }
    const seenIds = new Set();
    const rules = [];
    const inferredTopKeys = new Set();
    for (const rk of required_keys) inferredTopKeys.add(rk.split('.')[0]);
    for (const ak of allowed_keys) inferredTopKeys.add(ak);

    for (let i = 0; i < spec.rules.length; i++) {
      const r = spec.rules[i];
      const rctx = key + '.rules[' + i + ']';
      if (!isPlainObj(r)) throw bad('MCP_ARG_POLICY_BAD', rctx + ': must be an object');
      const allowedRuleFields = new Set(['id', 'action', 'when', 'risk', 'reason']);
      for (const f of Object.getOwnPropertyNames(r)) {
        if (POISONED_KEYS.has(f) || !allowedRuleFields.has(f)) throw bad('MCP_ARG_POLICY_BAD', rctx + ': unknown field "' + f + '"');
      }
      if (typeof r.id !== 'string' || !RULE_ID_RE.test(r.id)) throw bad('MCP_ARG_POLICY_BAD', rctx + '.id');
      if (seenIds.has(r.id)) throw bad('MCP_ARG_POLICY_BAD', rctx + ': duplicate rule id "' + r.id + '"');
      seenIds.add(r.id);
      if (!TIERS.includes(r.action)) throw bad('MCP_ARG_POLICY_BAD', rctx + '.action: must be ALLOW|LOGGED|APPROVE|DENY');
      const risk = r.risk ?? (r.action === 'DENY' ? 'HIGH' : 'normal');
      if (!RISKS.includes(risk)) throw bad('MCP_ARG_POLICY_BAD', rctx + '.risk: must be normal|HIGH');
      const reason = r.reason === undefined ? '' : r.reason;
      if (typeof reason !== 'string' || reason.length > 256) throw bad('MCP_ARG_POLICY_BAD', rctx + '.reason');
      if (!isPlainObj(r.when)) throw bad('MCP_ARG_POLICY_BAD', rctx + '.when: must be an object');
      const wKeys = Object.getOwnPropertyNames(r.when);
      if (!wKeys.length) throw bad('MCP_ARG_POLICY_BAD', rctx + '.when: must have at least one path');
      const when = {};
      for (const p of wKeys) {
        if (POISONED_KEYS.has(p)) throw bad('MCP_ARG_POLICY_BAD', rctx + '.when: poisoned key');
        const segs = validatePath(p, rctx + '.when.' + p);
        inferredTopKeys.add(segs[0]);
        when[p] = validateCondition(r.when[p], rctx + '.when.' + p);
      }
      rules.push({ id: r.id, action: r.action, risk, ...(reason ? { reason } : {}), when });
    }

    if (allow_unknown_keys === false && inferredTopKeys.size === 0) {
      throw bad('MCP_ARG_POLICY_BAD', key + ': allow_unknown_keys=false requires allowed_keys or rule paths');
    }

    const grant = validateGrantBinding(spec.grant, key);
    let cumulative_budget;
    if (spec.cumulative_budget !== undefined) {
      if (!isPlainObj(spec.cumulative_budget)) throw bad('MCP_ARG_POLICY_BAD', key + '.cumulative_budget: must be an object');
      const cbAllowed = new Set(['max_cumulative', 'window_s', 'field']);
      for (const ck of Object.getOwnPropertyNames(spec.cumulative_budget)) {
        if (POISONED_KEYS.has(ck) || !cbAllowed.has(ck)) throw bad('MCP_ARG_POLICY_BAD', key + '.cumulative_budget: unknown field "' + ck + '"');
      }
      if (!isFiniteNum(spec.cumulative_budget.max_cumulative) || spec.cumulative_budget.max_cumulative <= 0) {
        throw bad('MCP_ARG_POLICY_BAD', key + '.cumulative_budget.max_cumulative: must be a positive finite number');
      }
      if (spec.cumulative_budget.window_s !== undefined && (!isFiniteNum(spec.cumulative_budget.window_s) || spec.cumulative_budget.window_s <= 0)) {
        throw bad('MCP_ARG_POLICY_BAD', key + '.cumulative_budget.window_s: must be a positive finite number');
      }
      if (spec.cumulative_budget.field !== undefined) {
        validatePath(spec.cumulative_budget.field, key + '.cumulative_budget.field');
      }
      cumulative_budget = {
        max_cumulative: normNum(spec.cumulative_budget.max_cumulative),
        ...(spec.cumulative_budget.window_s !== undefined ? { window_s: normNum(spec.cumulative_budget.window_s) } : {}),
        ...(spec.cumulative_budget.field !== undefined ? { field: spec.cumulative_budget.field } : {}),
      };
    }
    if (spec.op_kind !== undefined && (typeof spec.op_kind !== 'string' || !/^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/.test(spec.op_kind))) {
      throw bad('MCP_ARG_POLICY_BAD', key + '.op_kind: must be an operation kind');
    }
    if (spec.op_kind !== undefined && grant && grant.op_kind !== spec.op_kind) {
      throw bad('MCP_ARG_POLICY_BAD', key + ': op_kind and grant.op_kind disagree');
    }

    checkArgPolicyAssurance({ ...spec, rules, default_action, ...(grant ? { grant } : {}) }, key);

    out[key] = {
      ...(spec.op_kind !== undefined ? { op_kind: spec.op_kind } : {}),
      ...(spec.axes_override !== undefined ? { axes_override: spec.axes_override } : {}),
      ...(required_keys.length ? { required_keys } : {}),
      ...(forbidden_keys.length ? { forbidden_keys } : {}),
      allow_unknown_keys,
      ...(allowed_keys.length ? { allowed_keys } : {}),
      default_action,
      ...(grant ? { grant } : {}),
      ...(cumulative_budget ? { cumulative_budget } : {}),
      rules,
    };
  }
  return out;
}

/** Extract normalized arg_rules entries for one server (null if none, preserving legacy policySha256). */
export function argRulesForServer(argRules, server) {
  if (!isPlainObj(argRules)) return null;
  const prefix = server + '/';
  const keys = Object.keys(argRules).filter((k) => k.startsWith(prefix)).sort();
  if (!keys.length) return null;
  const out = {};
  for (const k of keys) out[k] = argRules[k];
  return out;
}

function matchCondition(val, cond) {
  for (const [op, rhs] of Object.entries(cond)) {
    if (NUMERIC_OPS.has(op)) {
      if (!isFiniteNum(val)) return false;
      const n = normNum(val);
      if (op === 'lt' && !(n < rhs)) return false;
      if (op === 'lte' && !(n <= rhs)) return false;
      if (op === 'gt' && !(n > rhs)) return false;
      if (op === 'gte' && !(n >= rhs)) return false;
      if (op === 'num_eq' && !(n === rhs)) return false;
    } else if (op === 'eq') {
      if (typeof rhs === 'number') {
        if (!isFiniteNum(val) || normNum(val) !== rhs) return false;
      } else if (val !== rhs) {
        return false;
      }
    } else if (op === 'in') {
      if (Array.isArray(val)) {
        if (!val.length) return false;
        for (const item of val) {
          const hit = rhs.some((x) => (typeof x === 'number' ? isFiniteNum(item) && normNum(item) === x : item === x));
          if (!hit) return false;
        }
      } else {
        const hit = rhs.some((x) => (typeof x === 'number' ? isFiniteNum(val) && normNum(val) === x : val === x));
        if (!hit) return false;
      }
    } else if (op === 'not_in') {
      if (Array.isArray(val)) {
        for (const item of val) {
          const hit = rhs.some((x) => (typeof x === 'number' ? isFiniteNum(item) && normNum(item) === x : item === x));
          if (hit) return false;
        }
      } else {
        const hit = rhs.some((x) => (typeof x === 'number' ? isFiniteNum(val) && normNum(val) === x : val === x));
        if (hit) return false;
      }
    } else if (op === 'prefix') {
      if (typeof val !== 'string' || !val.startsWith(rhs)) return false;
    } else if (op === 'glob') {
      if (typeof val !== 'string' || !safeGlobMatch(rhs, val)) return false;
    } else if (op === 'contains') {
      if (!Array.isArray(val)) return false;
      const hit = val.some((item) => (typeof rhs === 'number' ? isFiniteNum(item) && normNum(item) === rhs : item === rhs));
      if (!hit) return false;
    } else {
      return false;
    }
  }
  return true;
}

function ruleMatches(rule, args) {
  for (const [path, cond] of Object.entries(rule.when)) {
    const { found, value } = getPathValue(args, path);
    if (!found) return false;
    if (!matchCondition(value, cond)) return false;
  }
  return true;
}

/**
 * Deterministically evaluate a tool's argument policy against incoming arguments.
 * Evaluation precedence:
 *   1. Structural, depth/node, prototype-pollution, and non-finite-number guards (fail-closed DENY)
 *   2. Schema guards: forbidden_keys -> required_keys -> allow_unknown_keys=false (fail-closed DENY)
 *   3. Explicit DENY rules in declared order (DENY overrides)
 *   4. Non-DENY rules (ALLOW | LOGGED | APPROVE) in declared order (first match wins)
 *   5. No-match default_action (defaults to fail-closed DENY)
 */
export function evaluateArgPolicy(toolPolicy, args, baseTier = 'DENY') {
  if (!isPlainObj(args)) {
    return { action: 'DENY', code: 'MCP_ARG_SCHEMA_INVALID', rule_id: '_schema', reason: 'arguments must be a JSON object', risk: 'HIGH' };
  }

  // Step 1: Structural & pollution guards
  const st = inspectArgStructure(args);
  if (!st.ok) {
    return { action: 'DENY', code: st.code, rule_id: '_guard', reason: st.reason, risk: 'HIGH' };
  }

  // Step 2: Schema guards
  for (const fk of toolPolicy.forbidden_keys ?? []) {
    if (getPathValue(args, fk).found) {
      return { action: 'DENY', code: 'MCP_ARG_FORBIDDEN_KEY', rule_id: '_schema_forbidden', reason: 'forbidden argument key: ' + fk, risk: 'HIGH' };
    }
  }
  for (const rk of toolPolicy.required_keys ?? []) {
    const r = getPathValue(args, rk);
    if (!r.found || r.value === undefined) {
      return { action: 'DENY', code: 'MCP_ARG_MISSING_REQUIRED_KEY', rule_id: '_schema_required', reason: 'missing required argument key: ' + rk, risk: 'HIGH' };
    }
  }
  if (toolPolicy.allow_unknown_keys === false) {
    const allowed = new Set();
    if (toolPolicy.allowed_keys && toolPolicy.allowed_keys.length) {
      for (const k of toolPolicy.allowed_keys) allowed.add(k);
    } else {
      for (const rk of toolPolicy.required_keys ?? []) allowed.add(rk.split('.')[0]);
      for (const r of toolPolicy.rules) {
        for (const p of Object.keys(r.when)) allowed.add(p.split('.')[0]);
      }
    }
    for (const k of Object.getOwnPropertyNames(args)) {
      if (!allowed.has(k)) {
        return { action: 'DENY', code: 'MCP_ARG_UNKNOWN_KEY', rule_id: '_schema_unknown', reason: 'unknown argument key rejected in strict schema mode: ' + k, risk: 'HIGH' };
      }
    }
  }

  // Step 3: Explicit DENY rules first
  for (const rule of toolPolicy.rules) {
    if (rule.action !== 'DENY') continue;
    if (ruleMatches(rule, args)) {
      return {
        action: 'DENY',
        code: 'MCP_ARG_RULE_DENIED',
        rule_id: rule.id,
        reason: rule.reason || ('denied by argument rule ' + rule.id),
        risk: rule.risk || 'HIGH',
      };
    }
  }

  // Step 4: Ordered non-DENY rules (top-to-bottom first match)
  for (const rule of toolPolicy.rules) {
    if (rule.action === 'DENY') continue;
    if (ruleMatches(rule, args)) {
      const dg = assuranceDowngrade(toolPolicy, rule.action);
      if (dg) return { ...dg, rule_id: rule.id };
      return {
        action: rule.action,
        code: null,
        rule_id: rule.id,
        reason: rule.reason || ('matched argument rule ' + rule.id),
        risk: rule.risk || 'normal',
      };
    }
  }

  // Step 5: No-match fallback (fail-closed)
  const da = toolPolicy.default_action ?? 'DENY';
  if (da === 'APPROVE') {
    const dgA = assuranceDowngrade(toolPolicy, 'APPROVE');
    if (dgA) return dgA;
    return { action: 'APPROVE', code: null, rule_id: '_default_action', reason: 'no argument rule matched; default requires owner approval', risk: 'normal' };
  }
  if (da === 'TOOL_DEFAULT' && TIERS.includes(baseTier)) {
    const dgT = assuranceDowngrade(toolPolicy, baseTier);
    if (dgT) return dgT;
    return {
      action: baseTier,
      code: baseTier === 'DENY' ? 'MCP_TOOL_DENIED' : null,
      rule_id: '_tool_default',
      reason: 'no argument rule matched; fell back to tool default (' + baseTier + ')',
      risk: baseTier === 'DENY' ? 'HIGH' : 'normal',
    };
  }
  return { action: 'DENY', code: 'MCP_ARG_NO_MATCH_DENIED', rule_id: '_default_deny', reason: 'no argument rule matched (fail-closed DENY)', risk: 'HIGH' };
}

/**
 * Wave 3 (L3-01): Evaluate argument policy AND enforce stateful cumulative budget across calls
 * so split-transaction structuring (e.g. 4900 x 5 under a 5000 single-call limit) cannot bypass thresholds.
 */
export function evaluateArgPolicyWithBudget(toolPolicy, args, baseTier = 'DENY', {
  budgetTracker = null,
  principal = 'unknown',
  scope = 'unknown',
  nowMs = Date.now(),
  record = true,
  deferred = null,
  minimized = false,
} = {}) {
  const res = evaluateArgPolicy(toolPolicy, args, baseTier);
  // a minimized approval runs without a card, so it is charged like an automatic call
  if (!budgetTracker || !budgetTracker.enabled || res.action === 'DENY' || (res.action === 'APPROVE' && !minimized)) {
    return res;
  }
  const matchedRule = Array.isArray(toolPolicy?.rules)
    ? toolPolicy.rules.find((r) => r.id === res.rule_id)
    : null;
  const declared = typeof toolPolicy?.cumulative_budget?.field === 'string' ? toolPolicy.cumulative_budget.field : null;
  if (!declared && (!matchedRule || !matchedRule.when)) return res;

  for (const [path, cond] of declared ? [[declared, null]] : Object.entries(matchedRule.when)) {
    let singleMax = 0;
    if (!declared) {
      if (!cond || typeof cond !== 'object') continue;
      singleMax = Number.isFinite(cond.lte) ? cond.lte : (Number.isFinite(cond.lt) ? cond.lt : null);
      if (singleMax === null || singleMax <= 0) continue;
    }
    const { found, value } = getPathValue(args, path);
    if (!found || !isFiniteNum(value) || value < 0) {
      if (declared) return { action: 'DENY', code: 'BUDGET_AMOUNT_INVALID', rule_id: '_cumulative_budget', reason: 'cumulative budget field is missing or not a non-negative number', risk: 'HIGH' };
      continue;
    }
    const maxCumulative = Number.isFinite(toolPolicy?.cumulative_budget?.max_cumulative)
      ? Number(toolPolicy.cumulative_budget.max_cumulative)
      : (Number.isFinite(budgetTracker.defaultMaxCumulative)
          ? budgetTracker.defaultMaxCumulative
          : singleMax * budgetTracker.defaultMultiplier);
    const windowMs = Number.isFinite(toolPolicy?.cumulative_budget?.window_s)
      ? Number(toolPolicy.cumulative_budget.window_s) * 1000
      : null;
    const charge = {
      principal,
      scope,
      field: path,
      amount: normNum(value),
      maxCumulative,
      windowMs,
      nowMs,
      record: deferred ? false : record,
    };
    const chk = budgetTracker.checkAndRecord(charge);
    if (deferred && !chk.blocked) deferred.push(() => {
      const r = budgetTracker.checkAndRecord({ ...charge, record: true, releasable: true });
      return r.charge ? { ...r, release: () => budgetTracker.release(r.charge) } : r;
    });
    if (chk.blocked) {
      return {
        action: 'DENY',
        code: chk.code,
        rule_id: '_cumulative_budget',
        reason: chk.reason,
        risk: 'HIGH',
        current_total: chk.current_total,
        projected_total: chk.projected_total,
        max_cumulative: chk.max_cumulative,
      };
    }
  }
  return res;
}

/** records the budget charges deferred by evaluateArgPolicyWithBudget; null, or the blocking result. taken collects their releases. */
export function commitBudget(deferred, taken = []) {
  for (const c of deferred.splice(0)) { const r = c(); if (r.blocked) return r; if (r.release) taken.push(r.release); }
  return null;
}
