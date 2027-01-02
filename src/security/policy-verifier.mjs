// Static checks of a gate policy (gate.json "classes", "arg_rules", "memory" and "cumulative_budget", or a bare arg_rules map).
// Errors are configurations that cannot be read one way or that silently disable a protection; everything else is a warning.
import { checkClasses, classify } from '../mcp/gate-core.mjs';
import { checkArgRules, argPolicyOpKind, safeGlobMatch } from '../mcp/arg-policy.mjs';
import { checkMemory } from '../mcp/memory-ops.mjs';
import { checkRemoteApproval } from '../mcp/remote-card.mjs';
import { isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';

const plain = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const RANK = { ALLOW: 0, LOGGED: 1, APPROVE: 2, DENY: 3 };
const NUM = ['lt', 'lte', 'gt', 'gte', 'num_eq'];

/** keys repeated within one object of a JSON text: [{path, key}] */
export function duplicateJsonKeys(text) {
  const out = [], stack = [];
  const re = /"(?:[^"\\]|\\.)*"|[{}\[\]:]/g;
  let m, last = null;
  while ((m = re.exec(text))) {
    const t = m[0];
    if (t === '{' || t === '[') stack.push({ obj: t === '{', keys: new Set(), name: stack.length && stack.at(-1).obj ? stack.at(-1).cur : null, cur: null });
    else if (t === '}' || t === ']') stack.pop();
    else if (t === ':') {
      const s = stack.at(-1), k = JSON.parse(last);
      if (s.keys.has(k)) out.push({ path: stack.slice(1).map((x) => x.name ?? '[]').join('.') || '<root>', key: k });
      s.keys.add(k); s.cur = k;
    } else last = t;
  }
  return out;
}

const has = (c, k) => Object.hasOwn(c, k);
function range(c) {
  let lo = -Infinity, hi = Infinity, loX = false, hiX = false;
  if (has(c, 'gt')) { lo = c.gt; loX = true; }
  if (has(c, 'gte') && c.gte > lo) { lo = c.gte; loX = false; }
  if (has(c, 'lt')) { hi = c.lt; hiX = true; }
  if (has(c, 'lte') && c.lte < hi) { hi = c.lte; hiX = false; }
  for (const e of [c.num_eq, typeof c.eq === 'number' ? c.eq : undefined]) {
    if (e === undefined) continue;
    const inside = (loX ? e > lo : e >= lo) && (hiX ? e < hi : e <= hi);
    if (!inside) return { empty: true };
    lo = hi = e; loX = hiX = false;
  }
  return { lo, hi, loX, hiX, empty: lo > hi || (lo === hi && (loX || hiX)) };
}
const numeric = (c) => NUM.some((k) => has(c, k));
const text = (c) => has(c, 'prefix') || has(c, 'glob');

/** true when no value can satisfy all operators of one condition */
function impossible(c) {
  if (numeric(c) && (text(c) || has(c, 'contains'))) return true;
  if (has(c, 'contains') && (text(c) || has(c, 'eq'))) return true;
  if (has(c, 'eq') && (numeric(c) || text(c) || has(c, 'in') || has(c, 'not_in'))) {
    const v = c.eq;
    if (numeric(c) && typeof v !== 'number') return true;
    if (text(c) && typeof v !== 'string') return true;
    if (has(c, 'prefix') && !v.startsWith(c.prefix)) return true;
    if (has(c, 'glob') && !safeGlobMatch(c.glob, v)) return true;
    if (has(c, 'in') && !c.in.includes(v)) return true;
    if (has(c, 'not_in') && c.not_in.includes(v)) return true;
  }
  if ((numeric(c) || typeof c.eq === 'number') && range(c).empty) return true;
  if (has(c, 'in')) {
    const fits = c.in.filter((v) => !(c.not_in?.includes(v)) && (!numeric(c) || (typeof v === 'number' && !range({ ...c, eq: v }).empty))
      && (!has(c, 'prefix') || (typeof v === 'string' && v.startsWith(c.prefix))) && (!has(c, 'glob') || (typeof v === 'string' && safeGlobMatch(c.glob, v))));
    if (!fits.length) return true;
  }
  if (has(c, 'prefix') && has(c, 'glob')) {
    const head = c.glob.split(/[*?]/)[0];
    if (!head.startsWith(c.prefix) && !c.prefix.startsWith(head)) return true;
    if (head === c.glob && !c.glob.startsWith(c.prefix)) return true;
  }
  if (has(c, 'not_in') && has(c, 'num_eq') && c.not_in.includes(c.num_eq)) return true;
  return false;
}
const same = (a, b) => JSON.stringify(Object.keys(a).sort().map((k) => [k, a[k]])) === JSON.stringify(Object.keys(b).sort().map((k) => [k, b[k]]));
/** true when every value satisfying a also satisfies b (a conservative test) */
function implies(a, b) {
  for (const [op, v] of Object.entries(b)) {
    if (has(a, op) && JSON.stringify(a[op]) === JSON.stringify(v)) continue;
    if (has(a, 'eq') && (NUM.includes(op) ? typeof a.eq === 'number' && !range({ [op]: v, num_eq: a.eq }).empty
      : op === 'in' ? v.includes(a.eq) : op === 'not_in' ? !v.includes(a.eq) : op === 'prefix' ? typeof a.eq === 'string' && a.eq.startsWith(v)
      : op === 'glob' ? typeof a.eq === 'string' && safeGlobMatch(v, a.eq) : false)) continue;
    if (NUM.includes(op) && (numeric(a) || typeof a.eq === 'number')) {
      const x = range(a), y = range(b);
      if (x.empty || y.empty) return false;
      const loOk = x.lo > y.lo || (x.lo === y.lo && (!y.loX || x.loX)), hiOk = x.hi < y.hi || (x.hi === y.hi && (!y.hiX || x.hiX));
      if (loOk && hiOk) continue;
    }
    if (op === 'in' && has(a, 'in') && a.in.every((x) => v.includes(x))) continue;
    if (op === 'prefix' && has(a, 'prefix') && a.prefix.startsWith(v)) continue;
    return false;
  }
  return true;
}
const covers = (wide, narrow) => Object.entries(wide.when).every(([p, c]) => has(narrow.when, p) && implies(narrow.when[p], c));
const under = (p, k) => p === k || p.startsWith(k + '.');

function checkTool(key, t, err, warn) {
  const at = (r) => key + '.rules.' + r.id;
  const op = argPolicyOpKind(t);
  if (op && isOutOfScopeHardDeny(op)) warn('HARD_DENY_OPERATION', key, 'bound to ' + op + ', which is always refused');
  const forbidden = t.forbidden_keys ?? [], required = t.required_keys ?? [];
  for (const r of required) {
    if (forbidden.some((f) => under(r, f))) err('SCHEMA_CONTRADICTION', key, r + ' is both required and forbidden, so every call is refused');
    else if (!t.allow_unknown_keys && t.allowed_keys?.length && !t.allowed_keys.includes(r.split('.')[0])) err('SCHEMA_CONTRADICTION', key, 'required key ' + r + ' is not in allowed_keys, so every call is refused');
  }
  if (t.allow_unknown_keys && t.allowed_keys?.length) warn('IGNORED_SETTING', key + '.allowed_keys', 'has no effect unless allow_unknown_keys is false');
  const live = [];
  for (const r of t.rules) {
    const dead = Object.entries(r.when).find(([, c]) => impossible(c))?.[0]
      ?? Object.keys(r.when).find((p) => forbidden.some((f) => under(p, f)) || (!t.allow_unknown_keys && t.allowed_keys?.length && !t.allowed_keys.includes(p.split('.')[0])));
    if (dead) {
      (r.action === 'DENY' ? err : warn)('UNREACHABLE_RULE', at(r), 'can never match because of ' + dead + (r.action === 'DENY' ? ', so this DENY never applies' : ''));
      continue;
    }
    if (r.action === 'DENY') {
      const twin = live.find((o) => o.action === 'DENY' && covers(o, r));
      if (twin) warn('SHADOWED_RULE', at(r), 'is already covered by DENY rule ' + twin.id);
    } else {
      const by = t.rules.find((o) => o.action === 'DENY' && covers(o, r)) ?? live.find((o) => o.action !== 'DENY' && covers(o, r));
      if (by) warn(Object.keys(by.when).length === Object.keys(r.when).length && Object.keys(r.when).every((p) => has(by.when, p) && same(by.when[p], r.when[p])) && by.action !== r.action ? 'RULE_CONTRADICTION' : 'SHADOWED_RULE',
        at(r), 'never applies: rule ' + by.id + ' (' + by.action + ') matches first');
      if (r.risk === 'HIGH' && (r.action === 'ALLOW' || r.action === 'LOGGED')) warn('HIGH_RISK_AUTO', at(r), 'runs a HIGH risk call without approval');
    }
    live.push(r);
  }
  if (t.grant && !t.rules.some((r) => r.action === 'APPROVE') && t.default_action === 'DENY') warn('IGNORED_SETTING', key + '.grant', 'is only used for calls that would need APPROVE');
}

/**
 * verify a gate policy. rulesOnly: read the argument as a bare arg_rules map (presets and --arg-rules files).
 * raw: the JSON text it was parsed from, checked for repeated keys.
 * -> {ok, errors:[{code,at,message}], warnings:[...]}
 */
export function verifyPolicy(policy, { raw = null, rulesOnly = false } = {}) {
  const errors = [], warnings = [];
  const err = (code, at, message) => errors.push({ code, at, message });
  const warn = (code, at, message) => warnings.push({ code, at, message });
  const done = () => ({ ok: !errors.length, errors, warnings });
  if (typeof raw === 'string') for (const d of duplicateJsonKeys(raw)) err('DUPLICATE_JSON_KEY', d.path, 'key ' + d.key + ' appears twice; only the last one would count');
  if (!plain(policy)) { err('INVALID_POLICY', '<root>', 'a policy must be a JSON object'); return done(); }
  const structural = (at, fn) => { try { return fn(); } catch (e) { err(e?.code ?? 'INVALID_POLICY', at, e?.detail ?? String(e?.message ?? e)); return undefined; } };
  const classes = rulesOnly ? null : structural('classes', () => checkClasses(policy.classes));
  const rules = structural('arg_rules', () => checkArgRules(rulesOnly ? policy : policy.arg_rules));
  if (rules) for (const [k, t] of Object.entries(rules)) checkTool(k, t, err, warn);
  if (rulesOnly) return done();
  structural('remote_approval', () => checkRemoteApproval(policy.remote_approval));
  if (classes) {
    const keys = Object.keys(classes).filter((k) => k !== '*');
    const folded = new Map();
    for (const k of keys) {
      const f = k.toLowerCase();
      if (folded.has(f)) warn('CASE_ONLY_DIFFERENCE', 'classes.' + k, 'differs from ' + folded.get(f) + ' only in letter case'); else folded.set(f, k);
      for (const w of keys) {
        if (w === k || !w.endsWith('*') || !k.startsWith(w.slice(0, -1))) continue;
        if (RANK[classes[w]] > RANK[classes[k]]) { warn('SHADOWED_CLASS', 'classes.' + k, classes[k] + ' never applies: ' + w + ' sets ' + classes[w]); break; }
      }
    }
    for (const k of Object.keys(rules ?? {})) {
      const i = k.indexOf('/');
      const c = classify(classes, k.slice(0, i), k.slice(i + 1));
      if (c.tier === 'DENY') warn('UNUSED_ARG_RULES', k, 'classes ' + (c.code === 'MCP_TOOL_UNKNOWN' ? 'do not name' : 'deny') + ' this tool, so its argument rules are never read');
    }
    if (policy.memory !== undefined) {
      const known = plain(policy.upstreams) ? { ...policy.upstreams } : {};
      for (const k of keys) known[k.split('/')[0]] ??= null;
      const mem = structural('memory', () => checkMemory(policy.memory, known));
      for (const [s, m] of Object.entries(mem ?? {})) if (m.secret_scan === 'off') warn('PROTECTION_OFF', 'memory.' + s + '.secret_scan', 'memory writes are not scanned for secrets');
    }
  }
  const cb = policy.cumulative_budget;
  if (cb !== undefined && cb !== null) {
    if (!plain(cb)) err('INVALID_BUDGET', 'cumulative_budget', 'must be an object');
    else {
      for (const k of ['max_cumulative', 'window_s', 'single_call_multiplier']) {
        const v = cb[k];
        if (v === undefined || v === null) continue;
        const n = k === 'window_s' && typeof v === 'string' && v.trim() ? Number(v) : v;
        if (!(typeof n === 'number' && Number.isFinite(n) && (k === 'max_cumulative' ? n >= 0 : n > 0))) err('INVALID_BUDGET', 'cumulative_budget.' + k, k === 'max_cumulative' ? 'must be a number of 0 or more' : 'must be a positive number');
      }
      if (cb.enabled === false) warn('PROTECTION_OFF', 'cumulative_budget.enabled', 'the cumulative budget is off');
    }
  }
  if (policy.dlp === false || (plain(policy.dlp) && (policy.dlp.enabled === false || String(policy.dlp.mode).toLowerCase() === 'off'))) warn('PROTECTION_OFF', 'dlp', 'outbound data-leak checks are off');
  if (policy.output_fence === false) warn('PROTECTION_OFF', 'output_fence', 'tool output is passed on unfenced');
  if (policy.mode === 'shadow') warn('SHADOW_MODE', 'mode', 'calls are observed and not enforced');
  return done();
}

/** throws the code of the first error; returns the warnings */
export function assertPolicy(policy, opts) {
  const r = verifyPolicy(policy, opts);
  if (r.ok) return r.warnings;
  const e = r.errors[0];
  const detail = r.errors.slice(0, 5).map((x) => x.at + ': ' + x.message).join('; ') + (r.errors.length > 5 ? ' (+' + (r.errors.length - 5) + ' more)' : '');
  throw Object.assign(new Error(e.code + ': ' + detail), { code: e.code, detail, errors: r.errors, warnings: r.warnings });
}

export const describeWarning = (w) => w.code + ' ' + w.at + ': ' + w.message;
