// Safety settings of guard-broker.json: dlp, approval_ux (cooldown, after_hours), cumulative_budget and ifc for the actuate engine,
// and gate_safety for the MCP gate and the HTTP surface of the same workspace.
import { isAbsolute, normalize } from 'node:path';
import { parseIfcConfig } from './ifc-config.mjs';
import { canon } from '../canon.mjs';

export const BROKER_SAFETY_KEYS = Object.freeze(['dlp', 'approval_ux', 'cumulative_budget', 'ifc', 'gate_safety']);
const plain = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const bad = (where) => Object.assign(new Error('BROKER_SAFETY_CONFIG_BAD: ' + where), { code: 'BROKER_SAFETY_CONFIG_BAD', detail: where });
const only = (v, keys, where) => { if (!plain(v) || Object.keys(v).some((k) => !keys.includes(k))) throw bad(where); return v; };
const bool = (v, where) => { if (typeof v !== 'boolean') throw bad(where); return v; };
const int = (v, lo, hi, where) => { if (!Number.isInteger(v) || v < lo || v > hi) throw bad(where); return v; };
const oneOf = (v, list, where) => { if (!list.includes(v)) throw bad(where); return v; };
const absPath = (v, where) => { if (typeof v !== 'string' || v.includes('\0') || !isAbsolute(v) || normalize(v) !== v) throw bad(where); return v; };

function fields(v, spec, where, required = []) {
  only(v, Object.keys(spec), where);
  for (const r of required) if (!Object.hasOwn(v, r)) throw bad(where + '.' + r);
  const out = {};
  for (const [k, x] of Object.entries(v)) out[k] = spec[k](x, where + '.' + k);
  return out;
}
const enabled = (x, w) => bool(x, w);
const secs = (x, w) => int(x, 1, 30 * 86400, w);
const count = (x, w) => int(x, 1, 100000, w);
const hour = (x, w) => int(x, 0, 24, w);

const COOLDOWN = { enabled, window_s: secs, max_requests: count, scope_max_requests: count, cooldown_s: secs, multi_window: bool, witness_path: absPath };
const AFTER_HOURS = {
  enabled,
  timezone_offset_minutes: (x, w) => int(x, -840, 840, w),
  allowed_start_hour: hour,
  allowed_end_hour: hour,
  allowed_days: (x, w) => { if (!Array.isArray(x) || x.length > 7) throw bad(w); return x.map((d) => int(d, 0, 6, w)); },
  min_risk: (x, w) => oneOf(x, ['normal', 'high'], w),
  action: (x, w) => oneOf(x, ['deny'], w),
};
const MINIMIZATION = { enabled, max_risk: (x, w) => oneOf(x, ['low', 'normal'], w), max_auto_per_session: count };
const BUDGET = { enabled, max_cumulative: (x, w) => int(x, 1, Number.MAX_SAFE_INTEGER, w), window_s: secs, witness_path: absPath };
function afterHours(v, where) {
  const a = fields(v, AFTER_HOURS, where, ['enabled']);
  if ((a.allowed_start_hour ?? 9) === (a.allowed_end_hour ?? 18)) throw bad(where + '.allowed_end_hour');
  return a;
}
function budget(v, where) {
  const b = fields(v, BUDGET, where, ['enabled']);
  if (b.enabled && b.max_cumulative === undefined) throw bad(where + '.max_cumulative');
  return b;
}

/** gate_safety: the same shapes as gate.json's dlp, approval_ux and cumulative_budget */
function parseGateSafety(v) {
  const w = 'gate_safety';
  only(v, ['dlp', 'approval_ux', 'cumulative_budget'], w);
  const out = {};
  if (v.dlp !== undefined) out.dlp = fields(v.dlp, { mode: (x, at) => oneOf(x, ['block', 'sanitize'], at), check_pii: bool, witness_path: absPath }, w + '.dlp');
  if (v.approval_ux !== undefined) {
    const u = only(v.approval_ux, ['cooldown', 'after_hours', 'minimization'], w + '.approval_ux');
    const at = w + '.approval_ux.';
    out.approval_ux = {
      ...(u.cooldown !== undefined ? { cooldown: fields(u.cooldown, COOLDOWN, at + 'cooldown', ['enabled']) } : {}),
      ...(u.after_hours !== undefined ? { after_hours: afterHours(u.after_hours, at + 'after_hours') } : {}),
      ...(u.minimization !== undefined ? { minimization: fields(u.minimization, MINIMIZATION, at + 'minimization', ['enabled']) } : {}),
    };
  }
  if (v.cumulative_budget !== undefined) out.cumulative_budget = budget(v.cumulative_budget, w + '.cumulative_budget');
  return out;
}
const witnessesOf = (s) => [s?.dlp?.witness_path, s?.approval_ux?.cooldown?.witness_path, s?.cumulative_budget?.witness_path ?? s?.cumulative_budget?.witnessPath].filter((p) => typeof p === 'string' && p);

/** -> engine options {dlp?, approvalUx?, cumulativeBudget?}; throws BROKER_SAFETY_CONFIG_BAD */
export function parseBrokerSafety(cfg) {
  const out = {};
  const src = plain(cfg) ? cfg : {};
  if (src.dlp !== undefined) {
    const d = fields(src.dlp, { check_pii: bool, witness_path: absPath }, 'dlp');
    out.dlp = { enabled: true, mode: 'block', check_secrets: true, check_pii: d.check_pii === true, ...(d.witness_path ? { witness_path: d.witness_path } : {}) };
  }
  if (src.approval_ux !== undefined) {
    const u = only(src.approval_ux, ['cooldown', 'after_hours'], 'approval_ux');
    const ux = {};
    if (u.cooldown !== undefined) {
      ux.cooldown = fields(u.cooldown, COOLDOWN, 'approval_ux.cooldown', ['enabled']);
    }
    if (u.after_hours !== undefined) ux.after_hours = afterHours(u.after_hours, 'approval_ux.after_hours');
    out.approvalUx = ux;
  }
  if (src.cumulative_budget !== undefined) {
    const b = budget(src.cumulative_budget, 'cumulative_budget');
    const { witness_path, ...rest } = b;
    out.cumulativeBudget = { ...rest, ...(witness_path ? { witnessPath: witness_path } : {}) };
  }
  if (src.ifc !== undefined) {
    if (!plain(src.ifc)) throw bad('ifc');
    try { parseIfcConfig(src.ifc); } catch (e) { throw bad(e.detail ?? 'ifc'); }
    out.ifc = { ...src.ifc };
  }
  const gate = src.gate_safety !== undefined ? parseGateSafety(src.gate_safety) : null;
  const wit = [out.dlp?.witness_path, out.approvalUx?.cooldown?.witness_path, out.cumulativeBudget?.witnessPath, ...witnessesOf(gate)].filter(Boolean);
  if (new Set(wit).size !== wit.length) throw bad('witness_path shared');
  return out;
}

const conflict = (where) => Object.assign(new Error('SAFETY_CONFIG_CONFLICT: ' + where), { code: 'SAFETY_CONFIG_CONFLICT', detail: where + ' differs between gate.json and guard-broker.json gate_safety; set it in one of them' });
const same = (a, b) => canon(a) === canon(b);
const merged = (own, given, where) => {
  if (given === undefined) return own;
  if (own !== undefined && own !== null && !same(own, given)) throw conflict(where);
  return given;
};

/**
 * the dlp, approval_ux and cumulative_budget in force on the MCP gate and the HTTP surface: gate.json's own,
 * with guard-broker.json "gate_safety". fromBroker is what the pin must also cover (null when nothing comes from there).
 */
export function resolveGateSettings(cfg, broker) {
  const src = plain(broker) ? broker : {};
  const given = src.gate_safety !== undefined ? parseGateSafety(src.gate_safety) : null;
  if (!given) return { dlp: cfg.dlp, approval_ux: cfg.approval_ux, cumulative_budget: cfg.cumulative_budget, fromBroker: null };
  parseBrokerSafety(Object.fromEntries(BROKER_SAFETY_KEYS.filter((k) => src[k] !== undefined).map((k) => [k, src[k]])));
  let dlp = cfg.dlp, ux = cfg.approval_ux;
  if (given.dlp) {
    if (dlp !== undefined && dlp !== null && !plain(dlp)) throw conflict('dlp');
    const own = dlp ?? {};
    if (own.enabled === false || (typeof own.mode === 'string' && own.mode.toLowerCase() === 'off')) throw conflict('dlp');
    const keys = {};
    for (const [k, v] of Object.entries(given.dlp)) keys[k] = merged(k === 'mode' && typeof own[k] === 'string' ? own[k].toLowerCase() : own[k], v, 'dlp.' + k);
    dlp = { ...own, ...keys };
  }
  if (given.approval_ux) {
    if (ux !== undefined && ux !== null && !plain(ux)) throw conflict('approval_ux');
    const next = { ...(ux ?? {}) };
    for (const [k, v] of Object.entries(given.approval_ux)) next[k] = merged(next[k], v, 'approval_ux.' + k);
    ux = next;
  }
  const cb = merged(cfg.cumulative_budget, given.cumulative_budget, 'cumulative_budget');
  const res = { dlp, approval_ux: ux, cumulative_budget: cb, fromBroker: given };
  const gw = witnessesOf(res);
  if (new Set(gw).size !== gw.length || gw.some((p) => witnessesOf(src).includes(p) || p === src.kill_switch?.witness_path || p === cfg.kill_switch_witness_path)) throw bad('witness_path shared');
  return res;
}
