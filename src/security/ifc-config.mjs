// The "ifc" settings of gate.json and guard-broker.json. Tracking is on unless enabled is false.
export const IFC_DEFAULT_TTL_S = 3600;
export const IFC_TTL_UNBOUNDED = 'unbounded';
const obj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const bad = (k) => { const detail = 'ifc' + (k ? '.' + k : ''); return Object.assign(Error('IFC_CONFIG_BAD: ' + detail), { code: 'IFC_CONFIG_BAD', detail }); };

const LIST_KEYS = ['sensitive_tools', 'untrusted_tools', 'egress_tools', 'internal_tools'];
const BOOL_KEYS = ['enabled', 'track_output', 'block_confidential_egress', 'block_untrusted_promotion', 'auto_classify'];
// accepted from earlier configurations; no entry passes a path, so it has no effect
const OLD_KEYS = ['sensitive_paths'];

export function parseIfcConfig(raw) {
  if (raw === undefined || raw === null) raw = {};
  if (!obj(raw)) throw bad('');
  for (const k of Object.keys(raw)) if (![...LIST_KEYS, ...BOOL_KEYS, ...OLD_KEYS, 'ttl_s'].includes(k)) throw bad(k);
  for (const k of BOOL_KEYS) if (raw[k] !== undefined && typeof raw[k] !== 'boolean') throw bad(k);
  for (const k of [...LIST_KEYS, ...OLD_KEYS]) if (raw[k] !== undefined && !(Array.isArray(raw[k]) && raw[k].length <= 1000 && raw[k].every((x) => typeof x === 'string' && x.length > 0 && x.length <= 256))) throw bad(k);
  // enabled:true without ttl_s is the earlier opt-in form, whose labels never expired and whose sources were also guessed by name
  const earlier = raw.enabled === true && raw.ttl_s === undefined;
  const ttl = raw.ttl_s ?? (earlier ? IFC_TTL_UNBOUNDED : IFC_DEFAULT_TTL_S);
  if (raw.ttl_s === null || (ttl !== IFC_TTL_UNBOUNDED && (!Number.isInteger(ttl) || ttl < 60 || ttl > 30 * 86400))) throw bad('ttl_s');
  return Object.freeze({
    enabled: raw.enabled !== false, ttl_ms: ttl === IFC_TTL_UNBOUNDED ? null : ttl * 1000, track_output: raw.track_output !== false,
    block_secret: raw.block_confidential_egress !== false, block_untrusted: raw.block_untrusted_promotion !== false,
    auto_egress: raw.auto_classify !== false, earlier_sources: earlier && raw.auto_classify !== false,
    ...Object.fromEntries(LIST_KEYS.map((k) => [k, Object.freeze([...new Set(raw[k] ?? [])].sort())])),
  });
}

const union = (a, b) => Object.freeze([...new Set([...a, ...b])].sort());
/** the stricter of two resolved settings */
export function stricterIfc(a, b) {
  if (!a.enabled || !b.enabled) {
    const on = a.enabled ? a : b.enabled ? b : a;
    return on;
  }
  return Object.freeze({
    enabled: true,
    ttl_ms: a.ttl_ms === null || b.ttl_ms === null ? null : Math.max(a.ttl_ms, b.ttl_ms),
    track_output: a.track_output || b.track_output, block_secret: a.block_secret || b.block_secret,
    block_untrusted: a.block_untrusted || b.block_untrusted, auto_egress: a.auto_egress || b.auto_egress,
    earlier_sources: a.earlier_sources || b.earlier_sources,
    sensitive_tools: union(a.sensitive_tools, b.sensitive_tools), untrusted_tools: union(a.untrusted_tools, b.untrusted_tools),
    egress_tools: union(a.egress_tools, b.egress_tools),
    internal_tools: Object.freeze(a.internal_tools.filter((x) => b.internal_tools.includes(x))),
  });
}

/** the one setting of a workspace from the "ifc" values of its configurations; a configuration without "ifc" takes no part */
export function combineIfc(...raws) {
  const set = raws.filter((r) => r !== undefined && r !== null).map(parseIfcConfig);
  return set.length ? set.reduce(stricterIfc) : parseIfcConfig({});
}
