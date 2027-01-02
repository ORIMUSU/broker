// Snapshots, diffs, rollback and explanations of a workspace's gate policy (mcp-gate/gate.json).
// A snapshot holds the policy keys of gate.json. Putting one back changes gate.json only: the owner signs a new pin before it runs.
import { readdirSync, existsSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { canon, sha256, classify, readGateFile, checkGatePath, chainAppend, chainCheck, SERVER_ID, TOOL_NAME } from '../mcp/gate-core.mjs';
import { checkArgRules, evaluateArgPolicy, argPolicyOpKind, findPoisonedKey } from '../mcp/arg-policy.mjs';
import { assertPolicy } from './policy-verifier.mjs';
import { atomicWriteFsync } from './process-lock.mjs';
import { safeMkdirSync } from '../safe-mkdir.mjs';
import { isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';
import { checkMemory } from '../mcp/memory-ops.mjs';
import { inspectOutboundDlp, ENTRY_DLP_DEFAULTS } from './dlp.mjs';

const FIXED = new Set(['format', 'principal', 'owner_signers', 'owner_signers_bytes', 'owner_key', 'upstreams', 'generated_at', '_draft_summary']);
const RANK = { ALLOW: 0, LOGGED: 1, APPROVE: 2, DENY: 3 };
const KEEP = 50;
const ID_RE = /^[0-9]{6}$/;
const plain = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const fail = (code, detail) => { throw Object.assign(new Error(code + ': ' + detail), { code, detail }); };
const dirOf = (P) => join(P.g, 'policy-history');
const eq = (a, b) => canon(a ?? null) === canon(b ?? null) && (a === undefined) === (b === undefined);

export const policyOf = (cfg) => Object.fromEntries(Object.keys(cfg).filter((k) => !FIXED.has(k)).sort().map((k) => [k, cfg[k]]));
export const policyDigest = (cfg) => sha256(canon(policyOf(cfg)));

function readGate(P) {
  checkGatePath(P.g, { kind: 'dir', priv: true });
  const raw = readGateFile(P.config).toString('utf8');
  let cfg; try { cfg = JSON.parse(raw); } catch { fail('MCP_GATE_CONFIG_BAD', 'cannot read ' + P.config); }
  if (!plain(cfg)) fail('MCP_GATE_CONFIG_BAD', P.config + ' is not a gate configuration');
  return { cfg, raw };
}

/** which keys and rules differ between two gate policies; kind says whether a change loosens where that can be told */
export function diffPolicy(before, after) {
  const a = policyOf(before), b = policyOf(after), out = [];
  const ca = plain(a.classes) ? a.classes : {}, cb = plain(b.classes) ? b.classes : {};
  for (const k of [...new Set([...Object.keys(ca), ...Object.keys(cb)])].sort()) {
    if (ca[k] === cb[k]) continue;
    const x = RANK[ca[k] ?? 'DENY'] ?? 3, y = RANK[cb[k] ?? 'DENY'] ?? 3;
    out.push({ at: 'classes.' + k, kind: (y < x ? 'loosened' : y > x ? 'tightened' : 'changed') + ' ' + (ca[k] ?? '(none)') + ' -> ' + (cb[k] ?? '(none)'), loosened: y < x });
  }
  const ra = plain(a.arg_rules) ? a.arg_rules : {}, rb = plain(b.arg_rules) ? b.arg_rules : {};
  for (const k of [...new Set([...Object.keys(ra), ...Object.keys(rb)])].sort()) {
    if (eq(ra[k], rb[k])) continue;
    if (!rb[k]) { out.push({ at: 'arg_rules.' + k, kind: 'removed', loosened: cb[k] !== 'DENY' }); continue; }
    if (!ra[k]) { out.push({ at: 'arg_rules.' + k, kind: 'added', loosened: false }); continue; }
    const ids = new Map((Array.isArray(ra[k].rules) ? ra[k].rules : []).map((r) => [r?.id, r]));
    const next = new Map((Array.isArray(rb[k].rules) ? rb[k].rules : []).map((r) => [r?.id, r]));
    let told = false;
    for (const id of new Set([...ids.keys(), ...next.keys()])) {
      const o = ids.get(id), n = next.get(id);
      if (eq(o, n)) continue;
      told = true;
      const at = 'arg_rules.' + k + '.' + id;
      if (!n) out.push({ at, kind: 'removed ' + o.action + ' rule', loosened: o.action === 'DENY' || o.action === 'APPROVE' });
      else if (!o) out.push({ at, kind: 'added ' + n.action + ' rule', loosened: n.action !== 'DENY' });
      else out.push({ at, kind: o.action !== n.action ? o.action + ' -> ' + n.action : 'changed', loosened: (RANK[n.action] ?? 3) < (RANK[o.action] ?? 3) || (o.action === 'DENY' && !eq(o.when, n.when)) });
    }
    const rest = (t) => { const { rules, ...r } = t; return { ...r, order: (rules ?? []).map((x) => x?.id).filter((id) => ids.has(id) && next.has(id)) }; };
    if (!told || !eq(rest(ra[k]), rest(rb[k]))) {
      const ma = ra[k].cumulative_budget?.max_cumulative, mb = rb[k].cumulative_budget?.max_cumulative;
      const da = ra[k].default_action ?? 'DENY', db = rb[k].default_action ?? 'DENY';
      out.push({ at: 'arg_rules.' + k, kind: ma !== mb ? 'budget ' + (ma ?? '(default)') + ' -> ' + (mb ?? '(default)') : da !== db ? 'default_action ' + da + ' -> ' + db : 'settings changed',
        loosened: (ma !== undefined && (mb === undefined || mb > ma)) || (da === 'DENY' && db !== 'DENY') });
    }
  }
  for (const k of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
    if (k === 'classes' || k === 'arg_rules' || eq(a[k], b[k])) continue;
    out.push({ at: k, kind: a[k] === undefined ? 'added' : b[k] === undefined ? 'removed' : 'changed', loosened: false });
  }
  return out;
}

function ids(P) {
  const d = dirOf(P);
  if (!existsSync(d)) return [];
  checkGatePath(d, { kind: 'dir', priv: true });
  return readdirSync(d).filter((n) => /^[0-9]{6}\.json$/.test(n)).map((n) => n.slice(0, 6)).sort();
}
function journaled(P) {
  if (!existsSync(P.policyJournal)) return new Map();
  const text = readGateFile(P.policyJournal, { max: 64 << 20 }).toString('utf8');
  if (!chainCheck(text).ok) fail('MCP_POLICY_JOURNAL_BAD', 'cannot read ' + P.policyJournal);
  const m = new Map();
  for (const l of text.split('\n')) { if (!l) continue; const r = JSON.parse(l); if (r.event === 'policy-snapshot') m.set(r.snapshot, r.sha256); }
  return m;
}
/** every kept snapshot, oldest first */
export function listSnapshots(P) {
  const seen = journaled(P);
  return ids(P).map((id) => loadSnapshot(P, id, seen)).map(({ policy, ...s }) => s);
}
export function loadSnapshot(P, id, seen = journaled(P)) {
  if (!ID_RE.test(String(id))) fail('POLICY_SNAPSHOT_UNKNOWN', 'snapshot ids have six digits (guard policy history lists them)');
  const f = join(dirOf(P), id + '.json');
  if (!existsSync(f)) fail('POLICY_SNAPSHOT_UNKNOWN', 'no snapshot ' + id + ' (guard policy history lists them)');
  checkGatePath(dirOf(P), { kind: 'dir', priv: true });
  let s; try { s = JSON.parse(readGateFile(f, { max: 2 << 20, priv: true }).toString('utf8')); } catch { fail('POLICY_SNAPSHOT_TAMPERED', 'cannot read ' + f); }
  const body = plain(s) ? (({ sha256: _, ...b }) => b)(s) : null;
  if (!body || s.id !== id || !plain(s.policy) || sha256(canon(body)) !== s.sha256 || seen.get(id) !== s.sha256) fail('POLICY_SNAPSHOT_TAMPERED', f + ' does not match the policy journal');
  return s;
}
/** keeps the current gate policy (or cfg) as a snapshot */
export function takeSnapshot(P, { label = 'manual', cfg = null, pin_sha256 = null, actor = null } = {}) {
  if (typeof label !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(label)) fail('GUARD_USAGE', '--label takes letters, digits, . _ or - (at most 64)');
  const c = cfg ?? readGate(P).cfg;
  const seen = journaled(P);
  const last = Math.max(0, ...[...seen.keys(), ...ids(P)].map(Number));
  const body = { v: 1, id: String(last + 1).padStart(6, '0'), at: new Date().toISOString(), label, policy_sha256: policyDigest(c), ...(pin_sha256 ? { pin_sha256 } : {}), policy: policyOf(c) };
  const s = { ...body, sha256: sha256(canon(body)) };
  safeMkdirSync(dirOf(P), { mode: 0o700 });
  checkGatePath(dirOf(P), { kind: 'dir', priv: true });
  atomicWriteFsync(join(dirOf(P), s.id + '.json'), JSON.stringify(s, null, 2) + '\n');
  chainAppend(P.policyJournal, { event: 'policy-snapshot', snapshot: s.id, label, policy_sha256: s.policy_sha256, sha256: s.sha256, ...(actor ? { actor } : {}) });
  const all = ids(P);
  for (const old of all.slice(0, Math.max(0, all.length - KEEP))) unlinkSync(join(dirOf(P), old + '.json'));
  const { policy, ...meta } = s;
  return meta;
}
/** after a pin: the changes since the policy pinned before, and this one kept */
export function recordPinnedPolicy(P, { pin_sha256, kind, cfg = null }) {
  try {
    cfg ??= readGate(P).cfg;
    const prev = listSnapshots(P).filter((s) => s.pin_sha256).at(-1);
    if (prev && prev.policy_sha256 === policyDigest(cfg)) return [];
    const changes = prev ? diffPolicy(loadSnapshot(P, prev.id).policy, cfg) : null;
    takeSnapshot(P, { label: 'pin-' + kind, cfg, pin_sha256 });
    return changes;
  } catch (e) {
    process.stderr.write((e.code ?? 'POLICY_SNAPSHOT_FAILED') + ': the policy snapshot of this pin was not kept\n');
    return null;
  }
}
/** the changes between a snapshot and the current gate.json; the latest snapshot by default */
export function policyDrift(P, id = null) {
  const { cfg } = readGate(P);
  const sid = id ?? ids(P).at(-1);
  if (!sid) fail('POLICY_SNAPSHOT_UNKNOWN', 'no snapshots yet: pin the workspace or run guard policy snapshot');
  const s = loadSnapshot(P, sid);
  const changes = diffPolicy(s.policy, cfg);
  return { snapshot: sid, label: s.label, at: s.at, drifted: s.policy_sha256 !== policyDigest(cfg), changes };
}
/** puts a snapshot's policy back into gate.json, keeping its owner keys and upstreams */
export function rollbackPolicy(P, id, { dryRun = false, actor = null } = {}) {
  const { cfg } = readGate(P);
  const s = loadSnapshot(P, id);
  const next = { ...Object.fromEntries(Object.entries(cfg).filter(([k]) => FIXED.has(k) && k !== 'generated_at' && k !== '_draft_summary')), ...s.policy };
  const warnings = assertPolicy(next);
  const changes = diffPolicy(cfg, next);
  let saved = null;
  if (!dryRun && policyDigest(cfg) !== policyDigest(next)) {
    saved = takeSnapshot(P, { label: 'before-rollback', cfg, actor }).id;
    atomicWriteFsync(P.config, JSON.stringify(next, null, 2) + '\n');
    chainAppend(P.policyJournal, { event: 'policy-rollback', snapshot: id, from: policyDigest(cfg), to: policyDigest(next), ...(actor ? { actor } : {}) });
  }
  return { dry_run: dryRun, snapshot: id, saved, changes, warnings };
}

/** how the policy itself decides one call, before pins, budgets, grants and other live state */
export function explainCall(policy, tool, args = {}, dlp = policy?.dlp) {
  const i = typeof tool === 'string' ? tool.indexOf('/') : -1;
  const server = i > 0 ? tool.slice(0, i) : '', name = i > 0 ? tool.slice(i + 1) : '';
  if (!SERVER_ID.test(server) || !TOOL_NAME.test(name)) fail('GUARD_USAGE', '--tool takes SERVER/TOOL');
  assertPolicy(policy);
  const steps = [];
  const cl = classify(policy.classes, server, name);
  steps.push({ step: 'classes', decision: cl.tier, reason: cl.code ?? 'class table' });
  let decision = cl.tier;
  const t = checkArgRules(policy.arg_rules)[tool];
  const op = argPolicyOpKind(t);
  const mem = plain(policy.memory) ? checkMemory(policy.memory, { [server]: null, ...Object.fromEntries(Object.keys(policy.memory).map((k) => [k, null])) })[server] : null;
  const optOut = !!mem && mem.write_tools.includes(name) && mem.secret_scan === 'off';
  if (decision !== 'DENY' && findPoisonedKey(args)) { decision = 'DENY'; steps.push({ step: 'arguments', decision, reason: 'MCP_ARG_PROTOTYPE_POLLUTION' }); }
  if (decision !== 'DENY' && !optOut) {
    const d = inspectOutboundDlp(args, dlp, ENTRY_DLP_DEFAULTS);
    if (d.findings?.length) { if (d.blocked) decision = 'DENY'; steps.push({ step: 'dlp', decision, reason: d.code ?? 'findings: ' + d.findings.length }); if (!d.blocked && plain(d.sanitized)) args = d.sanitized; }
  }
  if (decision !== 'DENY' && op && isOutOfScopeHardDeny(op)) { decision = 'DENY'; steps.push({ step: 'out_of_scope', decision, reason: 'OUT_OF_SCOPE_OP_HARD_DENY' }); }
  if (decision !== 'DENY' && t) {
    const e = evaluateArgPolicy(t, args, decision);
    decision = e.action;
    steps.push({ step: 'arg_rules', decision, rule_id: e.rule_id, reason: e.reason, risk: e.risk });
    if (decision === 'APPROVE' && t.grant) steps.push({ step: 'grant', decision, reason: 'a matching signed Grant v2 (' + t.grant.op_kind + ') would run it without a card' });
  }
  return { tool, decision, ...(policy.mode === 'shadow' ? { shadow: true } : {}), steps };
}
