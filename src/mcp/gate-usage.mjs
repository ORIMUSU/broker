// Cumulative budget and approval cooldown of one workspace, shared by the MCP gate and the HTTP surface.
// The principal is the workspace's own configured identity: it survives restarts and is the same on both entries.
import { existsSync, readFileSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { CumulativeBudgetTracker } from '../security/velocity-budget.mjs';
import { ApprovalCooldownTracker } from '../security/approval-ux.mjs';
import { gateIdentity } from '../security/tenant-isolation.mjs';
import { workspaceIfc } from '../security/ifc-taint.mjs';
import { resolveGateSettings } from '../security/broker-safety-config.mjs';
import { withProcessLock } from '../security/process-lock.mjs';

const principalOf = (cfg, tenant, agent) => 'workspace:' + encodeURIComponent(cfg.principal) + ':' + encodeURIComponent(tenant ?? '-') + ':' + encodeURIComponent(agent ?? '-');

const legacyBudget = (k) => /^(?:mcp-principal:.*|http-bearer:[0-9a-f]{16})\|([^|/]+\/[^|]+)\|(.+)$/.exec(k);
const legacyCooldown = (k) => /^(scope|target)\|(?:mcp-session:[^|]+|http-bearer:[0-9a-f]{16})\|(.+)$/.exec(k);

/** carry usage recorded under the earlier per-run principals over to the stable one */
function migrate(tracker, legacyPath, rekey, merge) {
  if (!tracker.enabled) return;
  const path = tracker.statePath;
  try {
    withProcessLock(path + '.lock', () => {
      tracker.buckets = new Map(); tracker.tampered = null; tracker._load();
      const older = existsSync(legacyPath) ? JSON.parse(readFileSync(legacyPath, 'utf8')).buckets : null;
      if (tracker.tampered) return;
      let changed = older !== null;
      const next = new Map();
      for (const [k, v] of [...tracker.buckets, ...Object.entries(older ?? {})]) {
        const nk = rekey(k);
        if (nk !== k) changed = true;
        next.set(nk, next.has(nk) ? merge(next.get(nk), v) : v);
      }
      if (!changed) return;
      tracker.buckets = next;
      if (tracker._save() === false) throw new Error('usage state not written');
      if (older !== null) renameSync(legacyPath, legacyPath + '.migrated');
    }, { timeoutMs: 5000 });
  } catch {
    tracker.migrationFailed = true;
  }
}

export const GATE_COOLDOWN_FILE = 'approval-cooldown.json';
export const GATE_BUDGET_FILE = 'cumulative-budget.json';
export function openUsage(dir, cfg, gateDir, broker = workspaceIfc(dir, { gate: cfg.ifc }).broker, st = resolveGateSettings(cfg, broker)) {
  const { tenant, agent } = gateIdentity(dir, cfg, broker);
  const principal = principalOf(cfg, tenant, agent);
  // usage recorded before the tenant of guard-broker.json applied here
  const before = tenant && !cfg.tenant ? principalOf(cfg, undefined, agent) + '|' : null;
  const carried = (p) => before && p.startsWith(before) ? principal + '|' + p.slice(before.length) : p;
  const cd = st.approval_ux?.cooldown ?? {};
  const cooldown = new ApprovalCooldownTracker({ ...cd, witnessPath: typeof cd.witness_path === 'string' ? cd.witness_path : null, statePath: join(gateDir, GATE_COOLDOWN_FILE), shared: true, strictState: cd.enabled === true });
  const cb = st.cumulative_budget ?? {};
  const enabled = cb.enabled !== false;
  const budget = new CumulativeBudgetTracker({ ...cb, enabled, witnessPath: typeof cb.witness_path === 'string' ? cb.witness_path : (typeof cb.witnessPath === 'string' ? cb.witnessPath : null), statePath: join(gateDir, GATE_BUDGET_FILE), shared: true, strictState: enabled });
  migrate(budget, join(gateDir, 'http-cumulative-budget.json'), (k) => { const m = legacyBudget(k); return m ? principal + '|' + m[1] + '|' + m[2] : carried(k); }, (a, b) => [...a, ...b]);
  migrate(cooldown, join(gateDir, 'http-approval-cooldown.json'), (k) => { const m = legacyCooldown(k); if (m) return m[1] + '|' + principal + '|' + m[2]; const c = /^(scope|target)\|/.exec(k); return c ? c[0] + carried(k.slice(c[0].length)) : k; },
    (a, b) => ({ timestamps: [...a.timestamps, ...b.timestamps].sort((x, y) => x - y), cooldownUntil: Math.max(a.cooldownUntil || 0, b.cooldownUntil || 0) }));
  if (budget.migrationFailed) budget.checkAndRecord = () => ({ ok: false, blocked: true, code: 'BUDGET_STATE_UNREADABLE', reason: 'earlier budget state could not be carried over' });
  if (cooldown.migrationFailed) cooldown.checkAndRecord = () => ({ ok: false, blocked: true, code: 'COOLDOWN_STATE_UNREADABLE', retry_after_s: 1, count: 0, reason: 'earlier cooldown state could not be carried over' });
  return { principal, cooldown, budget };
}
