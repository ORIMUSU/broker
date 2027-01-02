// The tenant and agent an entry acts as, taken only from server-side configuration.
// actuate, the MCP gate, HTTP and IFC all resolve them here. This scopes kill-switch stops and keeps budgets apart;
// it is not full multi-tenant isolation.
import { lstatSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { normalizeScopeTarget } from './kill-switch.mjs';

const bad = (detail) => Object.assign(new Error('IDENTITY_CONFIG_BAD: ' + detail), { code: 'IDENTITY_CONFIG_BAD', detail });
const plain = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

/** a tenant or agent id set on the server side */
export function checkIdentity(kind, v) {
  if (v === undefined || v === null) return null;
  try { return normalizeScopeTarget(kind, v).target; } catch { throw bad('invalid ' + kind); }
}

/** guard-broker.json "identity": { tenant?, agent_tenants?: { agent: tenant } } */
export function parseBrokerIdentity(v, agents) {
  if (v === undefined) return {};
  if (!plain(v) || Object.keys(v).some((k) => !['tenant', 'agent_tenants'].includes(k))) throw bad('identity takes tenant and agent_tenants');
  const out = {};
  if (v.tenant !== undefined) out.tenant = checkIdentity('tenant', v.tenant);
  if (v.agent_tenants !== undefined) {
    if (!plain(v.agent_tenants)) throw bad('agent_tenants must be an object');
    const m = new Map();
    for (const [a, t] of Object.entries(v.agent_tenants)) {
      if (agents && !agents.has(a)) throw bad('agent_tenants names an unknown agent');
      m.set(a, checkIdentity('tenant', t));
    }
    out.agentTenants = m;
  }
  return out;
}

/** (agent) => tenant: the agent's own tenant in id.agentTenants (Map or object), else id.tenant, else undefined */
export function tenantResolver({ tenant, agentTenants } = {}) {
  const look = !agentTenants ? () => undefined : typeof agentTenants.get === 'function' ? (a) => agentTenants.get(a) : (a) => Object.hasOwn(agentTenants, a) ? agentTenants[a] : undefined;
  const base = typeof tenant === 'string' && tenant ? tenant : undefined;
  return (agent) => { const t = typeof agent === 'string' ? look(agent) : undefined; return typeof t === 'string' && t ? t : base; };
}

/** the budget principal of a tenant */
export const tenantPrincipal = (tenant) => 'tenant:' + encodeURIComponent(tenant);

/**
 * tenant and agent of the MCP gate and the HTTP surface: gate.json "agent", else the workspace's own agent;
 * gate.json "tenant" and the tenant the workspace's Broker gives that agent must agree when both are set.
 * broker: the workspace's guard-broker.json as workspaceIfc reads it, or null when there is none or it cannot be read.
 */
export function gateIdentity(dir, cfg, broker) {
  const own = checkIdentity('tenant', cfg.tenant);
  let agent = checkIdentity('agent', cfg.agent);
  if (!agent) {
    const p = join(resolve(dir), 'guard.json');
    let w = null; try { w = lstatSync(p).isFile() ? JSON.parse(readFileSync(p, 'utf8')) : null; } catch {}
    if (w && w.format === 'immune-guard-workspace-v1' && typeof w.agent === 'string') { try { agent = checkIdentity('agent', w.agent); } catch { agent = null; } }
  }
  const given = broker?.identity !== undefined ? tenantResolver(parseBrokerIdentity(broker.identity))(agent) : undefined;
  if (own && given && own !== given) throw Object.assign(bad('gate.json tenant ' + own + ' differs from guard-broker.json tenant ' + given), { code: 'IDENTITY_TENANT_CONFLICT' });
  return { tenant: own || given, agent: agent ?? undefined };
}

/** for the Broker: refuses a gate.json tenant that differs from its own; w is workspaceIfc's answer */
export function checkGateTenant(w, identity) {
  if (!w.gate?.tenant || identity === undefined) return;
  try { gateIdentity(w.root, w.gate, { identity }); } catch (e) { if (e.code === 'IDENTITY_TENANT_CONFLICT') throw e; }
}
