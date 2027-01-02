import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkIdentity, gateIdentity, parseBrokerIdentity, tenantResolver } from '../src/security/tenant-isolation.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeScratch(prefix) {
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? resolve(process.env.TMPDIR)
    : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(base, prefix));
}

test('C-2.2 one resolver gives the tenant the server configured', () => {
  const id = parseBrokerIdentity({ tenant: 'base', agent_tenants: { 'agent:a': 'tA' } });
  const of = tenantResolver(id);
  assert.equal(of('agent:a'), 'tA');
  assert.equal(of('agent:b'), 'base');
  assert.equal(tenantResolver({ agentTenants: { 'agent:a': 'tA' } })('agent:a'), 'tA');
  assert.equal(tenantResolver({ agentTenants: { 'agent:a': 'tA' } })('constructor'), undefined);
  assert.equal(tenantResolver({})('agent:a'), undefined);
  assert.throws(() => parseBrokerIdentity({ agent_tenants: { 'agent:x': 'tA' } }, new Set(['agent:a'])), (e) => e.code === 'IDENTITY_CONFIG_BAD');
  assert.throws(() => parseBrokerIdentity({ tenant: 'tA', other: 1 }), (e) => e.code === 'IDENTITY_CONFIG_BAD');
  assert.throws(() => checkIdentity('tenant', 'bad id'), (e) => e.code === 'IDENTITY_CONFIG_BAD');
});

test('C-2.3 the MCP gate and HTTP use the tenant of gate.json and guard-broker.json and refuse a conflict', () => {
  const dir = makeScratch('sc-c2-');
  try {
    writeFileSync(join(dir, 'guard.json'), JSON.stringify({ format: 'immune-guard-workspace-v1', agent: 'agent:a' }));
    const broker = { identity: { tenant: 'base', agent_tenants: { 'agent:a': 'tA' } } };
    assert.deepEqual(gateIdentity(dir, {}, broker), { tenant: 'tA', agent: 'agent:a' });
    assert.deepEqual(gateIdentity(dir, { agent: 'agent:b' }, broker), { tenant: 'base', agent: 'agent:b' });
    assert.deepEqual(gateIdentity(dir, { tenant: 'own' }, null), { tenant: 'own', agent: 'agent:a' });
    assert.deepEqual(gateIdentity(dir, { tenant: 'tA' }, broker), { tenant: 'tA', agent: 'agent:a' });
    assert.throws(() => gateIdentity(dir, { tenant: 'own' }, broker), (e) => e.code === 'IDENTITY_TENANT_CONFLICT');
    assert.deepEqual(gateIdentity(dir, {}, null), { tenant: undefined, agent: 'agent:a' });
    assert.throws(() => gateIdentity(dir, {}, { identity: { tenant: 7 } }), (e) => e.code === 'IDENTITY_CONFIG_BAD');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
