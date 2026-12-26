import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  TenantIsolationManager,
  validateTenantId,
  verifyTenantDirNoEscape,
} from '../src/security/tenant-isolation.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeScratch(prefix) {
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? resolve(process.env.TMPDIR)
    : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(base, prefix));
}

test('C-2.1 Path traversal, separator, encoding, and prototype-pollution tenant_ids fail closed', () => {
  const badIds = [
    '',
    '../tenant-b',
    '..',
    '.',
    'a/b',
    'a\\b',
    'tenant%2e%2e',
    'tenant\0evil',
    'UPPERCASE',
    'toString',
    'tostring',
    'constructor',
    '__proto__',
    'prototype',
    'hasOwnProperty',
    'valueOf',
    'a'.repeat(65),
  ];

  for (const bad of badIds) {
    assert.throws(
      () => validateTenantId(bad),
      (err) => err?.code === 'INVALID_TENANT_ID',
      'expected INVALID_TENANT_ID for: ' + JSON.stringify(bad),
    );
  }
  assert.equal(validateTenantId('tenant-alpha_01'), 'tenant-alpha_01');
});

test('C-2.2 Symlink escape inside tenants directory fails closed with TENANT_PATH_ESCAPE', () => {
  const dir = makeScratch('sc-c2-sym-');
  try {
    const outsideDir = join(dir, 'outside-secret');
    mkdirSync(outsideDir, { recursive: true, mode: 0o700 });
    const baseDir = join(dir, 'state');
    mkdirSync(join(baseDir, 'tenants'), { recursive: true, mode: 0o700 });
    symlinkSync(outsideDir, join(baseDir, 'tenants', 'tenant-evil'));

    assert.throws(
      () => verifyTenantDirNoEscape(baseDir, 'tenant-evil'),
      (err) => err?.code === 'TENANT_PATH_ESCAPE',
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('C-2.3 Cross-tenant read, write, reconcile, budget debit & audit tampering fail closed with 0 interference', () => {
  const dir = makeScratch('sc-c2-iso-');
  try {
    const mgr = new TenantIsolationManager({ baseDir: dir });
    mgr.registerTenant('tenant-a', { policy: { max_risk: 'low' }, budgetLimit: 100 });
    mgr.registerTenant('tenant-b', { policy: { max_risk: 'high' }, budgetLimit: 500 });

    const ta = mgr.forTenant('tenant-a');
    const tb = mgr.forTenant('tenant-b');

    // Tenant A reserves 40
    const rA = ta.reserveBudget('tx-secret-a', 40);
    assert.equal(rA.status, 'RESERVED');
    assert.equal(ta.getBudget().available, 60);
    assert.equal(tb.getBudget().available, 500);

    // Tenant B attempts cross-tenant budget read, policy read, reserve, record read, reconcile
    assert.throws(() => tb.getPolicy('tenant-a'), (e) => e?.code === 'CROSS_TENANT_ACCESS_DENIED');
    assert.throws(() => tb.getBudget('tenant-a'), (e) => e?.code === 'CROSS_TENANT_ACCESS_DENIED');
    assert.throws(() => tb.reserveBudget('tx-x', 10, 'tenant-a'), (e) => e?.code === 'CROSS_TENANT_ACCESS_DENIED');
    assert.equal(tb.readRecord('tx-secret-a'), null);
    assert.throws(() => tb.reconcileRecord('tx-secret-a', 'release'), (e) => e?.code === 'CROSS_TENANT_OR_NOT_FOUND');
    assert.throws(() => tb.reconcileRecord('tx-secret-a', 'commit', 'tenant-a'), (e) => e?.code === 'CROSS_TENANT_ACCESS_DENIED');

    // Tenant A's record and budget remain completely untouched
    assert.equal(ta.readRecord('tx-secret-a').status, 'RESERVED');
    assert.equal(ta.getBudget().reserved, 40);
    assert.equal(ta.verifyAudit().ok, true);
    assert.equal(tb.verifyAudit().ok, true);

    // Tampering Tenant B's audit chain breaks Tenant B fail-closed without affecting Tenant A
    writeFileSync(join(tb.getStateDir(), 'audit-chain.jsonl'), '{"corrupted":true}\n', 'utf8');
    assert.throws(() => tb.verifyAudit(), (e) => e?.code === 'TENANT_AUDIT_CORRUPTED' || e?.code === 'CROSS_TENANT_ACCESS_DENIED');
    assert.equal(ta.verifyAudit().ok, true, 'Tenant A audit must remain intact');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('C-2.4 [I-C2-1] Missing key and foreign-tenant key are indistinguishable', () => {
  const dir = makeScratch('sc-c2-oracle-');
  try {
    const mgr = new TenantIsolationManager({ baseDir: dir });
    mgr.registerTenant('tenant-a', { budgetLimit: 100 });
    mgr.registerTenant('tenant-b', { budgetLimit: 100 });
    const ta = mgr.forTenant('tenant-a');
    const tb = mgr.forTenant('tenant-b');
    ta.reserveBudget('owned-by-a', 5);

    assert.equal(tb.readRecord('owned-by-a'), null);
    assert.equal(tb.readRecord('never-existed'), null);

    const capture = (fn) => {
      try { fn(); return null; } catch (e) { return { code: e.code, message: e.message }; }
    };
    const foreign = capture(() => tb.reconcileRecord('owned-by-a', 'release'));
    const missing = capture(() => tb.reconcileRecord('never-existed', 'release'));
    assert.equal(foreign.code, 'CROSS_TENANT_OR_NOT_FOUND');
    assert.deepEqual(foreign, missing);
    assert.equal(ta.readRecord('owned-by-a').status, 'RESERVED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
