// ORIMUSU Broker v0.9 Wave 5: Long-Term Hardening & R2 Low Remediation Test Suite
// Covers:
//   - Wave 5 Area 1: information-flow tracking (ifc-taint.mjs)
//   - Wave 5 Area 2: narrowed delegation and grant chains (delegation.mjs, grant.mjs)
//   - Wave 5 Area 3: Deterministic Static Policy Invariant & Contradiction Verifier (policy-verifier.mjs)
//   - Wave 5 Area 5: Persistent Adaptive Circuit Breaker & Anomaly Guard (circuit-breaker.mjs)
import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { spawnSync } from 'node:child_process';
import { IfcStore, ifcIdentity, signRelease } from '../src/security/ifc-taint.mjs';
import { checkDelegation, delegationSha, patternWithin } from '../src/delegation.mjs';
import { buildGrantStatement, grantChain, parseGrantStatement } from '../src/grant.mjs';
import { assertPolicy, verifyPolicy } from '../src/security/policy-verifier.mjs';
import { gatePolicy, TOOL } from './helpers/gate-policy.mjs';
import { CIRCUIT_FAILURES, CIRCUIT_OPEN_MS, actuatorFailure, createExecutionBreaker } from '../src/security/circuit-breaker.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeScratchDir(prefix) {
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? resolve(process.env.TMPDIR)
    : join(ROOT, '.tmp-run');
  const baseExisted = existsSync(base);
  mkdirSync(base, { recursive: true, mode: 0o700 });
  const dir = mkdtempSync(join(base, prefix));
  return {
    dir,
    cleanup() {
      rmSync(dir, { recursive: true, force: true });
      if (!baseExisted && existsSync(base) && readdirSync(base).length === 0) {
        rmSync(base, { recursive: true, force: true });
      }
    },
  };
}

// ============================================================================
// [L-V09-W4-R2-1]: Recursive JSON/JSONL camelCase secret key leak detection
// ============================================================================
test('Wave 5 Area 1: information-flow tracking blocks secret egress and untrusted privilege and takes one owner-signed release', () => {
  const sc = makeScratchDir('w5-ifc-');
  try {
    const key = join(sc.dir, 'owner');
    assert.equal(spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', key]).status, 0);
    const pub = readFileSync(key + '.pub', 'utf8').trim().split(' ').slice(0, 2).join(' ');
    const store = join(sc.dir, 'ifc'), open = () => new IfcStore(store, { sensitive_tools: ['vault/get'], untrusted_tools: ['web/fetch'] }, { owner: () => pub });
    const st = open(), who = { id: ifcIdentity('acme', 'agent:a') }, now = Date.now();
    assert.equal(st.observeOutput(who, { server: 'vault', tool: 'get' }, { text: 'ok' }, now), null);
    const send = { op_kind: 'http.request' };
    assert.equal(st.check(who, send, null, { now }).code, 'IFC_TAINT_EGRESS_BLOCKED');
    assert.equal(st.check(who, { op_kind: 'file.write' }, null, { now }), null);
    assert.equal(st.check({ id: ifcIdentity('other', 'agent:a') }, send, null, { now }), null);
    assert.equal(open().check(who, send, null, { now }).code, 'IFC_TAINT_EGRESS_BLOCKED');
    const g = { release_id: 'a'.repeat(32), identity: who.id, scope: 'http.request', labels: ['SECRET'], issued_at: new Date(now).toISOString(), expires_at: new Date(now + 60000).toISOString() };
    signRelease(store, key, g);
    assert.equal(st.check(who, { op_kind: 'mail.send' }, g.release_id, { now }).code, 'IFC_RELEASE_SCOPE_MISMATCH');
    assert.equal(st.check(who, send, g.release_id, { now }), null);
    assert.equal(st.check(who, send, g.release_id, { now, commit: true }), null);
    assert.equal(open().check(who, send, g.release_id, { now, commit: true }).code, 'IFC_RELEASE_USED');

    const other = { id: ifcIdentity('acme', 'agent:b') };
    st.observeOutput(other, { server: 'web', tool: 'fetch' }, { text: 'page' }, now);
    assert.equal(st.check(other, { op_kind: 'authority.grant' }, null, { now }).code, 'IFC_UNTRUSTED_TAINT_BLOCKED');
    signRelease(store, key, { ...g, release_id: 'b'.repeat(32), identity: other.id, scope: '*', labels: ['UNTRUSTED'] });
    assert.equal(st.check(other, { op_kind: 'authority.grant' }, 'b'.repeat(32), { now }).code, 'IFC_RELEASE_SCOPE_MISMATCH');
    assert.equal(st.check(other, { op_kind: 'payment.transfer' }, 'b'.repeat(32), { now }).code, 'IFC_RELEASE_SCOPE_MISMATCH');

    writeFileSync(join(store, 'state.json'), '{', { mode: 0o600 });
    assert.equal(open().check(who, send, null, { now }).code, 'IFC_TAINT_STATE_CORRUPTED');
  } finally { sc.cleanup(); }
});
// ============================================================================
test('Wave 5 Area 2: delegation and grant chains narrow at every link', () => {
  const base = { v: 1, delegator: 'owner', agent: 'agent:a', op_kind: 'git.push', target: { kind: 'git_ref', id_pattern: 'git:refs/heads/f/*' }, conditions: [{ fact: 'env', cmp: 'in', value: ['dev', 'stg'] }], expires_at: '2027-01-02T00:00:00Z', approval: 'pre' };
  const kid = (p, o = {}) => ({ ...base, delegator: p.agent, agent: 'agent:b', parent: delegationSha(p), target: { kind: 'git_ref', id: 'git:refs/heads/f/x' }, conditions: [{ fact: 'env', cmp: 'eq', value: 'dev' }], expires_at: '2027-01-01T00:00:00Z', ...o });
  const check = (recs, tenantOf) => { const m = new Map(recs.map((d) => [delegationSha(d), d])); const d = recs.at(-1); return checkDelegation(d, { agent: d.agent, op_kind: 'git.push', now: Date.parse('2026-12-30T00:00:00Z'), lookup: (s) => m.get(s), tenantOf }); };
  const k = kid(base);
  assert.equal(check([base]).ok, true);
  assert.equal(check([base, k]).ok, true);
  assert.equal(checkDelegation(k, { agent: k.agent, op_kind: 'git.push', now: 0 }).reason, 'DELEGATION_PARENT_MISSING');
  assert.equal(check([base, kid(base, { conditions: [{ fact: 'env', cmp: 'eq', value: 'prod' }] })]).reason, 'DELEGATION_CHAIN_WIDENS');
  assert.equal(check([base, kid(base, { target: { kind: 'git_ref', id: 'git:refs/heads/main' } })]).reason, 'DELEGATION_CHAIN_WIDENS');
  assert.equal(check([base, k], (a) => a).reason, 'DELEGATION_CHAIN_WIDENS');
  const v2 = { ...base, v: 2, require_remote_cas: true, min_evidence_tier: 'E3' };
  assert.equal(check([v2, kid(v2)]).reason, 'DELEGATION_CHAIN_WIDENS');
  assert.equal(check([v2, kid(v2, { v: 2, require_remote_cas: true, min_evidence_tier: 'E3' })]).ok, true);
  for (const [c, p, want] of [['ab*', 'a*', true], ['a*', 'ab*', false], ['a-x-z', 'a-*-z', true], ['a-*-z', 'a-b*', false], ['ax*y', 'a*y', true], ['*y', 'a*y', false]]) assert.equal(patternWithin(c, p), want, c + ' in ' + p);

  const g = (o) => parseGrantStatement(buildGrantStatement({ v: 2, grant_id: 'a'.repeat(32), agent: 'agent:a', op_kind: 'x.pay', target_kind: 'pay', target_pattern: 'pay:*', max_uses: 5, allow_high_risk: true,
    budget: { metric: 'amount', unit: 'JPY', max_total: 1000, max_per_op: 500, per_window: { window_s: 600, max_amount: 800 } }, issued_at: '2026-12-30T00:00:00Z', expires_at: '2026-12-30T02:00:00Z', issuer_fingerprint: 'SHA256:' + 'A'.repeat(43), ...o }).toString('utf8')).g;
  const root = g({}), look = (id) => id === root.grant_id ? root : null;
  const c = (o, b = {}) => g({ grant_id: 'b'.repeat(32), parent_grant_id: root.grant_id, ...o, budget: { ...root.budget, per_window: { ...root.budget.per_window }, ...b } });
  assert.equal(grantChain(c({}, { max_total: 900 }), look).chain.length, 2);
  assert.equal(grantChain(c({}, { max_per_op: 600 }), look).code, 'GRANT_CHAIN_WIDENS');
  assert.equal(grantChain(c({}, { unit: 'USD' }), look).code, 'GRANT_CHAIN_WIDENS');
  assert.equal(grantChain(c({}, { per_window: { window_s: 300, max_amount: 800 } }), look).code, 'GRANT_CHAIN_WIDENS');
});

test('Wave 5 Area 3: the policy verifier fails real errors and warns about shadowed and contradictory rules', () => {
  assert.deepEqual(verifyPolicy(gatePolicy()), { ok: true, errors: [], warnings: [] });
  const withRules = (rules, more = {}) => gatePolicy({}, { arg_rules: { [TOOL]: { rules, ...more } } });
  const R = (id, action, when) => ({ id, action, when });

  const dead = withRules([R('never', 'DENY', { amount: { gt: 10, lt: 5 } }), R('ok', 'LOGGED', { amount: { gte: 0 } })]);
  assert.throws(() => assertPolicy(dead), (e) => e.code === 'UNREACHABLE_RULE');
  assert.throws(() => assertPolicy(withRules([R('ok', 'DENY', { a: { eq: 1 } })], { required_keys: ['b'], forbidden_keys: ['b'] })), (e) => e.code === 'SCHEMA_CONTRADICTION');
  assert.throws(() => assertPolicy(withRules([R('ok', 'DENY', { a: { eq: 1 } })], { required_keys: ['b'], allow_unknown_keys: false, allowed_keys: ['a'] })), (e) => e.code === 'SCHEMA_CONTRADICTION');
  assert.throws(() => assertPolicy(gatePolicy({}, { cumulative_budget: { max_cumulative: -10 } })), (e) => e.code === 'INVALID_BUDGET');
  assert.throws(() => assertPolicy(gatePolicy({}, { cumulative_budget: { max_cumulative: '100' } })), (e) => e.code === 'INVALID_BUDGET');
  assert.throws(() => assertPolicy({ classes: { '*': 'ALLOW' } }), (e) => e.code === 'MCP_CONFIG_BAD');

  const style = withRules([
    R('deny', 'DENY', { kind: { eq: 'x' } }),
    R('same', 'ALLOW', { kind: { eq: 'x' } }),
    R('wide', 'APPROVE', { amount: { gte: 0 } }),
    R('narrow', 'LOGGED', { amount: { gte: 5 } }),
    R('unreachable', 'APPROVE', { amount: { eq: 'ten', gt: 1 } }),
  ]);
  style.classes['payments/*'] = 'APPROVE';
  style.dlp = false;
  const w = assertPolicy(style).map((x) => x.code);
  for (const c of ['RULE_CONTRADICTION', 'SHADOWED_RULE', 'UNREACHABLE_RULE', 'SHADOWED_CLASS', 'PROTECTION_OFF']) assert.ok(w.includes(c), c + ' in ' + w);
});

// ============================================================================
// Wave 5 Area 4: Signed Backup/Restore Integrity
// ============================================================================
test('Wave 5 Area 5: the execution breaker opens on consecutive failures and recovers through one trial call', () => {
  for (const bad of [{ now: 1 }, { now: null }]) {
    assert.throws(() => createExecutionBreaker(bad), (err) => err.code === 'INVALID_CONFIG');
  }
  let clock = 1_000_000;
  const cb = createExecutionBreaker({ now: () => clock });
  const fail = (k = 'a') => cb.admit(k).record(true);
  for (let i = 0; i < CIRCUIT_FAILURES - 1; i++) fail();
  cb.admit('a').record(false);
  for (let i = 0; i < CIRCUIT_FAILURES - 1; i++) fail();
  cb.admit('a').record(null);
  assert.equal(cb.wait('a'), 0, 'a success starts the count again');
  const late = cb.admit('a');
  fail();
  assert.ok(cb.wait('a') > 0);
  assert.equal(late.stale(), true);
  late.record(false);
  assert.ok(cb.wait('a') > 0, 'a call admitted earlier does not close it');
  assert.deepEqual(cb.admit('a'), { ok: false, wait_ms: CIRCUIT_OPEN_MS });
  assert.equal(cb.admit('b').ok, true, 'other services are not affected');
  clock += CIRCUIT_OPEN_MS;
  assert.equal(cb.wait('a'), 0);
  const p1 = cb.admit('a');
  assert.equal(p1.ok, true);
  assert.equal(cb.admit('a').ok, false, 'one trial call at a time');
  p1.release();
  cb.admit('a').record(true);
  assert.ok(cb.wait('a') > 0);
  clock += CIRCUIT_OPEN_MS;
  cb.admit('a').record(false);
  assert.equal(cb.wait('a'), 0);
  assert.equal(actuatorFailure('UNKNOWN', null, null), true);
  assert.equal(actuatorFailure('DELIVERED', null, 200), false);
  assert.equal(actuatorFailure('NOT_SENT', 'WEBHOOK_CONNECT_FAILED', null), true);
  assert.equal(actuatorFailure('NOT_SENT', 'HTTP_REFUSED', 429), true);
  assert.equal(actuatorFailure('NOT_SENT', 'HTTP_REFUSED', 422), null);
});
