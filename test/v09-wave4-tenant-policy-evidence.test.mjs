import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { sockDir } from './helpers/sock-dir.mjs';
import { gateWs, gatePolicy, TOOL } from './helpers/gate-policy.mjs';
import { takeSnapshot, listSnapshots, policyDrift, rollbackPolicy, explainCall } from '../src/security/policy-migration.mjs';
import { chainCheck } from '../src/mcp/gate-core.mjs';
import { OUT_OF_SCOPE_HARD_DENY } from '../src/actuators/domain-catalog.mjs';

describe('v0.9 Wave 4 Scope 2: Policy Lifecycle (snapshot / rollback / drift / explain)', () => {
  it('keeps private snapshots, detects drift, refuses invalid rollbacks and restores a good one', () => {
    const v1 = gatePolicy();
    const g = gateWs(sockDir('w4p-'), v1);
    const s1 = takeSnapshot(g.P, { label: 'v1' });
    assert.equal(statSync(g.snap(s1.id)).mode & 0o777, 0o600);
    const bad = takeSnapshot(g.P, { label: 'bad', cfg: { ...v1, classes: { [TOOL]: 'ALLOW' } } });
    const v2 = gatePolicy({ 'payments/list': 'ALLOW' }, { output_fence: true });
    g.put({ ...v2, upstreams: { payments: { command: '/bin/true' } } });
    const d = policyDrift(g.P, s1.id);
    assert.equal(d.drifted, true);
    assert.deepEqual(d.changes.map((c) => c.at), ['classes.payments/list', 'output_fence']);
    assert.equal(d.changes[0].loosened, true);
    assert.throws(() => rollbackPolicy(g.P, bad.id), (e) => e.code === 'MCP_CONFIG_BAD');
    assert.equal(g.get().classes['payments/list'], 'ALLOW');

    assert.equal(rollbackPolicy(g.P, s1.id, { dryRun: true }).saved, null);
    const r = rollbackPolicy(g.P, s1.id);
    assert.deepEqual(g.get().classes, v1.classes);
    assert.equal(g.get().output_fence, undefined);
    assert.deepEqual(g.get().upstreams, { payments: { command: '/bin/true' } });
    assert.equal(policyDrift(g.P, s1.id).drifted, false);
    assert.equal(listSnapshots(g.P).at(-1).id, r.saved);
    const rows = chainCheck(readFileSync(g.P.policyJournal, 'utf8')).rows;
    assert.equal(rows.at(-1).event, 'policy-rollback');
    assert.equal(rows.at(-1).snapshot, s1.id);

    writeFileSync(g.snap(r.saved), readFileSync(g.snap(r.saved), 'utf8').replace('ALLOW', 'DENY'));
    assert.throws(() => policyDrift(g.P, r.saved), (e) => e.code === 'POLICY_SNAPSHOT_TAMPERED');
    assert.throws(() => listSnapshots(g.P), (e) => e.code === 'POLICY_SNAPSHOT_TAMPERED');
    assert.throws(() => policyDrift(g.P, '999999'), (e) => e.code === 'POLICY_SNAPSHOT_UNKNOWN');
  });

  it('explainCall follows classes, argument rules and the hard-denied operations', () => {
    const p = gatePolicy({ 'payments/purge': 'DENY' });
    const small = explainCall(p, TOOL, { amount: 50 });
    assert.equal(small.decision, 'LOGGED');
    assert.equal(small.steps.at(-1).rule_id, 'small');
    assert.equal(explainCall(p, TOOL, { amount: 500 }).decision, 'APPROVE');
    assert.equal(explainCall(p, TOOL, { amount: 5000 }).steps.at(-1).rule_id, 'too-big');
    assert.equal(explainCall(p, 'payments/purge').steps[0].reason, 'MCP_TOOL_DENIED');
    assert.equal(explainCall(p, 'payments/other').steps[0].reason, 'MCP_TOOL_UNKNOWN');
    for (const op of Object.keys(OUT_OF_SCOPE_HARD_DENY)) {
      const q = gatePolicy();
      q.arg_rules[TOOL].op_kind = op;
      const e = explainCall(q, TOOL, { amount: 5 });
      assert.equal(e.decision, 'DENY', op);
      assert.equal(e.steps.at(-1).reason, 'OUT_OF_SCOPE_OP_HARD_DENY');
    }
    const secret = explainCall(p, TOOL, { amount: 5, note: 'ghp_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8' });
    assert.equal(secret.decision, 'DENY');
    assert.equal(secret.steps.at(-1).step, 'dlp');
  });
});
