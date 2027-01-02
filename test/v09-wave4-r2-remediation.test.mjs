import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { sockDir } from './helpers/sock-dir.mjs';
import { gateWs, gatePolicy, TOOL } from './helpers/gate-policy.mjs';
import { takeSnapshot, policyDrift, rollbackPolicy, loadSnapshot } from '../src/security/policy-migration.mjs';
import { canon, sha256 } from '../src/mcp/gate-core.mjs';

describe('v0.9 Wave 4 R2 Remediation (GUARD-V1 6 findings)', () => {
  it('[M-V09-W4-1] drift and rollback reject a swapped snapshot and a recomputed digest', () => {
    const g = gateWs(sockDir('w4r-'));
    const s1 = takeSnapshot(g.P, { label: 'one' });
    g.put(gatePolicy({ [TOOL]: 'APPROVE' }));
    const s2 = takeSnapshot(g.P, { label: 'two' });
    assert.equal(policyDrift(g.P).drifted, false);
    const backup = readFileSync(g.snap(s2.id), 'utf8');
    copyFileSync(g.snap(s1.id), g.snap(s2.id));
    const tampered = (e) => e.code === 'POLICY_SNAPSHOT_TAMPERED';
    assert.throws(() => policyDrift(g.P, s2.id), tampered);
    assert.throws(() => rollbackPolicy(g.P, s2.id), tampered);

    const { sha256: _, ...body } = JSON.parse(backup);
    body.policy.classes[TOOL] = 'ALLOW';
    writeFileSync(g.snap(s2.id), JSON.stringify({ ...body, sha256: sha256(canon(body)) }), { mode: 0o600 });
    assert.throws(() => loadSnapshot(g.P, s2.id), tampered);
    assert.throws(() => rollbackPolicy(g.P, s2.id), tampered);
    assert.equal(g.get().classes[TOOL], 'APPROVE');

    writeFileSync(g.snap(s2.id), backup);
    assert.equal(policyDrift(g.P, s2.id).drifted, false);
    writeFileSync(g.P.policyJournal, readFileSync(g.P.policyJournal, 'utf8').replace('"label":"one"', '"label":"uno"'));
    assert.throws(() => rollbackPolicy(g.P, s2.id), (e) => e.code === 'MCP_POLICY_JOURNAL_BAD');
  });
});
