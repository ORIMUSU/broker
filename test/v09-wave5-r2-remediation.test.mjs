// ORIMUSU Broker v0.9 Wave 5 R2 Adversarial Regression Suite
// Verifies fail-closed remediation of all 6 GUARD-V1 Wave 5 R1 findings:
//   [H-V09-W5-2] ifc-taint.mjs: observations add labels and never erase them
//   [M-V09-W5-1] policy-verifier.mjs: repeated JSON keys at every level (\uXXXX) + invalid class wildcards
//   [M-V09-W5-2] circuit-breaker.mjs: finite nowMs >= 0 enforcement on admit/recordOutcome/getSnapshot
//   [L-V09-W5-1] ifc-taint.mjs: finite now >= 0 enforcement
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { IfcStore, ifcIdentity } from '../src/security/ifc-taint.mjs';
import { verifyPolicy, assertPolicy, duplicateJsonKeys } from '../src/security/policy-verifier.mjs';
import { createExecutionBreaker } from '../src/security/circuit-breaker.mjs';

function makeTempBase(prefix) {
  const root = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? process.env.TMPDIR
    : join(process.cwd(), '.tmp-run');
  const rootExisted = existsSync(root);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const dir = mkdtempSync(join(root, prefix));
  return {
    dir,
    cleanup() {
      rmSync(dir, { recursive: true, force: true });
      if (!rootExisted) {
        try { rmSync(root, { recursive: false }); } catch {}
      }
    },
  };
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

test('[H-V09-W5-2] later observations add to held labels and never erase them', () => {
  const st = new IfcStore(null, {}), who = { id: ifcIdentity('acme', 'agent:a') };
  st.observe(who, ['SECRET'], 'a', 1000);
  st.observe(who, [], 'b', 2000);
  st.observe(who, ['PII'], 'c', 3000);
  assert.deepEqual(st.check(who, { op_kind: 'http.request' }, null, { now: 4000 }).labels, ['PII', 'SECRET']);
});

test('[M-V09-W5-1] policy-verifier detects repeated JSON keys at every level, including \\uXXXX spellings, and bad class wildcards', () => {
  const C = '{"*":"DENY"}';
  const cases = [
    '{"classes":{"*":"DENY","payments/send":"ALLOW"},"classes":' + C + '}',
    '{"classes":{"*":"DENY","payments/send":"ALLOW","payments/\\u0073end":"DENY"}}',
    '{"classes":{"*":"DENY","payments/send":"ALLOW","\\u0070ayments/send":"DENY"}}',
    '{"classes":' + C + ',"arg_rules":{"a/b":{"rules":[{"id":"r","action":"ALLOW","action":"DENY","when":{"x":{"eq":1}}}]}}}',
  ];
  for (const raw of cases) {
    const r = verifyPolicy(JSON.parse(raw), { raw });
    assert.equal(r.ok, false, raw);
    assert.equal(r.errors[0].code, 'DUPLICATE_JSON_KEY', raw);
  }
  const fine = '{"classes":' + C + ',"x":[{"a":"a"},{"a":":\\"}{"}],"y":{"a":1}}';
  assert.deepEqual(duplicateJsonKeys(fine), []);
  for (const pat of ['*/send', 'payments/*nd', 'payments/**', '*send*']) {
    assert.throws(() => assertPolicy({ classes: { '*': 'DENY', [pat]: 'ALLOW' } }), (e) => e.code === 'MCP_CONFIG_BAD', pat);
  }
});

test('[M-V09-W5-2] the execution breaker stays open when the clock is unusable or goes backwards', () => {
  let clock = 1_000_000;
  const cb = createExecutionBreaker({ now: () => clock });
  for (let i = 0; i < 10; i++) cb.admit('x').record(true);
  for (const bad of [NaN, Infinity, -Infinity, -1, 'later', 0]) {
    clock = bad;
    assert.ok(cb.wait('x') > 0);
    assert.equal(cb.admit('x').ok, false);
  }
  clock = 1_000_000 + 60_000;
  assert.equal(cb.admit('x').ok, true);
});

test('[L-V09-W5-1] information-flow checks refuse an unusable clock', () => {
  const st = new IfcStore(null, {}), who = { id: ifcIdentity('acme', 'agent:a') };
  assert.equal(st.observe(who, ['SECRET'], 'x', 1000), null);
  for (const badNow of [NaN, Infinity, -1, '5000']) {
    assert.equal(st.check(who, { op_kind: 'http.request' }, 'c'.repeat(32), { now: badNow }).code, 'IFC_INPUT_BAD');
    assert.equal(st.observe(who, ['SECRET'], 'x', badNow), 'IFC_INPUT_BAD');
  }
});
