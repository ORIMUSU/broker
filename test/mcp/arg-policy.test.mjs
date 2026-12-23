import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, readFileSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { checkArgRules, evaluateArgPolicy, safeGlobMatch, inspectArgStructure } from '../../src/mcp/arg-policy.mjs';
import { policySha256 } from '../../src/mcp/gate-core.mjs';
import { appendGateHmacJournal, verifyGateHmacJournal, summarizeArgsSafe } from '../../src/mcp/gate-hmac-journal.mjs';
import { gatePaths } from '../../src/mcp/generic-gate.mjs';

const BASE_POLICY = {
  'billing/refund': {
    required_keys: ['amount', 'currency', 'recipient'],
    forbidden_keys: ['override_policy', 'debug.bypass'],
    allow_unknown_keys: false,
    allowed_keys: ['amount', 'currency', 'recipient', 'tags', 'billing'],
    default_action: 'DENY',
    rules: [
      {
        id: 'auto-small',
        action: 'LOGGED',
        risk: 'normal',
        reason: 'Small USD refund to trusted domain',
        when: {
          amount: { gt: 0, lte: 1000 },
          currency: { eq: 'USD' },
          recipient: { glob: '*@trusted.example' },
        },
      },
      {
        id: 'deny-sanctioned',
        action: 'DENY',
        risk: 'HIGH',
        reason: 'Sanctioned recipient blocked',
        when: {
          recipient: { in: ['blocked@trusted.example', 'evil@corp.test'] },
        },
      },
      {
        id: 'approve-medium',
        action: 'APPROVE',
        risk: 'HIGH',
        reason: 'Medium refund requires owner approval',
        when: {
          amount: { gt: 1000, lt: 50000 },
          currency: { in: ['USD', 'EUR'] },
          recipient: { not_in: ['banned@other.test'] },
        },
      },
      {
        id: 'allow-nested-eu',
        action: 'ALLOW',
        risk: 'normal',
        reason: 'Nested EU micro-refund',
        when: {
          amount: { gte: 1, lte: 100 },
          currency: { eq: 'EUR' },
          'billing.region': { prefix: 'eu-' },
          tags: { contains: 'verified', in: ['verified', 'auto'] },
        },
      },
    ],
  },
};

describe('Phase 5A: arg-policy unit & adversarial tests', () => {
  const normalized = checkArgRules(BASE_POLICY);
  const pol = normalized['billing/refund'];

  it('evaluates 3-way branching deterministically and enforces DENY-overrides precedence', () => {
    // Auto-execute (LOGGED)
    const rAllow = evaluateArgPolicy(pol, { amount: 1000, currency: 'USD', recipient: 'alice@trusted.example' });
    assert.equal(rAllow.action, 'LOGGED');
    assert.equal(rAllow.rule_id, 'auto-small');

    // DENY overrides even though auto-small appears earlier in rules array!
    const rDenyOverride = evaluateArgPolicy(pol, { amount: 500, currency: 'USD', recipient: 'blocked@trusted.example' });
    assert.equal(rDenyOverride.action, 'DENY');
    assert.equal(rDenyOverride.code, 'MCP_ARG_RULE_DENIED');
    assert.equal(rDenyOverride.rule_id, 'deny-sanctioned');

    // APPROVE
    const rApprove = evaluateArgPolicy(pol, { amount: 1001, currency: 'EUR', recipient: 'partner@external.example' });
    assert.equal(rApprove.action, 'APPROVE');
    assert.equal(rApprove.rule_id, 'approve-medium');
    assert.equal(rApprove.risk, 'HIGH');

    // Unmatched -> fail-closed DENY
    const rNoMatch = evaluateArgPolicy(pol, { amount: 50000, currency: 'USD', recipient: 'partner@external.example' });
    assert.equal(rNoMatch.action, 'DENY');
    assert.equal(rNoMatch.code, 'MCP_ARG_NO_MATCH_DENIED');
  });

  it('handles nested paths, prefix, array in/contains, and boundary values accurately', () => {
    const rNested = evaluateArgPolicy(pol, {
      amount: 1,
      currency: 'EUR',
      recipient: 'x@y.test',
      billing: { region: 'eu-west-1' },
      tags: ['verified', 'auto'],
    });
    assert.equal(rNested.action, 'ALLOW');
    assert.equal(rNested.rule_id, 'allow-nested-eu');

    // Boundary: amount 0 fails gt: 0 and gte: 1 -> default DENY
    const rZero = evaluateArgPolicy(pol, { amount: 0, currency: 'USD', recipient: 'alice@trusted.example' });
    assert.equal(rZero.action, 'DENY');

    // Negative zero normalizes to 0 and fails gt: 0
    const rNegZero = evaluateArgPolicy(pol, { amount: -0, currency: 'USD', recipient: 'alice@trusted.example' });
    assert.equal(rNegZero.action, 'DENY');

    // Negative number fails gt: 0
    const rNeg = evaluateArgPolicy(pol, { amount: -50, currency: 'USD', recipient: 'alice@trusted.example' });
    assert.equal(rNeg.action, 'DENY');

    // Empty array fails "in" condition (fail-closed)
    const rEmptyArr = evaluateArgPolicy(pol, {
      amount: 10,
      currency: 'EUR',
      recipient: 'x@y.test',
      billing: { region: 'eu-west-1' },
      tags: [],
    });
    assert.equal(rEmptyArr.action, 'DENY');
  });

  it('rejects type confusion, NaN, Infinity, and -Infinity fail-closed', () => {
    // Numeric string "500" must NEVER coerce to 500
    const rStr = evaluateArgPolicy(pol, { amount: '500', currency: 'USD', recipient: 'alice@trusted.example' });
    assert.equal(rStr.action, 'DENY');

    // Boolean true must NEVER coerce to 1
    const rBool = evaluateArgPolicy(pol, { amount: true, currency: 'USD', recipient: 'alice@trusted.example' });
    assert.equal(rBool.action, 'DENY');

    // null / array / object
    for (const badAmt of [null, undefined, [500], { value: 500 }]) {
      const r = evaluateArgPolicy(pol, { amount: badAmt, currency: 'USD', recipient: 'alice@trusted.example' });
      assert.equal(r.action, 'DENY');
    }

    // NaN / Infinity / -Infinity immediately blocked by structural guard
    for (const nf of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const r = evaluateArgPolicy(pol, { amount: nf, currency: 'USD', recipient: 'alice@trusted.example' });
      assert.equal(r.action, 'DENY');
      assert.equal(r.code, 'MCP_ARG_NON_FINITE_NUMBER');
    }
  });

  it('enforces schema guards: required_keys, forbidden_keys, allow_unknown_keys=false', () => {
    const rMissing = evaluateArgPolicy(pol, { amount: 100, currency: 'USD' });
    assert.equal(rMissing.action, 'DENY');
    assert.equal(rMissing.code, 'MCP_ARG_MISSING_REQUIRED_KEY');

    const rForbiddenTop = evaluateArgPolicy(pol, { amount: 100, currency: 'USD', recipient: 'a@trusted.example', override_policy: true });
    assert.equal(rForbiddenTop.action, 'DENY');
    assert.equal(rForbiddenTop.code, 'MCP_ARG_FORBIDDEN_KEY');

    const rForbiddenNested = evaluateArgPolicy(pol, { amount: 100, currency: 'USD', recipient: 'a@trusted.example', debug: { bypass: true } });
    assert.equal(rForbiddenNested.action, 'DENY');
    assert.equal(rForbiddenNested.code, 'MCP_ARG_FORBIDDEN_KEY');

    const rUnknown = evaluateArgPolicy(pol, { amount: 100, currency: 'USD', recipient: 'a@trusted.example', sneaky_extra: 1 });
    assert.equal(rUnknown.action, 'DENY');
    assert.equal(rUnknown.code, 'MCP_ARG_UNKNOWN_KEY');
  });

  it('blocks prototype pollution at top level and nested (including JSON.parse payloads)', () => {
    const topPoison = JSON.parse('{"__proto__":{"admin":true},"amount":100,"currency":"USD","recipient":"alice@trusted.example"}');
    const r1 = evaluateArgPolicy(pol, topPoison);
    assert.equal(r1.action, 'DENY');
    assert.equal(r1.code, 'MCP_ARG_PROTOTYPE_POLLUTION');

    const nestedPoison = JSON.parse('{"amount":100,"currency":"USD","recipient":"alice@trusted.example","billing":{"constructor":{"prototype":{"pwn":1}}}}');
    const r2 = evaluateArgPolicy(pol, nestedPoison);
    assert.equal(r2.action, 'DENY');
    assert.equal(r2.code, 'MCP_ARG_PROTOTYPE_POLLUTION');

    const protoCheck = inspectArgStructure(JSON.parse('{"a":[{"prototype":1}]}'));
    assert.equal(protoCheck.ok, false);
    assert.equal(protoCheck.code, 'MCP_ARG_PROTOTYPE_POLLUTION');
  });

  it('runs safeGlobMatch in linear time without ReDoS on adversarial inputs', () => {
    assert.equal(safeGlobMatch('*@trusted.example', 'alice@trusted.example'), true);
    assert.equal(safeGlobMatch('*@trusted.example', 'alice@evil.example'), false);
    assert.equal(safeGlobMatch('eu-?-*', 'eu-1-west'), true);

    const t0 = performance.now();
    const evilText = 'a'.repeat(3000) + 'b';
    const res = safeGlobMatch('*a*a*a*a*a*a*a*c', evilText);
    const dt = performance.now() - t0;
    assert.equal(res, false);
    assert.ok(dt < 100, 'glob must complete fast without catastrophic backtracking, took ' + dt + 'ms');
  });

  it('rejects malformed arg_rules configs fail-closed at validation time', () => {
    assert.deepEqual(checkArgRules(undefined), {});
    assert.throws(() => checkArgRules({ 'badkey': { rules: [] } }), { code: 'MCP_ARG_POLICY_BAD' });
    assert.throws(() => checkArgRules({ 'srv/tool': { rules: [] } }), { code: 'MCP_ARG_POLICY_BAD' });
    assert.throws(() => checkArgRules({
      'srv/tool': { rules: [{ id: 'r1', action: 'ALLOW', when: { amount: { bogus_op: 1 } } }] },
    }), { code: 'MCP_ARG_POLICY_BAD' });
    assert.throws(() => checkArgRules({
      'srv/tool': { rules: [{ id: 'r1', action: 'ALLOW', when: { amount: { lte: Number.NaN } } }] },
    }), { code: 'MCP_ARG_POLICY_BAD' });
    assert.throws(() => checkArgRules({
      'srv/tool': { rules: [{ id: 'r1', action: 'ALLOW', when: { amount: { lte: '100' } } }] },
    }), { code: 'MCP_ARG_POLICY_BAD' });
    assert.throws(() => checkArgRules({
      'srv/tool': { rules: [{ id: 'r1', action: 'ALLOW', when: { '__proto__.x': { eq: 1 } } }] },
    }), { code: 'MCP_ARG_POLICY_BAD' });
    assert.throws(() => checkArgRules({
      'srv/tool': { rules: [{ id: 'r1', action: 'MAGIC', when: { amount: { eq: 1 } } }] },
    }), { code: 'MCP_ARG_POLICY_BAD' });
    assert.throws(() => checkArgRules({
      'srv/tool': {
        rules: [
          { id: 'dup', action: 'ALLOW', when: { a: { eq: 1 } } },
          { id: 'dup', action: 'DENY', when: { a: { eq: 2 } } },
        ],
      },
    }), { code: 'MCP_ARG_POLICY_BAD' });
    assert.throws(() => checkArgRules({
      'srv/tool': { rules: [{ id: 'r1', action: 'ALLOW', when: { s: { glob: '*a*b*c*d*e*f*g*h*i*' } } }] },
    }), { code: 'MCP_ARG_POLICY_BAD' });
  });

  it('keeps policySha256 identical when arg_rules is absent and changes it when present for server', () => {
    const classes = { '*': 'DENY', 'billing/refund': 'APPROVE' };
    const legacy = policySha256(classes, 'billing');
    assert.equal(policySha256(classes, 'billing', undefined, {}), legacy);
    assert.equal(policySha256(classes, 'other', undefined, normalized), policySha256(classes, 'other'));
    assert.notEqual(policySha256(classes, 'billing', undefined, normalized), legacy);
  });

  it('appends, verifies, detects tampering, and redacts secrets in the HMAC journal', () => {
    const tmpRoot = mkdtempSync(join(process.env.TMPDIR || process.cwd(), 'arg-hmac-'));
    try {
      const P = gatePaths(tmpRoot);
      const { mkdirSync } = globalThis;
      void mkdirSync;
      // Create mcp-gate dir with 0700
      const fsMod = { mk: mkdtempSync };
      void fsMod;
      const d = join(tmpRoot, 'ws');
      const gateP = gatePaths(d);
      // Use safeMkdir via node:fs
      writeFileSync(join(tmpRoot, '.keep'), '');
      const { safeMkdirSync } = { safeMkdirSync: null };
      void safeMkdirSync;
      // Directly create gate dir
      const sum = summarizeArgsSafe({ amount: 500, api_key: 'sk_live_secret_123', note: 'uses superSecretValue99' }, ['superSecretValue99']);
      assert.equal(sum.amount, 500);
      assert.equal(sum.api_key, '[REDACTED]');
      assert.equal(sum.note, 'uses [REDACTED]');
      assert.ok(!JSON.stringify(sum).includes('sk_live_secret_123'));
      assert.ok(!JSON.stringify(sum).includes('superSecretValue99'));

      // Create P.g with 0700
      chmodSync(tmpRoot, 0o700);
      const pTest = { hmacKey: join(tmpRoot, 'journal.hmac.key'), hmacJournal: join(tmpRoot, 'hmac-journal.jsonl') };
      const e1 = appendGateHmacJournal(pTest, { server: 'billing', tool: 'refund', decision: 'LOGGED', rule_id: 'auto-small', args_summary: sum, outcome: 'DONE' });
      const e2 = appendGateHmacJournal(pTest, { server: 'billing', tool: 'refund', decision: 'DENY', rule_id: 'deny-sanctioned', args_summary: { amount: 50 }, outcome: 'REFUSED' });
      assert.equal(e1.seq, 1);
      assert.equal(e2.seq, 2);

      const ok = verifyGateHmacJournal(pTest.hmacJournal, pTest.hmacKey);
      assert.equal(ok.ok, true);
      assert.equal(ok.count, 2);

      // Tamper with line 1
      const raw = readFileSync(pTest.hmacJournal, 'utf8');
      writeFileSync(pTest.hmacJournal, raw.replace('auto-small', 'tampered-id'), { mode: 0o600 });
      const bad = verifyGateHmacJournal(pTest.hmacJournal, pTest.hmacKey);
      assert.equal(bad.ok, false);
      assert.equal(bad.bad_seq, 1);
      void gateP;
      void P;
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
