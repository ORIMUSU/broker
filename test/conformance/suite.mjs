// Common Spec v2 Conformance Kit suite:
// 1. All 4 representative archetypes (stripetest.refund, ghstate.issue_update, objstore.delete, webhook.send) PASS.
// 2. Archetype-specific boundary tests: Remote CAS 412/409 NOT_SENT, non-versioned delete absence proof asymmetry,
//    one-way webhook E1 owner-signed opt-in, and count-based Grant v2 E2E.
// 3. Falsifiability / mutation meta-tests: deliberately broken adapters MUST make the Conformance Kit FAIL.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, readFileSync, writeFileSync, chmodSync, copyFileSync, realpathSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { runConformanceKit } from '../../tools/conformance-kit.mjs';
import { loadActuators } from '../../src/actuators/load.mjs';
import { REGISTRY } from '../../src/actuators/index.mjs';
import { createActuatorEngine } from '../../src/actuate.mjs';
import { delegationSha, buildE1OptInStatement, E1_OPTIN_NS } from '../../src/delegation.mjs';
import { buildGrantStatement, GRANT_NS, GRANT_V2_NS } from '../../src/grant.mjs';
import { buildStatement } from '../../src/approval.mjs';
import { createMockGhStateServer } from '../../examples/ops/ghstate-issue-update/mock-ghstate-server.mjs';
import * as ghOp from '../../examples/ops/ghstate-issue-update/ghstate-issue-update.mjs';
import { createMockObjStoreServer } from '../../examples/ops/objstore-delete/mock-objstore-server.mjs';
import * as objOp from '../../examples/ops/objstore-delete/objstore-delete.mjs';
import { createMockStripeServer } from '../../examples/ops/stripe-test-refund/mock-stripe-server.mjs';
import * as stripeOp from '../../examples/ops/stripe-test-refund/stripe-test-refund.mjs';
import { createMockWebhookServer } from '../../examples/ops/webhook-send/mock-webhook-server.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const WT = join(HERE, '..', '..');
const OPS_DIR = join(WT, 'examples', 'ops');
const SRC_DIR = join(OPS_DIR, 'stripe-test-refund');
const BASE = realpathSync(process.env.TMPDIR || tmpdir());
const root = mkdtempSync(join(BASE, 'cksuite-'));
chmodSync(root, 0o700);
test.after(() => rmSync(root, { recursive: true, force: true }));

const sha = (s) => createHash('sha256').update(s).digest('hex');
const rid = () => randomBytes(16).toString('hex');
const failedIds = (r) => r.checks.filter((c) => !c.ok).map((c) => c.id);

const FP = 'SHA256:' + 'B'.repeat(43);
const fakeVerifier = async (bytes, sig, { namespace, principal }) => sig === `FAKE:${namespace}:${principal}:${sha(bytes)}`;
const fakeProofSig = (bytes) => `FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(bytes)}`;
const fakeGrantVerifier = Object.assign(
  async (bytes, sig, opts) => {
    const ns = opts && opts.namespace ? opts.namespace : (Buffer.from(bytes).toString('utf8', 0, 22) === 'IMMUNE-GUARD-GRANT-v2\n' ? GRANT_V2_NS : 'immune-guard-grant-v1');
    return sig === `GV:${ns}:${sha(bytes)}`;
  },
  { fingerprints: new Set([FP]) },
);
const makeDelLookup = (list) => {
  const m = new Map(list.map((d) => [delegationSha(d), d]));
  return { get: (k) => m.get(k) ?? null, snapshot: () => ({ sha256: sha(JSON.stringify([...m.keys()])), records: [...m.entries()] }) };
};

// ---- 1. All 4 Representative Archetypes ----

test('conformance kit: Archetype 1 (Money) stripetest.refund passes every check', async () => {
  const r = await runConformanceKit({
    manifestPath: join(OPS_DIR, 'stripe-test-refund', 'actuators.json'),
    opKind: 'stripetest.refund',
    fixturePath: join(OPS_DIR, 'stripe-test-refund', 'conformance-fixture.mjs'),
    tmpBase: BASE,
  });
  assert.equal(r.ok, true, JSON.stringify(r.checks.filter((c) => !c.ok)));
  assert.ok(r.checks.length >= 17, String(r.checks.length));
});

test('conformance kit: Archetype 2 (State Change) ghstate.issue_update passes every check', async () => {
  const r = await runConformanceKit({
    manifestPath: join(OPS_DIR, 'ghstate-issue-update', 'actuators.json'),
    opKind: 'ghstate.issue_update',
    fixturePath: join(OPS_DIR, 'ghstate-issue-update', 'conformance-fixture.mjs'),
    tmpBase: BASE,
  });
  assert.equal(r.ok, true, JSON.stringify(r.checks.filter((c) => !c.ok)));
  assert.ok(r.checks.length >= 16, String(r.checks.length));
});

test('conformance kit: Archetype 3 (Delete) objstore.delete passes every check', async () => {
  const r = await runConformanceKit({
    manifestPath: join(OPS_DIR, 'objstore-delete', 'actuators.json'),
    opKind: 'objstore.delete',
    fixturePath: join(OPS_DIR, 'objstore-delete', 'conformance-fixture.mjs'),
    tmpBase: BASE,
  });
  assert.equal(r.ok, true, JSON.stringify(r.checks.filter((c) => !c.ok)));
  assert.ok(r.checks.length >= 16, String(r.checks.length));
});

test('conformance kit: Archetype 4 (Send) webhook.send passes every check', async () => {
  const r = await runConformanceKit({
    manifestPath: join(OPS_DIR, 'webhook-send', 'actuators.json'),
    opKind: 'webhook.send',
    fixturePath: join(OPS_DIR, 'webhook-send', 'conformance-fixture.mjs'),
    tmpBase: BASE,
  });
  assert.equal(r.ok, true, JSON.stringify(r.checks.filter((c) => !c.ok)));
  assert.ok(r.checks.length >= 17, String(r.checks.length));
});

// ---- 2. Archetype-Specific Boundary Tests ----

test('boundary (ghstate.issue_update): broker_recheck stale ETag -> NOT_SENT, mock rejects If-Match with 400 (L-1), and 409 idempotency conflict -> NOT_SENT', async () => {
  const d = join(root, 'gh-cas');
  mkdirSync(d, { mode: 0o700 });
  const tok = 'ghs_boundary_test_token_123456';
  const tokFile = join(d, 'tok');
  writeFileSync(tokFile, tok + '\n', { mode: 0o600 });
  const mock = createMockGhStateServer({
    expectedToken: tok,
    issues: {
      'acme/app#10': { repo: 'acme/app', issue_number: 10, state: 'open', title: 'Original', etag: '"etag_init"' },
    },
  });
  const { origin } = await mock.start();
  try {
    const cfg = { api_base: origin, token_file: tokFile, http_timeout_ms: 5000 };
    const res1 = ghOp.resolveTarget({ args: { issue_ref: 'acme/app/issues/10', state: 'closed', title: 'Close it', expected_etag: '"etag_init"' } });
    assert.equal(res1.ok, true);
    assert.equal(res1.plan.precondition.enforced_by, 'broker_recheck');
    mock.driftEtag('acme/app', 10, '"etag_drifted"');
    const exStale = await ghOp.execute(res1.plan, rid(), { config: cfg });
    assert.equal(exStale.outcome, 'NOT_SENT');
    assert.equal(exStale.code, 'PRECONDITION_FAILED');
    assert.equal(mock.getCommits().length, 0);

    // Real GitHub REST L-1 parity: PATCH with If-Match is rejected with HTTP 400
    const rawIfMatch = await fetch(origin + '/v1/repos/acme/app/issues/10', {
      method: 'PATCH',
      headers: { authorization: 'Bearer ' + tok, 'content-type': 'application/json', 'if-match': '"etag_drifted"', 'x-idempotency-key': rid() },
      body: JSON.stringify({ state: 'closed', title: 'If-Match probe', body_digest: sha('probe') }),
    });
    assert.equal(rawIfMatch.status, 400);

    const attemptId = rid();
    const resOk = ghOp.resolveTarget({ args: { issue_ref: 'acme/app/issues/10', state: 'closed', title: 'Close it', expected_etag: '"etag_drifted"' } });
    const exOk = await ghOp.execute(resOk.plan, attemptId, { config: cfg });
    assert.equal(exOk.outcome, 'DELIVERED');
    const afterGet = await fetch(origin + '/v1/repos/acme/app/issues/10', { headers: { authorization: 'Bearer ' + tok } });
    const liveEtag = afterGet.headers.get('etag');
    const resConflict = ghOp.resolveTarget({ args: { issue_ref: 'acme/app/issues/10', state: 'open', title: 'Different payload', expected_etag: liveEtag } });
    const ex409 = await ghOp.execute(resConflict.plan, attemptId, { config: cfg });
    assert.equal(ex409.outcome, 'NOT_SENT');
    assert.equal(ex409.code, 'IDEMPOTENCY_CONFLICT');
  } finally {
    await mock.stop();
  }
});

test('boundary (objstore.delete): stale expected_state_sha -> 412 NOT_SENT, and non-versioned store caps absence proof at E2', async () => {
  const d = join(root, 'obj-m5');
  mkdirSync(d, { mode: 0o700 });
  const tok = 'obs_boundary_test_token_123456';
  const tokFile = join(d, 'tok');
  writeFileSync(tokFile, tok + '\n', { mode: 0o600 });
  const sGood = sha('live-object');
  const sStale = sha('stale-object');
  const mock = createMockObjStoreServer({
    expectedToken: tok,
    versioned: false,
    objects: { 'staging-bucket/exports/nv.json': { state_sha: sGood } },
  });
  const { origin } = await mock.start();
  try {
    const cfg = { api_base: origin, token_file: tokFile, http_timeout_ms: 5000 };
    const pStale = objOp.resolveTarget({ args: { object_ref: 'staging-bucket/exports/nv.json', expected_state_sha: sStale } });
    const ex412 = await objOp.execute(pStale.plan, rid(), { config: cfg });
    assert.equal(ex412.outcome, 'NOT_SENT');
    assert.equal(ex412.code, 'PRECONDITION_FAILED');
    assert.equal(mock.hasObject('staging-bucket/exports/nv.json'), true);

    const v = await objOp.verify({ attempt_id: rid() }, { config: cfg });
    assert.equal(v.reachable, true);
    assert.equal(v.found, false);
    assert.equal(v.evidence_tier, 'E2');
    assert.equal(v.lookup_complete, false);
    assert.equal(v.tombstone_verified, undefined);
  } finally {
    await mock.stop();
  }
});

test('boundary (webhook.send): E1 one-way opt-in requires owner-signed delegation v2, and count Grant v2 enforces cumulative budget', async () => {
  const d = join(root, 'wh-e1-grant');
  mkdirSync(d, { mode: 0o700 });
  const hmacKey = randomBytes(32);
  const hmac = (raw, dom) => createHmac('sha256', hmacKey).update(dom + '\0' + raw).digest('hex');
  const tok = 'whk_boundary_test_token_123456';
  const tokFile = join(d, 'tok');
  writeFileSync(tokFile, tok + '\n', { mode: 0o600 });
  const peer = { uid: process.getuid() };

  // Part A: One-way E1 manifest (historyEnabled: false)
  const mockE1 = createMockWebhookServer({ expectedToken: tok, historyEnabled: false });
  const { origin: originE1 } = await mockE1.start();
  try {
    const e1Dir = join(d, 'e1-op');
    mkdirSync(e1Dir, { mode: 0o700 });
    copyFileSync(join(OPS_DIR, 'webhook-send', 'webhook-send.mjs'), join(e1Dir, 'webhook-send.mjs'));
    const e1Man = JSON.parse(readFileSync(join(OPS_DIR, 'webhook-send', 'actuators.json'), 'utf8'));
    e1Man.operations['webhook.send'].max_evidence_tier = 'E1';
    const e1ManPath = join(e1Dir, 'actuators.json');
    writeFileSync(e1ManPath, JSON.stringify(e1Man), { mode: 0o600 });

    const actsE1 = await loadActuators(REGISTRY, { manifestPath: e1ManPath });
    const exp = new Date(Date.now() + 3600000).toISOString();
    const delV1 = { v: 1, delegator: 'owner:test', agent: 'agent:wh', op_kind: 'webhook.send', target: { kind: 'webhook_channel', id_pattern: 'webhook:alerts/*' }, conditions: [], expires_at: exp, approval: 'pre' };
    const delV2NoSig = { ...delV1, v: 2, min_evidence_tier: 'E1' };
    const e1Sig = `GV:${E1_OPTIN_NS}:${sha(buildE1OptInStatement(delV2NoSig))}`;
    const delV2Signed = { ...delV2NoSig, allow_e1_sig: e1Sig };

    const engine = createActuatorEngine({
      actuators: actsE1,
      delegations: makeDelLookup([delV1, delV2NoSig, delV2Signed]),
      journalFile: join(d, 'e1.jsonl'),
      hmac,
      verifier: fakeVerifier,
      grantVerifier: fakeGrantVerifier,
      approvalMode: 'test', agents: new Map([['agent:wh', new Set([process.getuid()])]]), selfUid: process.getuid(),
      ctxFor: () => ({ config: { api_base: originE1, token_file: tokFile, http_timeout_ms: 5000 } }),
    });

    const args = { channel: 'alerts/ops', message: 'One-way alert', message_count: 1 };
    const rV1 = await engine.prepare({ request_id: rid(), agent: 'agent:wh', op_kind: 'webhook.send', delegation_sha: delegationSha(delV1), args }, peer);
    assert.equal(rV1.verdict, 'DENIED');
    assert.equal(rV1.reason, 'EVIDENCE_TIER_BELOW_MIN');

    const rNoSig = await engine.prepare({ request_id: rid(), agent: 'agent:wh', op_kind: 'webhook.send', delegation_sha: delegationSha(delV2NoSig), args }, peer);
    assert.equal(rNoSig.verdict, 'DENIED');
    assert.equal(rNoSig.reason, 'E1_OWNER_SIG_REQUIRED');

    const okRid = rid();
    const prOk = await engine.prepare({ request_id: okRid, agent: 'agent:wh', op_kind: 'webhook.send', delegation_sha: delegationSha(delV2Signed), args }, peer);
    assert.equal(prOk.verdict, 'PREPARED');
    const st = buildStatement({ kind: 'approve', nonce: rid(), op: 'webhook.send', env: 'E-C', recipient: { id: prOk.target_id }, preview: { text: prOk.content }, labels: { c: 'public', i: 'clean' }, expires_at: new Date(Date.now() + 600000).toISOString(), bind_sha256: prOk.bind_sha256, preview_sha256: prOk.preview_sha256, op_kind: 'webhook.send' });
    const sig = fakeProofSig(st.bytes);
    const rOk = await engine.request({ request_id: okRid, agent: 'agent:wh', op_kind: 'webhook.send', delegation_sha: delegationSha(delV2Signed), args, proof: { statement: st.bytes.toString('utf8'), sig } }, peer);
    assert.equal(rOk.outcome, 'DELIVERED');
    assert.equal(mockE1.getDeliveries().length, 1);
  } finally {
    await mockE1.stop();
  }

  // Part B: Count-based Grant v2 E2E on webhook.send (E2 history mode)
  const mockE2 = createMockWebhookServer({ expectedToken: tok, historyEnabled: true });
  const { origin: originE2 } = await mockE2.start();
  try {
    const actsE2 = await loadActuators(REGISTRY, { manifestPath: join(OPS_DIR, 'webhook-send', 'actuators.json') });
    const exp = new Date(Date.now() + 3600000).toISOString();
    const delE2 = { v: 1, delegator: 'owner:test', agent: 'agent:wh', op_kind: 'webhook.send', target: { kind: 'webhook_channel', id_pattern: 'webhook:alerts/*' }, conditions: [], expires_at: exp, approval: 'pre' };

    const engine = createActuatorEngine({
      actuators: actsE2,
      delegations: makeDelLookup([delE2]),
      journalFile: join(d, 'e2.jsonl'),
      hmac,
      verifier: fakeVerifier,
      grantVerifier: fakeGrantVerifier,
      approvalMode: 'test', agents: new Map([['agent:wh', new Set([process.getuid()])]]), selfUid: process.getuid(),
      ctxFor: () => ({ config: { api_base: originE2, token_file: tokFile, http_timeout_ms: 5000 } }),
    });

    const gId = rid();
    const gBytes = buildGrantStatement({
      v: 2,
      grant_id: gId,
      agent: 'agent:wh',
      op_kind: 'webhook.send',
      target_kind: 'webhook_channel',
      target_pattern: 'webhook:alerts/*',
      max_uses: 5,
      budget: { metric: 'message_count', unit: 'MESSAGES', max_total: 3, max_per_op: 2 },
      issued_at: new Date(Date.now() - 1000).toISOString(),
      expires_at: exp,
      issuer_fingerprint: FP,
    });
    const gSig = `GV:${GRANT_V2_NS}:${sha(gBytes)}`;
    const gAdd = await engine.grantAdd({ statement: gBytes.toString('utf8'), sig: gSig, cli: 'suite' }, peer);
    assert.equal(gAdd.registered, true, JSON.stringify(gAdd));

    const r1 = await engine.request({ request_id: rid(), agent: 'agent:wh', op_kind: 'webhook.send', delegation_sha: delegationSha(delE2), grant_id: gId, args: { channel: 'alerts/ops', message: 'Batch 1', message_count: 2 } }, peer);
    assert.equal(r1.outcome, 'DELIVERED');
    const r2 = await engine.request({ request_id: rid(), agent: 'agent:wh', op_kind: 'webhook.send', delegation_sha: delegationSha(delE2), grant_id: gId, args: { channel: 'alerts/ops', message: 'Batch 2', message_count: 1 } }, peer);
    assert.equal(r2.outcome, 'DELIVERED');
    const r3 = await engine.request({ request_id: rid(), agent: 'agent:wh', op_kind: 'webhook.send', delegation_sha: delegationSha(delE2), grant_id: gId, args: { channel: 'alerts/ops', message: 'Over budget', message_count: 1 } }, peer);
    assert.equal(r3.verdict, 'DENIED');
    assert.equal(r3.reason, 'GRANT_BUDGET_EXHAUSTED');
    assert.equal(mockE2.getDeliveries().length, 2);
  } finally {
    await mockE2.stop();
  }
});

// ---- 3. Falsifiability / Mutation Meta-Tests ----

/** copy the stripe example into a private dir, apply text mutations to the adapter, return paths */
function mutant(name, edits) {
  const d = join(root, name);
  mkdirSync(d, { mode: 0o700 });
  for (const f of ['stripe-test-refund.mjs', 'mock-stripe-server.mjs', 'conformance-fixture.mjs', 'actuators.json']) {
    copyFileSync(join(SRC_DIR, f), join(d, f));
  }
  let src = readFileSync(join(d, 'stripe-test-refund.mjs'), 'utf8');
  for (const [from, to] of edits) {
    assert.ok(src.includes(from), `${name}: anchor not found: ${from}`);
    src = src.replace(from, to);
  }
  writeFileSync(join(d, 'stripe-test-refund.mjs'), src, { mode: 0o600 });
  return { manifestPath: join(d, 'actuators.json'), fixturePath: join(d, 'conformance-fixture.mjs') };
}

const MUTANTS = [
  {
    name: 'non_deterministic_plan',
    expect: ['C2.determinism'],
    edits: [[
      "const preview_note = reason ? `Stripe test refund (${reason})` : 'Stripe test mode refund';",
      "const preview_note = 'Stripe test mode refund ' + (++globalThis.__ckMutN || (globalThis.__ckMutN = 1));",
    ]],
  },
  {
    name: 'secret_leak_in_note',
    expect: ['C7.secret_redaction'],
    edits: [[
      "const preview_note = reason ? `Stripe test refund (${reason})` : 'Stripe test mode refund';",
      "const preview_note = 'Stripe test mode refund ' + (() => { try { return String(loadConfig(ctx).api_key); } catch (e) { return 'ERR' + e.message; } })();",
    ]],
  },
  {
    name: 'unreachable_reported_not_found',
    expect: ['C5.unreachable_safe_stop'],
    edits: [[
      "if (!r.ok) return { reachable: false, found: false, observed: {} };\n    if (r.status !== 200",
      "if (!r.ok) return { reachable: true, found: false, lookup_complete: true, observed: {} };\n    if (r.status !== 200",
    ]],
  },
  {
    name: 'bidi_preview_note',
    expect: ['C2.preview'],
    edits: [[
      "const preview_note = reason ? `Stripe test refund (${reason})` : 'Stripe test mode refund';",
      "const preview_note = 'Stripe test mode refund\\u202E';",
    ]],
  },
  {
    name: 'forged_label_preview_note',
    expect: ['C2.preview'],
    edits: [[
      "const preview_note = reason ? `Stripe test refund (${reason})` : 'Stripe test mode refund';",
      "const preview_note = 'amount: 1 JPY';",
    ]],
  },
  {
    name: 'precondition_mode_mismatch',
    expect: ['C4.prepare'],
    edits: [[
      "enforced_by: 'broker_recheck',",
      "enforced_by: 'remote_cas',",
    ]],
  },
  {
    name: 'under_reported_budget_facts',
    expect: ['C2.budget'],
    edits: [[
      "facts: {\n        refund_minor: a.refund_minor,",
      "facts: {\n        refund_minor: 1,",
    ]],
  },
];

for (const m of MUTANTS) {
  test(`falsifiability: broken adapter "${m.name}" makes the conformance kit FAIL`, async () => {
    const p = mutant(m.name, m.edits);
    const r = await runConformanceKit({ manifestPath: p.manifestPath, opKind: 'stripetest.refund', fixturePath: p.fixturePath, tmpBase: BASE });
    assert.equal(r.ok, false, `kit must FAIL for ${m.name}`);
    const f = failedIds(r);
    assert.ok(m.expect.some((id) => f.includes(id)), `${m.name}: expected one of ${m.expect} to fail, failed=${JSON.stringify(f)}`);
  });
}

test('falsifiability: over-claimed evidence tier is clamped by core and never recorded above the owner max', async () => {
  const d = join(root, 'over_claimed_tier');
  mkdirSync(d, { mode: 0o700 });
  for (const f of ['stripe-test-refund.mjs', 'mock-stripe-server.mjs', 'conformance-fixture.mjs']) {
    copyFileSync(join(SRC_DIR, f), join(d, f));
  }
  const man = JSON.parse(readFileSync(join(SRC_DIR, 'actuators.json'), 'utf8'));
  writeFileSync(join(d, 'actuators.json'), JSON.stringify(man), { mode: 0o600 });
  const r = await runConformanceKit({ manifestPath: join(d, 'actuators.json'), opKind: 'stripetest.refund', fixturePath: join(d, 'conformance-fixture.mjs'), tmpBase: BASE });
  const c8 = r.checks.find((c) => c.id === 'C8.ledger_audit');
  assert.ok(c8 && c8.ok && /tierBoundOk=true/.test(c8.detail), JSON.stringify(r.checks));
});

// ---- 4. D2=B E2E Tests on Representative High-Risk Archetypes (Money: stripetest.refund & Delete: objstore.delete) ----
const UID = process.getuid();

test('D2=B (stripetest.refund / Money): bounded owner-signed Grant v2 E2E + all fail-closed negative cases', async () => {
  const d = join(root, 'd2b-stripe');
  mkdirSync(d, { mode: 0o700 });
  const tokFile = join(d, 'stripe.token');
  writeFileSync(tokFile, 'sk_test_d2b_stripe_canary_99999999\n', { mode: 0o600 });
  const mock = createMockStripeServer({
    expectedApiKey: 'sk_test_d2b_stripe_canary_99999999',
    paymentIntents: {
      pi_d2b_001: { amount: 20000, currency: 'jpy' },
    },
  });
  const { origin } = await mock.start();
  try {
    const man = JSON.parse(readFileSync(join(OPS_DIR, 'stripe-test-refund', 'actuators.json'), 'utf8'));
    const ownerSpec = man.operations['stripetest.refund'];
    const act = Object.freeze({ meta: stripeOp.meta, resolveTarget: stripeOp.resolveTarget, execute: stripeOp.execute, verify: stripeOp.verify, ownerSpec });
    const widensAct = Object.freeze({ meta: { ...stripeOp.meta, op_kind: 'stripetest.widens', widens_authority: true }, resolveTarget: stripeOp.resolveTarget, execute: stripeOp.execute, verify: stripeOp.verify, ownerSpec });
    const del = {
      v: 1, delegator: 'owner:test', agent: 'agent:st', op_kind: 'stripetest.refund',
      target: { kind: 'stripe_test_pi', id_pattern: 'stripe-test:pi_d2b_*' },
      conditions: [], expires_at: '2027-01-01T00:00:00Z', approval: 'card',
    };
    const delSpoof = { ...del, op_kind: 'stripetest.widens' };
    const store = new Map([[delegationSha(del), del], [delegationSha(delSpoof), delSpoof]]);
    const clock = { t: Date.parse('2026-12-19T00:00:00Z') };
    const hmacKey = createHash('sha256').update(d).digest();
    const hmac = (raw, dom) => createHmac('sha256', hmacKey).update(dom + '\0' + raw).digest('hex');
    const mkEngine = () => createActuatorEngine({
      actuators: new Map([['stripetest.refund', act], ['stripetest.widens', widensAct]]),
      ctxFor: () => ({ config: { api_base: origin, key_file: tokFile, http_timeout_ms: 5000 } }),
      journalFile: join(d, 'journal.jsonl'),
      hmac,
      delegations: { get: (s) => store.get(s) ?? null },
      agents: new Map([['agent:st', new Set([UID])]]),
      now: () => clock.t,
      approvalMode: 'test',
      verifier: async () => false,
      grantVerifier: fakeGrantVerifier,
      selfUid: UID,
    });
    const engine = mkEngine();
    const peer = { uid: UID };
    const signG = (obj) => {
      const bytes = buildGrantStatement(obj);
      const ns = obj.v === 2 ? GRANT_V2_NS : GRANT_NS;
      return { statement: bytes.toString('utf8'), sig: `GV:${ns}:${sha(bytes)}` };
    };
    const baseG = {
      agent: 'agent:st', op_kind: 'stripetest.refund', target_kind: 'stripe_test_pi', target_pattern: 'stripe-test:pi_d2b_*',
      max_uses: 10, issued_at: new Date(clock.t - 1000).toISOString(), expires_at: new Date(clock.t + 86400000).toISOString(), issuer_fingerprint: FP,
    };

    // Negative: grant v1 rejected
    await assert.rejects(() => engine.grantAdd(signG({ v: 1, grant_id: rid(), ...baseG }), peer), (e) => e.code === 'GRANT_FORBIDDEN_OP');
    // Negative: grant v2 missing allow_high_risk rejected
    await assert.rejects(() => engine.grantAdd(signG({ v: 2, grant_id: rid(), ...baseG, budget: { metric: 'amount', unit: 'JPY', max_total: 3000, max_per_op: 1000, per_window: { window_s: 3600, max_amount: 1500 } } }), peer), (e) => e.code === 'GRANT_FORBIDDEN_OP');
    // Negative: grant v2 missing per_window rejected
    await assert.rejects(() => engine.grantAdd(signG({ v: 2, allow_high_risk: true, grant_id: rid(), ...baseG, budget: { metric: 'amount', unit: 'JPY', max_total: 3000, max_per_op: 1000 } }), peer), (e) => e.code === 'GRANT_FORBIDDEN_OP');
    // Negative: widens_authority:true rejected even with allow_high_risk:true + all caps
    await assert.rejects(() => engine.grantAdd(signG({ v: 2, allow_high_risk: true, grant_id: rid(), ...baseG, op_kind: 'stripetest.widens', budget: { metric: 'amount', unit: 'JPY', max_total: 3000, max_per_op: 1000, per_window: { window_s: 3600, max_amount: 1500 } } }), peer), (e) => e.code === 'GRANT_FORBIDDEN_OP');

    // Positive: owner-signed Grant v2 with allow_high_risk:true + all caps + TTL
    const gId = rid();
    const gAdd = await engine.grantAdd(signG({
      v: 2, allow_high_risk: true, grant_id: gId, ...baseG,
      budget: { metric: 'amount', unit: 'JPY', max_total: 2500, max_per_op: 1000, per_window: { window_s: 3600, max_amount: 1500 } },
    }), peer);
    assert.equal(gAdd.registered, true);

    const run = (refund_minor, reqId = rid(), op_kind = 'stripetest.refund', useDel = del) => engine.request({
      request_id: reqId, agent: 'agent:st', op_kind, delegation_sha: delegationSha(useDel), grant_id: gId,
      args: { pi_id: 'pi_d2b_001', refund_minor, currency_code: 'JPY', reason: 'requested_by_customer' },
    }, peer);

    // Negative: op-kind spoofing -> GRANT_OP_MISMATCH
    const rSpoof = await run(500, rid(), 'stripetest.widens', delSpoof);
    assert.equal(rSpoof.verdict, 'DENIED');
    assert.equal(rSpoof.reason, 'GRANT_OP_MISMATCH');

    // Negative: exceeds max_per_op (1200 > 1000) -> GRANT_BOUND_EXCEEDED
    const rPer = await run(1200);
    assert.equal(rPer.verdict, 'DENIED');
    assert.equal(rPer.reason, 'GRANT_BOUND_EXCEEDED');

    // Positive: 900 JPY within caps -> DELIVERED
    const r1 = await run(900);
    assert.equal(r1.verdict, 'ADMITTED', JSON.stringify(r1));
    assert.equal(r1.outcome, 'DELIVERED', JSON.stringify(r1));

    // Negative: exceeds per_window (900 + 700 = 1600 > 1500) -> GRANT_RATE_LIMITED
    const rWin = await run(700);
    assert.equal(rWin.verdict, 'DENIED');
    assert.equal(rWin.reason, 'GRANT_RATE_LIMITED');

    // Advance past window, inject lost_before_commit -> UNKNOWN holds 1000 JPY reservation (D1=A)
    clock.t += 3601 * 1000;
    mock.queuePostFault('lost_before_commit');
    const unkId = rid();
    const rUnk = await run(1000, unkId);
    assert.equal(rUnk.outcome, 'UNKNOWN', JSON.stringify(rUnk));
    // Remaining: 2500 - 900(committed) - 1000(reserved) = 600 -> 700 denied (D1=A hold)
    const rHeld = await run(700);
    assert.equal(rHeld.verdict, 'DENIED');
    assert.equal(rHeld.reason, 'GRANT_BUDGET_EXHAUSTED');

    // E3 verify confirms NOT_FOUND -> auto-resolves not_executed -> releases 1000 JPY reservation
    const vRes = await engine.verify({ attempt_id: unkId });
    assert.equal(vRes.resolved, 'not_executed', JSON.stringify(vRes));

    // Now 1000 JPY succeeds (committed total = 1900)
    const r2 = await run(1000);
    assert.equal(r2.outcome, 'DELIVERED', JSON.stringify(r2));

    // Negative: cumulative budget exceeded (1900 + 700 = 2600 > 2500) -> GRANT_BUDGET_EXHAUSTED
    const rCum = await run(700);
    assert.equal(rCum.verdict, 'DENIED');
    assert.equal(rCum.reason, 'GRANT_BUDGET_EXHAUSTED');

    // Negative: expired TTL -> GRANT_EXPIRED
    clock.t += 86401 * 1000;
    const rExp = await run(100);
    assert.equal(rExp.verdict, 'DENIED');
    assert.equal(rExp.reason, 'GRANT_EXPIRED');
    assert.equal(mock.getRefunds().length, 2);
  } finally {
    await mock.stop();
  }
});

test('D2=B (objstore.delete / Delete): bounded owner-signed Grant v2 E2E + all fail-closed negative cases', async () => {
  const d = join(root, 'd2b-objstore');
  mkdirSync(d, { mode: 0o700 });
  const tokFile = join(d, 'obs.token');
  writeFileSync(tokFile, 'obs_d2b_delete_canary_88888888\n', { mode: 0o600 });
  const s1 = sha('del-1'), s2 = sha('del-2'), s3 = sha('del-3'), s4 = sha('del-4'), s5 = sha('del-5');
  const mock = createMockObjStoreServer({
    expectedToken: 'obs_d2b_delete_canary_88888888',
    versioned: true,
    objects: {
      'staging/d2b/f1.json': { state_sha: s1 },
      'staging/d2b/f2.json': { state_sha: s2 },
      'staging/d2b/f3.json': { state_sha: s3 },
      'staging/d2b/f4.json': { state_sha: s4 },
      'staging/d2b/f5.json': { state_sha: s5 },
    },
  });
  const { origin } = await mock.start();
  try {
    const man = JSON.parse(readFileSync(join(OPS_DIR, 'objstore-delete', 'actuators.json'), 'utf8'));
    const ownerSpec = man.operations['objstore.delete'];
    const act = Object.freeze({ meta: objOp.meta, resolveTarget: objOp.resolveTarget, execute: objOp.execute, verify: objOp.verify, ownerSpec });
    const widensAct = Object.freeze({ meta: { ...objOp.meta, op_kind: 'objstore.widens', widens_authority: true }, resolveTarget: objOp.resolveTarget, execute: objOp.execute, verify: objOp.verify, ownerSpec });
    const del = {
      v: 1, delegator: 'owner:test', agent: 'agent:ob', op_kind: 'objstore.delete',
      target: { kind: 'objstore_object', id_pattern: 'objstore:staging/d2b/*' },
      conditions: [], expires_at: '2027-01-01T00:00:00Z', approval: 'card',
    };
    const delSpoof = { ...del, op_kind: 'objstore.widens' };
    const store = new Map([[delegationSha(del), del], [delegationSha(delSpoof), delSpoof]]);
    const clock = { t: Date.parse('2026-12-19T00:00:00Z') };
    const hmacKey = createHash('sha256').update(d).digest();
    const hmac = (raw, dom) => createHmac('sha256', hmacKey).update(dom + '\0' + raw).digest('hex');
    const engine = createActuatorEngine({
      actuators: new Map([['objstore.delete', act], ['objstore.widens', widensAct]]),
      ctxFor: () => ({ config: { api_base: origin, token_file: tokFile, http_timeout_ms: 5000 } }),
      journalFile: join(d, 'journal.jsonl'),
      hmac,
      delegations: { get: (s) => store.get(s) ?? null },
      agents: new Map([['agent:ob', new Set([UID])]]),
      now: () => clock.t,
      approvalMode: 'test',
      verifier: async () => false,
      grantVerifier: fakeGrantVerifier,
      selfUid: UID,
    });
    const peer = { uid: UID };
    const signG = (obj) => {
      const bytes = buildGrantStatement(obj);
      const ns = obj.v === 2 ? GRANT_V2_NS : GRANT_NS;
      return { statement: bytes.toString('utf8'), sig: `GV:${ns}:${sha(bytes)}` };
    };
    const baseG = {
      agent: 'agent:ob', op_kind: 'objstore.delete', target_kind: 'objstore_object', target_pattern: 'objstore:staging/d2b/*',
      max_uses: 10, issued_at: new Date(clock.t - 1000).toISOString(), expires_at: new Date(clock.t + 86400000).toISOString(), issuer_fingerprint: FP,
    };

    // Negative: grant v1, missing allow_high_risk, missing per_window, widens_authority:true
    await assert.rejects(() => engine.grantAdd(signG({ v: 1, grant_id: rid(), ...baseG }), peer), (e) => e.code === 'GRANT_FORBIDDEN_OP');
    await assert.rejects(() => engine.grantAdd(signG({ v: 2, grant_id: rid(), ...baseG, budget: { metric: 'count', unit: 'OBJECTS', max_total: 2, max_per_op: 1, per_window: { window_s: 3600, max_amount: 1 } } }), peer), (e) => e.code === 'GRANT_FORBIDDEN_OP');
    await assert.rejects(() => engine.grantAdd(signG({ v: 2, allow_high_risk: true, grant_id: rid(), ...baseG, budget: { metric: 'count', unit: 'OBJECTS', max_total: 2, max_per_op: 1 } }), peer), (e) => e.code === 'GRANT_FORBIDDEN_OP');
    await assert.rejects(() => engine.grantAdd(signG({ v: 2, allow_high_risk: true, grant_id: rid(), ...baseG, op_kind: 'objstore.widens', budget: { metric: 'count', unit: 'OBJECTS', max_total: 2, max_per_op: 1, per_window: { window_s: 3600, max_amount: 1 } } }), peer), (e) => e.code === 'GRANT_FORBIDDEN_OP');

    // Positive: owner-signed Grant v2 (max_per_op=1, max_total=2, per_window=1 per 3600s)
    const gId = rid();
    const gAdd = await engine.grantAdd(signG({
      v: 2, allow_high_risk: true, grant_id: gId, ...baseG,
      budget: { metric: 'count', unit: 'OBJECTS', max_total: 2, max_per_op: 1, per_window: { window_s: 3600, max_amount: 1 } },
    }), peer);
    assert.equal(gAdd.registered, true);

    const run = (object_ref, expected_state_sha, reqId = rid(), op_kind = 'objstore.delete', useDel = del) => engine.request({
      request_id: reqId, agent: 'agent:ob', op_kind, delegation_sha: delegationSha(useDel), grant_id: gId,
      args: { object_ref, expected_state_sha },
    }, peer);

    // Negative: op-kind spoofing -> GRANT_OP_MISMATCH
    const rSpoof = await run('staging/d2b/f1.json', s1, rid(), 'objstore.widens', delSpoof);
    assert.equal(rSpoof.verdict, 'DENIED');
    assert.equal(rSpoof.reason, 'GRANT_OP_MISMATCH');

    // Positive: delete #1 succeeds
    const r1 = await run('staging/d2b/f1.json', s1);
    assert.equal(r1.verdict, 'ADMITTED', JSON.stringify(r1));
    assert.equal(r1.outcome, 'DELIVERED', JSON.stringify(r1));

    // Negative: per_window exceeded (1/1 in window) -> GRANT_RATE_LIMITED
    const rWin = await run('staging/d2b/f2.json', s2);
    assert.equal(rWin.verdict, 'DENIED');
    assert.equal(rWin.reason, 'GRANT_RATE_LIMITED');

    // Advance past window, inject lost_before_commit -> UNKNOWN holds 1 OBJECT reservation (D1=A)
    clock.t += 3601 * 1000;
    mock.queueDeleteFault('lost_before_commit');
    const unkId = rid();
    const rUnk = await run('staging/d2b/f2.json', s2, unkId);
    assert.equal(rUnk.outcome, 'UNKNOWN', JSON.stringify(rUnk));
    // Remaining: 2 - 1(committed) - 1(reserved) = 0 -> f3 rejected (D1=A hold)
    const rHeld = await run('staging/d2b/f3.json', s3);
    assert.equal(rHeld.verdict, 'DENIED');
    assert.equal(rHeld.reason, 'GRANT_BUDGET_EXHAUSTED');

    // Delete absence proof never auto-resolves (M-5); owner resolves not_delivered -> releases reservation!
    const vRes = await engine.verify({ attempt_id: unkId });
    assert.equal(vRes.resolved ?? null, null);
    engine.resolve({ attempt_id: unkId, resolution: 'not_delivered' });

    // Now delete #2 succeeds (committed total = 2/2)
    const r2 = await run('staging/d2b/f3.json', s3);
    assert.equal(r2.outcome, 'DELIVERED', JSON.stringify(r2));

    // Negative: cumulative budget exceeded (2/2) -> GRANT_BUDGET_EXHAUSTED
    clock.t += 3601 * 1000;
    const rCum = await run('staging/d2b/f4.json', s4);
    assert.equal(rCum.verdict, 'DENIED');
    assert.equal(rCum.reason, 'GRANT_BUDGET_EXHAUSTED');

    // Negative: expired TTL -> GRANT_EXPIRED
    clock.t += 86401 * 1000;
    const rExp = await run('staging/d2b/f5.json', s5);
    assert.equal(rExp.verdict, 'DENIED');
    assert.equal(rExp.reason, 'GRANT_EXPIRED');
    assert.equal(mock.getDeleteCount(), 2);
  } finally {
    await mock.stop();
  }
});
