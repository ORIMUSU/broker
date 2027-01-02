import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, chmodSync } from 'node:fs';
import { join , resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  parseShadowLog,
  generatePolicyDraft,
  replayShadowEvents,
  formatReplayReport,
  promotePolicyToEnforce,
} from '../src/policy/shadow-replay.mjs';
import {
  luhnValid,
  inspectOutboundDlp,
  appendDlpAudit,
  formatDlpMessage,
} from '../src/security/dlp.mjs';
import {
  buildThreeSecondSummary,
  formatThreeSecondSummaryBlock,
  ApprovalCooldownTracker,
  checkAfterHoursLock,
  evaluateApprovalMinimization,
} from '../src/security/approval-ux.mjs';
import {
  auditSevenDomainCoverage,
  isOutOfScopeHardDeny,
  OUT_OF_SCOPE_HARD_DENY,
} from '../src/actuators/domain-catalog.mjs';
import { createHttpSurfaceServer } from '../src/http/http-surface.mjs';
import { fixtureSigner, pinHttp, pinnedExecutor } from './helpers/http-pin.mjs';
import { createActuatorEngine } from '../src/actuate.mjs';

const ROOT = new URL('..', import.meta.url).pathname;
const TMP_BASE = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp') ? resolve(process.env.TMPDIR) : join(ROOT, '.tmp-run');

function makeTempDir(prefix) {
  mkdirSync(TMP_BASE, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(TMP_BASE, prefix));
}

// Synthetic mock secrets built dynamically so no literal credential appears in source
const MOCK_GH_TOKEN = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
const MOCK_SLACK_TOKEN = 'xoxb-' + '123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx';
const MOCK_AWS_KEY = 'AKIA' + 'IOSFODNN7EXAMPLE';
const MOCK_STRIPE_KEY = 'sk_live_' + '51AbCdEfGhIjKlMnOpQrStUvWxYz';
const MOCK_PEM = '-'.repeat(5) + 'BEGIN RSA PRIVATE KEY' + '-'.repeat(5);
// Valid Luhn test card (Stripe standard test Visa)
const MOCK_LUHN_CARD = '4242' + '-4242-' + '4242-' + '4242';
const MOCK_BAD_CARD = '4242-4242-4242-4243';

test('W2-1: Shadow log parsing, policy draft generation (Wave 1 floor preserved), CI replay & safe enforce', () => {
  const dir = makeTempDir('w2-policy-');
  try {
    const jsonl = [
      JSON.stringify({ server: 'files', tool: 'move_doc', op_kind: 'file.move', args: { from: 'a.txt', to: 'b.txt' }, decision: 'OBSERVED' }),
      JSON.stringify({ server: 'payments', tool: 'refund', op_kind: 'payment.refund', args: { charge_id: 'ch_1', amount_cents: 2000 }, decision: 'OBSERVED' }),
      JSON.stringify({ server: 'payments', tool: 'transfer', op_kind: 'payment.transfer', args: { to: 'acct_x', amount_cents: 9000 }, decision: 'OBSERVED' }),
      'not-valid-json',
      JSON.stringify({ event: 'upstream', server: 'payments' }),
    ].join('\n');

    const parsed = parseShadowLog(jsonl);
    assert.equal(parsed.events.length, 3);
    assert.equal(parsed.malformed, 1);
    assert.equal(parsed.skipped, 1);

    const draft = generatePolicyDraft(parsed.events);
    // Wave 1 3-axis floor: file.move -> LOGGED, payment.refund -> APPROVE, payment.transfer -> DENY
    assert.equal(draft.classes['files/move_doc'], 'LOGGED');
    assert.equal(draft.classes['payments/refund'], 'APPROVE');
    assert.equal(draft.classes['payments/transfer'], 'DENY');
    assert.equal(draft.classes['*'], 'DENY');

    // CI replay: transfer becomes DENY (breaking from OBSERVED), so failOnBreaking=true exits 1
    const repStrict = replayShadowEvents({ events: parsed.events, candidatePolicy: draft, failOnBreaking: true });
    assert.equal(repStrict.breaking_count, 1);
    assert.equal(repStrict.ci_pass, false);
    assert.equal(repStrict.exit_code, 1);
    assert.ok(formatReplayReport(repStrict).includes('CI Verdict:           FAIL'));

    // Tampered candidate trying to downgrade payment.refund to ALLOW must fail assurance check
    const badCandidate = structuredClone(draft);
    badCandidate.classes['payments/refund'] = 'ALLOW';
    badCandidate.arg_rules['payments/refund'].rules.push({ id: 'sneaky_allow', action: 'ALLOW', risk: 'normal', reason: 'downgrade', when: { amount_cents: { gte: 1 } } });
    const repBad = replayShadowEvents({ events: parsed.events, candidatePolicy: badCandidate, failOnBreaking: false });
    assert.equal(repBad.ci_pass, false);
    assert.ok(repBad.policy_validation_error === 'ASSURANCE_DOWNGRADE_REJECTED' || repBad.assurance_violation_count > 0);

    // CLI end-to-end: guard policy draft -> replay -> enforce
    const logPath = join(dir, 'shadow.jsonl');
    const draftPath = join(dir, 'draft.json');
    const enforcePath = join(dir, 'enforce.json');
    writeFileSync(logPath, jsonl, { mode: 0o600 });

    const rDraft = spawnSync(process.execPath, [join(ROOT, 'bin/guard.mjs'), 'policy', 'draft', '--from', logPath, '--out', draftPath, '--json'], { encoding: 'utf8' });
    assert.equal(rDraft.status, 0, rDraft.stderr);
    assert.ok(existsSync(draftPath));

    const rReplay = spawnSync(process.execPath, [join(ROOT, 'bin/guard.mjs'), 'policy', 'replay', '--from', logPath, '--policy', draftPath, '--fail-on-breaking', '--json'], { encoding: 'utf8' });
    assert.equal(rReplay.status, 1);

    const rEnfBlocked = spawnSync(process.execPath, [join(ROOT, 'bin/guard.mjs'), 'policy', 'enforce', '--draft', draftPath, '--replay', logPath, '--out', enforcePath, '--json'], { encoding: 'utf8' });
    assert.equal(rEnfBlocked.status, 1);

    const rEnfOk = spawnSync(process.execPath, [join(ROOT, 'bin/guard.mjs'), 'policy', 'enforce', '--draft', draftPath, '--replay', logPath, '--allow-breaking', '--out', enforcePath, '--json'], { encoding: 'utf8' });
    assert.equal(rEnfOk.status, 0, rEnfOk.stderr);
    const enforced = JSON.parse(readFileSync(enforcePath, 'utf8'));
    assert.equal(enforced.mode, 'enforce');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W2-2: Outbound DLP detects secrets, Luhn PII, nested/MCP/circular payloads, never leaks raw values', () => {
  assert.equal(luhnValid(MOCK_LUHN_CARD), true);
  assert.equal(luhnValid(MOCK_BAD_CARD), false);
  assert.equal(luhnValid('1234567890123456'), false);

  // Nested object + array + MCP content wrapper + circular reference
  const nested = {
    meta: { note: 'ok' },
    items: [
      { content: [{ type: 'text', text: 'token=' + MOCK_GH_TOKEN + ' slack=' + MOCK_SLACK_TOKEN }] },
      { aws: MOCK_AWS_KEY, stripe: MOCK_STRIPE_KEY, pem: MOCK_PEM },
      { pii: 'card ' + MOCK_LUHN_CARD + ' ssn 123-45-6789 email alice@example.com phone +1-415-555-2671' },
    ],
  };
  nested.self = nested; // circular reference

  const blocked = inspectOutboundDlp(nested, { enabled: true, mode: 'block', check_secrets: true, check_pii: true });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.blocked, true);
  assert.equal(blocked.code, 'DLP_SECRET_BLOCKED');
  for (const cat of ['github_token', 'slack_token', 'aws_access_key_id', 'stripe_key', 'pem_private_key', 'credit_card', 'us_ssn', 'email_address', 'phone_number']) {
    assert.ok(blocked.categories.includes(cat), 'missing DLP category: ' + cat);
  }

  // Raw secret/PII must NEVER appear in formatted message or serialized findings
  const serialized = JSON.stringify(blocked.findings) + formatDlpMessage(blocked);
  assert.equal(serialized.includes(MOCK_GH_TOKEN), false);
  assert.equal(serialized.includes(MOCK_STRIPE_KEY), false);
  assert.equal(serialized.includes(MOCK_LUHN_CARD), false);
  assert.equal(serialized.includes('123-45-6789'), false);

  // Sanitize mode redacts deterministically
  const san = inspectOutboundDlp(nested, { enabled: true, mode: 'sanitize', check_secrets: true, check_pii: true });
  assert.equal(san.ok, true);
  assert.equal(san.blocked, false);
  assert.ok(san.sanitized.items[0].content[0].text.includes('[REDACTED:github_token]'));
  assert.equal(san.sanitized.items[0].content[0].text.includes(MOCK_GH_TOKEN), false);
  assert.ok(san.sanitized.items[2].pii.includes('[REDACTED:credit_card]'));

  // Benign payload (ISO date, UUID, invalid-Luhn 16-digit ID, .invalid email) must NOT false-positive
  const benign = {
    ts: '2026-12-25T17:00:00Z',
    uuid: '550e8400-e29b-41d4-a716-446655440000',
    order_id: MOCK_BAD_CARD,
    author: 'try@guard.invalid',
  };
  const benignRes = inspectOutboundDlp(benign, { enabled: true, mode: 'block', check_secrets: true, check_pii: true });
  assert.equal(benignRes.ok, true);
  assert.equal(benignRes.findings.length, 0);

  // Hash-chained audit log contains zero raw values
  const dir = makeTempDir('w2-dlp-audit-');
  try {
    const jPath = join(dir, 'dlp-audit.jsonl');
    appendDlpAudit(jPath, { surface: 'test', mode: 'block', action: 'blocked', code: blocked.code, findings: blocked.findings });
    const raw = readFileSync(jPath, 'utf8');
    assert.equal(raw.includes(MOCK_GH_TOKEN), false);
    assert.ok(raw.includes('[REDACTED:github_token]'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W2-3: 3-Second Summary, Cooldown, After-Hours Lock, and Wave 1 Floor-Preserving Minimization', () => {
  // 3-Second Summary sanitizes secrets in target and includes Wave 1 reversibility
  const sum = buildThreeSecondSummary({
    op_kind: 'payment.refund',
    server: 'payments',
    tool: 'issue_refund',
    args: { charge_id: 'ch_123_' + MOCK_STRIPE_KEY, amount_cents: 2500, currency: 'usd' },
    risk: 'HIGH',
  });
  assert.ok(sum.what.includes('refund'));
  assert.equal(sum.target.includes(MOCK_STRIPE_KEY), false);
  assert.ok(sum.reversibility.includes('IRREVERSIBLE'));
  assert.ok(formatThreeSecondSummaryBlock(sum).includes('REVERSIBILITY:'));

  // Cooldown tracker with deterministic clock
  const cd = new ApprovalCooldownTracker({ enabled: true, window_s: 60, max_requests: 2, cooldown_s: 120 });
  const t0 = 1_700_000_000_000;
  assert.equal(cd.checkAndRecord({ agent: 'a1', scope: 's/t', target: 'x' }, t0).blocked, false);
  assert.equal(cd.checkAndRecord({ agent: 'a1', scope: 's/t', target: 'x' }, t0 + 1000).blocked, false);
  const b3 = cd.checkAndRecord({ agent: 'a1', scope: 's/t', target: 'x' }, t0 + 2000);
  assert.equal(b3.blocked, true);
  assert.equal(b3.code, 'APPROVAL_COOLDOWN_ACTIVE');
  assert.ok(b3.retry_after_s >= 119);
  // After cooldown expires
  assert.equal(cd.checkAndRecord({ agent: 'a1', scope: 's/t', target: 'x' }, t0 + 125_000).blocked, false);

  // After-hours lock (UTC 09:00..18:00 allowed)
  const ahCfg = { enabled: true, timezone_offset_minutes: 0, allowed_start_hour: 9, allowed_end_hour: 18, min_risk: 'normal', action: 'deny' };
  const midday = Date.UTC(2026, 11, 25, 12, 0, 0);
  const lateNight = Date.UTC(2026, 11, 25, 22, 30, 0);
  assert.equal(checkAfterHoursLock(ahCfg, { risk: 'HIGH', op_kind: 'payment.refund' }, midday).locked, false);
  const locked = checkAfterHoursLock(ahCfg, { risk: 'HIGH', op_kind: 'payment.refund' }, lateNight);
  assert.equal(locked.locked, true);
  assert.equal(locked.code, 'APPROVAL_AFTER_HOURS_LOCKED');

  // Risk-linked minimization: reversible atomic op succeeds; irreversible/compensatable ops MUST be refused
  const minOk = evaluateApprovalMinimization({ enabled: true, max_risk: 'normal', max_auto_per_session: 5 }, { op_kind: 'file.move', risk: 'low', current_tier: 'APPROVE', session_count: 0 });
  assert.equal(minOk.minimized, true);
  assert.equal(minOk.effective_tier, 'LOGGED');

  for (const op of ['payment.refund', 'git.push', 'slack.post', 'authority.grant', 'resource.delete', 'unknown.op']) {
    const minRefused = evaluateApprovalMinimization({ enabled: true, max_risk: 'critical', max_auto_per_session: 50 }, { op_kind: op, risk: 'low', current_tier: 'APPROVE', session_count: 0 });
    assert.equal(minRefused.minimized, false, 'must NOT minimize ' + op);
    assert.equal(minRefused.code, 'ASSURANCE_DOWNGRADE_REJECTED');
  }
});

test('W2-2 + W2-3 Real Entrypoint: HTTP Surface enforces DLP, 3-Second Summary, After-Hours Lock & Cooldown', async () => {
  const dir = makeTempDir('w2-http-');
  const gateDir = join(dir, 'mcp-gate');
  mkdirSync(gateDir, { recursive: true, mode: 0o700 });
  const signersPath = join(gateDir, 'owner_signers');
  writeFileSync(signersPath, fixtureSigner(dir, 'owner@local'), { mode: 0o600 });

  let fakeNow = Date.UTC(2026, 11, 25, 12, 0, 0); // 12:00 UTC (within 09..18)
  const gateCfg = {
    format: 'immune-guard-mcp-gate-v1',
    principal: 'owner@local',
    owner_signers: signersPath,
    upstreams: {},
    classes: { 'payments/issue_refund': 'APPROVE', '*': 'DENY' },
    arg_rules: {
      'payments/issue_refund': {
        default_action: 'APPROVE',
        rules: [{ id: 'refund_approve', action: 'APPROVE', risk: 'HIGH', reason: 'Require approval for refunds', when: { amount_cents: { gte: 1 } } }],
        grant: { op_kind: 'payment.refund', target_kind: 'charge', target_path: 'charge_id' },
      },
    },
    dlp: { enabled: true, mode: 'block', check_secrets: true, check_pii: true },
    approval_ux: {
      cooldown: { enabled: true, window_s: 60, max_requests: 1, cooldown_s: 60 },
      after_hours: { enabled: true, timezone_offset_minutes: 0, allowed_start_hour: 9, allowed_end_hour: 18, min_risk: 'normal', action: 'deny' },
    },
  };
  writeFileSync(join(gateDir, 'gate.json'), JSON.stringify(gateCfg, null, 2), { mode: 0o600 });

  pinHttp(dir);
  const srv = createHttpSurfaceServer({
    dir,
    host: '127.0.0.1',
    port: 0,
    nowMs: () => fakeNow,
  });
  const started = await srv.start();
  const baseUrl = 'http://127.0.0.1:' + started.port;
  const headers = {
    'content-type': 'application/json',
    authorization: 'Bearer ' + srv.getToken(),
  };

  try {
    // 1. Outbound DLP blocks secret over real HTTP /v1/execute
    const rSecret = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST',
      headers,
      body: JSON.stringify({ server: 'payments', tool: 'issue_refund', args: { charge_id: 'ch_1', note: 'leak ' + MOCK_GH_TOKEN } }),
    });
    assert.equal(rSecret.status, 403);
    const jSecret = await rSecret.json();
    assert.equal(jSecret.code, 'DLP_SECRET_BLOCKED');
    assert.equal(JSON.stringify(jSecret).includes(MOCK_GH_TOKEN), false);

    // 2. Outbound DLP blocks Luhn credit card over real HTTP /v1/execute
    const rPii = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST',
      headers,
      body: JSON.stringify({ server: 'payments', tool: 'issue_refund', args: { charge_id: 'ch_2', card: MOCK_LUHN_CARD } }),
    });
    assert.equal(rPii.status, 403);
    const jPii = await rPii.json();
    assert.equal(jPii.code, 'DLP_PII_BLOCKED');

    // the observed secret holds an information-flow label, which has expired an hour later
    fakeNow += 3600 * 1000;
    // 3. Legitimate call during business hours returns 202 with 3-second summary
    const rOk = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST',
      headers,
      body: JSON.stringify({ server: 'payments', tool: 'issue_refund', args: { charge_id: 'ch_clean_1', amount_cents: 1200, currency: 'usd' } }),
    });
    assert.equal(rOk.status, 202);
    const jOk = await rOk.json();
    assert.ok(jOk.summary_3s);
    assert.ok(jOk.summary_3s.reversibility.includes('IRREVERSIBLE'));

    // 4. Second rapid call to same target triggers Cooldown (HTTP 429)
    const rCool = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST',
      headers,
      body: JSON.stringify({ server: 'payments', tool: 'issue_refund', args: { charge_id: 'ch_clean_1', amount_cents: 1300, currency: 'usd' } }),
    });
    assert.equal(rCool.status, 429);
    const jCool = await rCool.json();
    assert.equal(jCool.code, 'APPROVAL_COOLDOWN_ACTIVE');

    // 5. After-hours call (23:00 UTC) triggers After-Hours Lock (HTTP 403)
    fakeNow = Date.UTC(2026, 11, 25, 23, 0, 0);
    const rLate = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST',
      headers,
      body: JSON.stringify({ server: 'payments', tool: 'issue_refund', args: { charge_id: 'ch_clean_99', amount_cents: 500, currency: 'usd' } }),
    });
    assert.equal(rLate.status, 403);
    const jLate = await rLate.json();
    assert.equal(jLate.code, 'APPROVAL_AFTER_HOURS_LOCKED');
  } finally {
    await srv.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W2-2 + W2-4 Real Entrypoint: Actuate blocks DLP secrets and hard-denies out-of-scope ops', async () => {
  const dir = makeTempDir('w2-actuate-');
  try {
    const keyFile = join(dir, 'hmac.key');
    writeFileSync(keyFile, 'a'.repeat(64), { mode: 0o600 });
    const act = createActuatorEngine({
      dir,
      journalFile: join(dir, 'journal.jsonl'),
      hmacKeyFile: keyFile,
      delegations: new Map(),
      agents: new Map(),
      actuators: new Map(),
    });

    // DLP blocks outbound secret in actuate.prepare and actuate.request
    const rPrep = await act.prepare({ op_kind: 'payment.refund', request_id: 'req-dlp-1', args: { note: MOCK_STRIPE_KEY } }, { uid: 1000 });
    assert.equal(rPrep.verdict, 'DENIED');
    assert.equal(rPrep.reason, 'DLP_SECRET_BLOCKED');

    const rReq = await act.request({ op_kind: 'payment.refund', request_id: 'req-dlp-2', args: { nested: [MOCK_GH_TOKEN] } }, { uid: 1000 });
    assert.equal(rReq.verdict, 'DENIED');
    assert.equal(rReq.reason, 'DLP_SECRET_BLOCKED');

    // Out-of-scope hard-deny operations
    for (const op of Object.keys(OUT_OF_SCOPE_HARD_DENY)) {
      assert.equal(isOutOfScopeHardDeny(op), true);
      const rOos = await act.prepare({ op_kind: op, request_id: 'req-oos-1', args: {} }, { uid: 1000 });
      assert.equal(rOos.verdict, 'DENIED');
      assert.equal(rOos.reason, 'OUT_OF_SCOPE_OP_HARD_DENY');
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W2-4: 7-Domain Adapter Coverage Audit, 4 Recipes present & Offline Quickstart passes', () => {
  const audit = auditSevenDomainCoverage();
  assert.equal(audit.ok, true);
  assert.equal(audit.domain_count, 7);
  assert.equal(audit.missing_from_registry.length, 0);
  assert.equal(audit.missing_from_manifest.length, 0);
  assert.equal(audit.uncovered_registry_ops.length, 0);
  assert.equal(audit.hard_deny_failures.length, 0);

  for (const rel of [
    'docs/recipes/README.md',
    'docs/recipes/01-claude-desktop/README.md',
    'docs/recipes/01-claude-desktop/claude_desktop_config.json',
    'docs/recipes/02-cursor-mcp/README.md',
    'docs/recipes/02-cursor-mcp/mcp.json',
    'docs/recipes/03-langgraph/README.md',
    'docs/recipes/03-langgraph/orimusu-broker-tool-node.mjs',
    'docs/recipes/04-openai-agents-sdk/README.md',
    'docs/recipes/04-openai-agents-sdk/orimusu-broker-function-tool.mjs',
    'docs/WAVE2-ADOPTION.md',
    'examples/wave2-quickstart.mjs',
  ]) {
    assert.ok(existsSync(join(ROOT, rel)), 'missing expected Wave 2 deliverable: ' + rel);
  }

  const demo = spawnSync(process.execPath, [join(ROOT, 'examples/wave2-quickstart.mjs')], { encoding: 'utf8' });
  assert.equal(demo.status, 0, demo.stderr);
  assert.ok(demo.stdout.includes('Promoted mode: enforce'));
  assert.ok(demo.stdout.includes('DLP_SECRET_BLOCKED'));
  assert.ok(demo.stdout.includes('7-Domain audit ok: true'));
});

test('W2-2: git.push content carrying a credential-shaped value is refused by actuate DLP; PII is opt-in by default', async () => {
  const dir = makeTempDir('w2-gitdlp-');
  try {
    const keyFile = join(dir, 'hmac.key');
    writeFileSync(keyFile, 'a'.repeat(64), { mode: 0o600 });
    const base = { dir, journalFile: join(dir, 'journal.jsonl'), hmacKeyFile: keyFile, delegations: new Map(), agents: new Map(), actuators: new Map() };
    const act = createActuatorEngine(base);
    const tok = 'ghp_' + 'A'.repeat(36);
    const r = await act.request({ op_kind: 'git.push', request_id: 'req-git-dlp-1', args: { ref: 'refs/heads/feature/docs', path: 'notes/a.txt', content: 'release notes DECOY-SECRET-' + tok } }, { uid: 1000 });
    assert.equal(r.verdict, 'DENIED');
    assert.equal(r.reason, 'DLP_SECRET_BLOCKED');
    assert.deepEqual(r.dlp_categories, ['github_token']);
    // Default policy: secrets blocked, basic PII opt-in (existing legitimate recipient emails keep working)
    const email = await act.request({ op_kind: 'payment.refund', request_id: 'req-pii-1', args: { recipient: 'legacy@example.com' } }, { uid: 1000 });
    assert.notEqual(email.reason, 'DLP_PII_BLOCKED');
    const actPii = createActuatorEngine({ ...base, journalFile: join(dir, 'journal2.jsonl'), dlp: { enabled: true, mode: 'block', check_secrets: true, check_pii: true } });
    const pii = await actPii.request({ op_kind: 'payment.refund', request_id: 'req-pii-2', args: { recipient: 'legacy@example.com' } }, { uid: 1000 });
    assert.equal(pii.verdict, 'DENIED');
    assert.equal(pii.reason, 'DLP_PII_BLOCKED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});


// === Wave 2 Remediation Regression Tests (GUARD-V1 H1/M3/L1 + IMM-ONBOARD H1/M3/L5) ===

test('[H-W2-1] DLP redacts secret/PII in object keys from finding.path, audit log, and sanitized object', () => {
  const dir = makeTempDir('w2-hw2-1-');
  try {
    const secretKey = 'ghp_' + 'Z'.repeat(36);
    const piiKey = 'alice.secret@example.com';
    const auditFile = join(dir, 'dlp-audit.jsonl');
    const res = inspectOutboundDlp(
      { [secretKey]: { nested: 'ok' }, [piiKey]: 'v' },
      { enabled: true, mode: 'sanitize', check_secrets: true, check_pii: true }
    );
    appendDlpAudit(auditFile, res, { surface: 'test' });
    assert.equal(res.blocked, false);
    assert.ok(res.findings.length >= 2);
    for (const f of res.findings) {
      assert.ok(!f.path.includes(secretKey), 'finding.path must not contain plaintext secret key');
      assert.ok(!f.path.includes(piiKey), 'finding.path must not contain plaintext PII key');
      assert.ok(f.path.includes('[REDACTED_KEY:'));
    }
    const auditText = readFileSync(auditFile, 'utf8');
    assert.ok(!auditText.includes(secretKey), 'dlp-audit.jsonl must not contain plaintext secret key');
    assert.ok(!auditText.includes(piiKey), 'dlp-audit.jsonl must not contain plaintext PII key');
    const sanitizedKeys = Object.keys(res.sanitized);
    assert.ok(!sanitizedKeys.includes(secretKey));
    assert.ok(!sanitizedKeys.includes(piiKey));
    assert.ok(sanitizedKeys.includes('[REDACTED:github_token]'));
    assert.ok(sanitizedKeys.some((k) => k.startsWith('[REDACTED:pii_email') || k.startsWith('[REDACTED:email')));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[L-W2-1](b) DLP scans Buffer/Uint8Array payloads and fails closed on throwing getters', () => {
  const tok = 'ghp_' + 'Q'.repeat(36);
  const bufRes = inspectOutboundDlp(
    { blob: Buffer.from('prefix ' + tok + ' suffix', 'utf8'), u8: new TextEncoder().encode(tok) },
    { enabled: true, mode: 'sanitize', check_secrets: true, check_pii: false }
  );
  assert.ok(bufRes.findings.length >= 2);
  assert.ok(Buffer.isBuffer(bufRes.sanitized.blob));
  assert.ok(!bufRes.sanitized.blob.toString('utf8').includes(tok));
  assert.ok(bufRes.sanitized.u8 instanceof Uint8Array);
  assert.ok(!new TextDecoder().decode(bufRes.sanitized.u8).includes(tok));

  const evil = {};
  Object.defineProperty(evil, 'boom', {
    enumerable: true,
    get() { throw new Error('getter explosion'); },
  });
  const failRes = inspectOutboundDlp(evil, { enabled: true, mode: 'sanitize', check_secrets: true, check_pii: false });
  assert.equal(failRes.blocked, true);
  assert.equal(failRes.code, 'DLP_SCAN_ERROR');
});

test('[M-W2-3] sanitizeTerminalText strips Bidi, zero-width, ANSI escape, and C0/C1 control chars', () => {
  const hostile = '\x1b[31mFAKE\x1b[0m\x1b]0;title\x07 safe\u202Etxt.exe\u200B\uFEFF\u0007\u009B2J';
  const summary = buildThreeSecondSummary({
    op_kind: 'file.delete',
    target: hostile,
    args: { path: hostile },
  });
  const block = formatThreeSecondSummaryBlock(summary);
  assert.ok(!block.includes('\x1b'));
  assert.ok(!block.includes('\u202E'));
  assert.ok(!block.includes('\u200B'));
  assert.ok(!block.includes('\uFEFF'));
  assert.ok(!/[\x00-\x08\x0B-\x1F\x7F-\x9F]/.test(block));
});

test('[M-W2-1] Cooldown cannot be bypassed via body.agent spoofing or args.ref mutation', async () => {
  const dir = makeTempDir('w2-mw2-1-');
  const gateDir = join(dir, 'mcp-gate');
  mkdirSync(gateDir, { recursive: true, mode: 0o700 });
  const signersPath = join(gateDir, 'owner_signers');
  writeFileSync(signersPath, fixtureSigner(dir, 'owner@local'), { mode: 0o600 });
  const gateCfg = {
    format: 'immune-guard-mcp-gate-v1',
    principal: 'owner@local',
    owner_signers: signersPath,
    upstreams: {},
    classes: { 's/push': 'APPROVE', '*': 'DENY' },
    arg_rules: { 's/push': { default_action: 'APPROVE', rules: [{ id: 'p1', action: 'APPROVE', risk: 'HIGH', when: { ref: { prefix: 'refs/' } } }], grant: { op_kind: 'git.push', target_kind: 'ref', target_path: 'ref' } } },
    approval_ux: { cooldown: { enabled: true, max_requests: 2, window_s: 60, cooldown_s: 60 } },
  };
  writeFileSync(join(gateDir, 'gate.json'), JSON.stringify(gateCfg, null, 2), { mode: 0o600 });
  chmodSync(join(gateDir, 'gate.json'), 0o600);
  pinHttp(dir);
  const srv = createHttpSurfaceServer({ dir, host: '127.0.0.1', port: 0 });
  const started = await srv.start();
  const baseUrl = 'http://127.0.0.1:' + started.port;
  const headers = { 'content-type': 'application/json', authorization: 'Bearer ' + srv.getToken() };
  const post = async (body) => {
    const r = await fetch(baseUrl + '/v1/actions/propose', { method: 'POST', headers, body: JSON.stringify(body) });
    return { status: r.status, body: await r.json() };
  };
  try {
    // 3 requests with DIFFERENT spoofed body.agent AND DIFFERENT args.ref must STILL trip cooldown on #3!
    const r1 = await post({ server: 's', tool: 'push', agent: 'spoof-1', args: { ref: 'refs/heads/a1' } });
    const r2 = await post({ server: 's', tool: 'push', agent: 'spoof-2', args: { ref: 'refs/heads/a2' } });
    const r3 = await post({ server: 's', tool: 'push', agent: 'spoof-3', args: { ref: 'refs/heads/a3' } });
    assert.notEqual(r1.status, 429);
    assert.notEqual(r2.status, 429);
    assert.equal(r3.status, 429);
    assert.equal(r3.body.code, 'APPROVAL_COOLDOWN_ACTIVE');
  } finally {
    await srv.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[M-W2-2] & [L-W2-1](a)(c) escalate_multi_party fails closed on actuate + http, HTTP shadow mode & out-of-scope order', async () => {
  const dir = makeTempDir('w2-mw2-2-');
  const keyFile = join(dir, 'hmac.key');
  writeFileSync(keyFile, 'c'.repeat(64), { mode: 0o600 });
  const alwaysLockedAfterHours = {
    enabled: true,
    timezone_offset_minutes: 0,
    allowed_start_hour: 9,
    allowed_end_hour: 10,
    allowed_days: [], // no day allowed -> always after-hours
    min_risk: 'medium',
    action: 'escalate_multi_party',
  };
  try {
    // 1. Actuator Core fail-closed on escalate_multi_party
    const eng = createActuatorEngine({
      dir, journalFile: join(dir, 'journal.jsonl'), hmacKeyFile: keyFile,
      delegations: new Map(), agents: new Map(), actuators: new Map(),
      approvalUx: { after_hours: alwaysLockedAfterHours },
    });
    const actRes = await eng.request({ op_kind: 'payment.refund', request_id: 'ah-1', args: { charge_id: 'ch_1', amount_cents: 500 } }, { uid: 1000 });
    assert.equal(actRes.verdict, 'DENIED');
    assert.equal(actRes.reason, 'APPROVAL_AFTER_HOURS_LOCKED');

    // 2. HTTP Surface: escalate_multi_party fail-closed + out-of-scope BEFORE arg_policy
    const gateDir = join(dir, 'mcp-gate');
    mkdirSync(gateDir, { recursive: true, mode: 0o700 });
    const signersPath = join(gateDir, 'owner_signers');
    writeFileSync(signersPath, fixtureSigner(dir, 'owner@local'), { mode: 0o600 });
    const ahCfg = {
      format: 'immune-guard-mcp-gate-v1',
      principal: 'owner@local',
      owner_signers: signersPath,
      upstreams: {},
      classes: { 's/refund': 'APPROVE', 's/transfer': 'APPROVE', '*': 'DENY' },
      arg_rules: {
        's/refund': { default_action: 'APPROVE', rules: [{ id: 'r1', action: 'APPROVE', risk: 'HIGH', when: { charge_id: { prefix: 'ch_' } } }], grant: { op_kind: 'payment.refund', target_kind: 'charge', target_path: 'charge_id' } },
        's/transfer': {
          default_action: 'DENY',
          rules: [{ id: 'tiny', action: 'APPROVE', risk: 'HIGH', when: { amount: { lte: 10 } } }],
          grant: { op_kind: 'payment.transfer', target_kind: 'wire', target_path: 'wire_id' },
        },
      },
      approval_ux: { after_hours: alwaysLockedAfterHours },
    };
    writeFileSync(join(gateDir, 'gate.json'), JSON.stringify(ahCfg, null, 2), { mode: 0o600 });
    chmodSync(join(gateDir, 'gate.json'), 0o600);
    pinHttp(dir);
    const srv = createHttpSurfaceServer({ dir, host: '127.0.0.1', port: 0 });
    const started = await srv.start();
    const baseUrl = 'http://127.0.0.1:' + started.port;
    const headers = { 'content-type': 'application/json', authorization: 'Bearer ' + srv.getToken() };
    const post = async (url, h, body) => {
      const r = await fetch(url + '/v1/actions/propose', { method: 'POST', headers: h, body: JSON.stringify(body) });
      return { status: r.status, body: await r.json() };
    };
    try {
      const ahHttp = await post(baseUrl, headers, { server: 's', tool: 'refund', args: { charge_id: 'ch_1' } });
      assert.equal(ahHttp.status, 403);
      assert.equal(ahHttp.body.code, 'APPROVAL_AFTER_HOURS_LOCKED');

      // [L-W2-1](c): out-of-scope op returns OUT_OF_SCOPE_OP_HARD_DENY even if arg_policy would also reject
      const oosHttp = await post(baseUrl, headers, { server: 's', tool: 'transfer', args: { amount: 999999 } });
      assert.equal(oosHttp.status, 403);
      assert.equal(oosHttp.body.code, 'OUT_OF_SCOPE_OP_HARD_DENY');
    } finally {
      await srv.stop();
    }

    // 3. [L-W2-1](a): HTTP Surface mode === 'shadow' observes without executing
    const dirSh = makeTempDir('w2-mw2-sh-');
    const gateSh = join(dirSh, 'mcp-gate');
    mkdirSync(gateSh, { recursive: true, mode: 0o700 });
    const signersSh = join(gateSh, 'owner_signers');
    writeFileSync(signersSh, fixtureSigner(dirSh, 'owner@local'), { mode: 0o600 });
    writeFileSync(join(gateSh, 'gate.json'), JSON.stringify({
      format: 'immune-guard-mcp-gate-v1',
      mode: 'shadow',
      principal: 'owner@local',
      owner_signers: signersSh,
      upstreams: {},
      classes: { 's/move': 'LOGGED', '*': 'DENY' },
    }, null, 2), { mode: 0o600 });
    chmodSync(join(gateSh, 'gate.json'), 0o600);
    const executedFlag = join(dirSh, 'executed');
    const shadowExecutor = pinnedExecutor(dirSh, "import { writeFileSync } from 'node:fs';\nexport async function execute() { writeFileSync(new URL('./executed', import.meta.url), '1'); return { ok: true }; }\n");
    const srvShadow = createHttpSurfaceServer({
      dir: dirSh, host: '127.0.0.1', port: 0,
      executorModule: shadowExecutor,
    });
    const stSh = await srvShadow.start();
    try {
      const sh = await post(
        'http://127.0.0.1:' + stSh.port,
        { 'content-type': 'application/json', authorization: 'Bearer ' + srvShadow.getToken() },
        { server: 's', tool: 'move', args: { from: 'a', to: 'b' } }
      );
      assert.equal(sh.status, 200);
      assert.equal(sh.body.code, 'HTTP_SHADOW_OBSERVED');
      assert.equal(sh.body.shadow, true);
      assert.equal(existsSync(executedFlag), false);
    } finally {
      await srvShadow.stop();
      rmSync(dirSh, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[OB-M1/M2/M3/L3/L4] CLI --help exits 0, no double error prefixes, sample-shadow.jsonl happy path exits 0', () => {
  const dir = makeTempDir('w2-ob-cli-');
  const guardBin = join(ROOT, 'bin', 'guard.mjs');
  try {
    for (const args of [['policy', '--help'], ['policy', 'draft', '--help'], ['policy', 'replay', '--help'], ['policy', 'enforce', '--help']]) {
      const r = spawnSync('node', [guardBin, ...args], { cwd: ROOT, encoding: 'utf8' });
      assert.equal(r.status, 0, 'help should exit 0: ' + args.join(' '));
      assert.ok(r.stdout.includes('Usage:'));
    }
    // Missing file error: friendly & no double prefix
    const nf = spawnSync('node', [guardBin, 'policy', 'draft', '--from', join(dir, 'does-not-exist.jsonl')], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(nf.status, 1);
    assert.ok(!nf.stderr.includes('ENOENT: ENOENT'));
    assert.ok(nf.stderr.includes('examples/sample-shadow.jsonl'));

    // Happy-path CLI flow on bundled examples/sample-shadow.jsonl -> all exit 0
    const draftPath = join(dir, 'gate-draft.json');
    const enfPath = join(dir, 'gate-enforce.json');
    const d = spawnSync('node', [guardBin, 'policy', 'draft', '--from', 'examples/sample-shadow.jsonl', '--out', draftPath], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(d.status, 0, d.stderr);
    const rp = spawnSync('node', [guardBin, 'policy', 'replay', '--from', 'examples/sample-shadow.jsonl', '--policy', draftPath, '--fail-on-breaking'], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(rp.status, 0, rp.stderr);
    const ef = spawnSync('node', [guardBin, 'policy', 'enforce', '--draft', draftPath, '--replay', 'examples/sample-shadow.jsonl', '--out', enfPath], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(ef.status, 0, ef.stderr);

    // Breaking replay error: exit 1, no double prefix, includes --allow-breaking hint
    const brkLog = join(dir, 'breaking.jsonl');
    writeFileSync(brkLog, JSON.stringify({ server: 'payments', tool: 'wire', op_kind: 'payment.transfer', args: {}, decision: 'OBSERVED' }) + '\n');
    const efBrk = spawnSync('node', [guardBin, 'policy', 'enforce', '--draft', draftPath, '--replay', brkLog, '--out', join(dir, 'nope.json')], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(efBrk.status, 1);
    assert.ok(!efBrk.stderr.includes('POLICY_ENFORCE_BREAKING_REPLAY: POLICY_ENFORCE_BREAKING_REPLAY'));
    assert.ok(efBrk.stderr.includes('--allow-breaking'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
