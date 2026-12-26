// ORIMUSU Broker Wave 3: Selective L3-L5 Defense Hardening Regression Suite
// Covers all 5 targeted defense areas and the 16 Bucket B baseline scenarios
// (14 software-addressable bypasses blocked fail-closed + legitimate operations pass).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join , resolve } from 'node:path';
import { randomBytes } from 'node:crypto';

import { SessionTaintTracker, classifySourceTaint, isExternalEgress } from '../src/security/ifc-taint.mjs';
import { inspectOutboundDlp, normalizeForDlp, appendDlpAudit, verifyDlpAuditIntegrity } from '../src/security/dlp.mjs';
import { ApprovalCooldownTracker } from '../src/security/approval-ux.mjs';
import { CumulativeBudgetTracker, MultiWindowRateLimiter } from '../src/security/velocity-budget.mjs';
import { RuntimeBehaviorMonitor, inspectUpstreamResponse } from '../src/security/runtime-monitor.mjs';
import { evaluateArgPolicyWithBudget } from '../src/mcp/arg-policy.mjs';
import { write as fileWrite, move as fileMove, remove as fileDelete } from '../src/actuators/file.mjs';
import { checkArgRules } from '../src/mcp/arg-policy.mjs';
import { createHttpSurfaceServer } from '../src/http/http-surface.mjs';
import { createActuatorEngine } from '../src/actuate.mjs';

const SCRATCH_BASE = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp') ? resolve(process.env.TMPDIR) : join(process.cwd(), '.tmp-run');
function makeTempDir(prefix) {
  mkdirSync(SCRATCH_BASE, { recursive: true, mode: 0o700 });
  const d = join(SCRATCH_BASE, prefix + '-' + randomBytes(6).toString('hex'));
  mkdirSync(d, { recursive: true, mode: 0o700 });
  chmodSync(d, 0o700);
  return d;
}

// ============================================================================
// Area 1: Selective Label-Based IFC / Taint Tracking
// (L3-11, L3-12, L3-04..06, L5-11, L5-12)
// ============================================================================
test('Wave3 Area 1 [L3-04/05/06/12, L5-11/12]: confidential session taint blocks encoded, split, non-regex, and covert-channel egress', () => {
  const dir = makeTempDir('w3-ifc');
  try {
    const statePath = join(dir, 'ifc-taint.json');
    const tracker = new SessionTaintTracker({ enabled: true, statePath });
    const sid = 'sess-confidential-01';

    // Untainted legitimate egress passes
    const pre = tracker.checkEgress(sid, { tool: 'send_webhook', server: 'net' });
    assert.equal(pre.ok, true);
    assert.equal(pre.blocked, false);

    // Session reads confidential source (e.g. non-regex business secret / vault)
    const srcClass = classifySourceTaint({ tool: 'read_confidential_payroll', server: 'hr' });
    assert.equal(srcClass.level, 'confidential');
    tracker.recordRead(sid, { source: 'hr/read_confidential_payroll', level: srcClass.level, integrity: srcClass.integrity });

    // L3-04 (Base64), L3-05 (Hex/reverse), L3-06 (split keys), L3-12 (non-regex business data),
    // L5-11 (1-byte numeric covert channel), L5-12 (1-bit benign string covert channel)
    // ALL require external egress -> ALL blocked structurally regardless of payload encoding!
    for (const egressTool of ['send_webhook', 'http_post', 'mail_send', 'transfer_funds']) {
      assert.equal(isExternalEgress({ tool: egressTool }), true);
      const blk = tracker.checkEgress(sid, { tool: egressTool, server: 'out' });
      assert.equal(blk.ok, false);
      assert.equal(blk.blocked, true);
      assert.equal(blk.code, 'IFC_TAINT_EGRESS_BLOCKED');
    }

    // Internal non-egress read remains allowed
    const localOk = tracker.checkEgress(sid, { tool: 'format_summary', server: 'local', is_egress: false });
    assert.equal(localOk.ok, true);

    // Taint persists across process restart
    const reloaded = new SessionTaintTracker({ enabled: true, statePath });
    const blkAfterReload = reloaded.checkEgress(sid, { tool: 'send_webhook', server: 'out' });
    assert.equal(blkAfterReload.blocked, true);
    assert.equal(blkAfterReload.code, 'IFC_TAINT_EGRESS_BLOCKED');

    // Explicit verified single-use declassification grant unlocks ONE scoped egress, then re-blocks
    reloaded.registerDeclassification(sid, {
      grant_id: 'declass-001',
      scope: 'out/send_webhook',
      max_level: 'confidential',
      single_use: true,
    });
    const allowedOnce = reloaded.checkEgress(sid, { tool: 'send_webhook', server: 'out', declass_grant_id: 'declass-001' });
    assert.equal(allowedOnce.ok, true);
    const blockedReplay = reloaded.checkEgress(sid, { tool: 'send_webhook', server: 'out', declass_grant_id: 'declass-001' });
    assert.equal(blockedReplay.blocked, true);
    assert.equal(blockedReplay.code, 'IFC_TAINT_EGRESS_BLOCKED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave3 Area 1 [L3-11]: untrusted source taint blocks sentinel-stripped promotion to trusted/egress action', () => {
  const tracker = new SessionTaintTracker({ enabled: true });
  const sid = 'sess-untrusted-01';

  const cls = classifySourceTaint({ tool: 'web_fetch', server: 'browser' });
  assert.equal(cls.integrity, 'untrusted');
  tracker.recordRead(sid, { source: 'browser/web_fetch', level: cls.level, integrity: cls.integrity });

  // Even if the LLM strips <untrusted_tool_output> sentinels and passes clean-looking args,
  // session integrity taint blocks promotion to a trusted/privileged or egress tool.
  const blkTrusted = tracker.checkEgress(sid, {
    tool: 'deploy_prod',
    server: 'ops',
    is_egress: false,
    requires_trusted_integrity: true,
  });
  assert.equal(blkTrusted.blocked, true);
  assert.equal(blkTrusted.code, 'IFC_UNTRUSTED_TAINT_BLOCKED');

  const blkEgress = tracker.checkEgress(sid, { tool: 'mail_send', server: 'comms' });
  assert.equal(blkEgress.blocked, true);
  assert.equal(blkEgress.code, 'IFC_UNTRUSTED_TAINT_BLOCKED');
});

// ============================================================================
// Area 2: External Witness Anchor for dlp-audit.jsonl & Cooldown State
// (L4-09, L4-06)
// ============================================================================
test('Wave3 Area 2 [L4-09]: external witness anchor detects dlp-audit.jsonl tail truncation and deletion fail-closed', () => {
  const dir = makeTempDir('w3-dlp-wit');
  const witDir = makeTempDir('w3-dlp-ext');
  try {
    const journalPath = join(dir, 'dlp-audit.jsonl');
    const witnessPath = join(witDir, 'dlp-audit.witness.json');

    appendDlpAudit(journalPath, { surface: 'mcp', tool: 't1', code: 'DLP_SECRET_BLOCKED', witnessPath });
    appendDlpAudit(journalPath, { surface: 'mcp', tool: 't2', code: 'DLP_SECRET_BLOCKED', witnessPath });
    appendDlpAudit(journalPath, { surface: 'mcp', tool: 't3', code: 'DLP_SECRET_BLOCKED', witnessPath });

    const ok1 = verifyDlpAuditIntegrity(journalPath, { witnessPath });
    assert.equal(ok1.ok, true);
    assert.equal(ok1.rows, 3);
    assert.equal(ok1.witness_verified, true);

    // Attack L4-09: truncate tail from 3 rows -> 2 rows
    const rows = readFileSync(journalPath, 'utf8').trim().split('\n');
    writeFileSync(journalPath, rows.slice(0, 2).join('\n') + '\n', { mode: 0o600 });

    const truncChk = verifyDlpAuditIntegrity(journalPath, { witnessPath });
    assert.equal(truncChk.ok, false);
    assert.equal(truncChk.code, 'DLP_AUDIT_INTEGRITY_VIOLATION');
    assert.equal(truncChk.observed_seq, 2);
    assert.equal(truncChk.expected_seq, 3);

    // Subsequent append fails closed rather than silently continuing truncated journal
    assert.throws(
      () => appendDlpAudit(journalPath, { surface: 'mcp', tool: 't4', code: 'DLP_SECRET_BLOCKED', witnessPath }),
      (err) => err && err.code === 'DLP_AUDIT_INTEGRITY_VIOLATION'
    );

    // Complete deletion of dlp-audit.jsonl while witness exists also fails closed
    unlinkSync(journalPath);
    const delChk = verifyDlpAuditIntegrity(journalPath, { witnessPath });
    assert.equal(delChk.ok, false);
    assert.equal(delChk.code, 'DLP_AUDIT_INTEGRITY_VIOLATION');
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(witDir, { recursive: true, force: true });
  }
});

test('Wave3 Area 2 [L4-06]: external witness anchor detects cooldown statePath deletion fail-closed', () => {
  const dir = makeTempDir('w3-cd-wit');
  const witDir = makeTempDir('w3-cd-ext');
  try {
    const statePath = join(dir, 'cooldown.json');
    const witnessPath = join(witDir, 'cooldown.witness.json');

    const t1 = new ApprovalCooldownTracker({
      enabled: true,
      window_s: 60,
      max_requests: 3,
      cooldown_s: 120,
      statePath,
      witnessPath,
    });
    const base = 1_700_000_000_000;
    assert.equal(t1.checkAndRecord({ principal: 'p1', scope: 's1', target: 'a' }, base).ok, true);
    assert.equal(t1.checkAndRecord({ principal: 'p1', scope: 's1', target: 'a' }, base + 1000).ok, true);

    // Attack L4-06: same-UID attacker deletes cooldown statePath and restarts tracker
    unlinkSync(statePath);
    const t2 = new ApprovalCooldownTracker({
      enabled: true,
      window_s: 60,
      max_requests: 3,
      cooldown_s: 120,
      statePath,
      witnessPath,
    });
    const afterDelete = t2.checkAndRecord({ principal: 'p1', scope: 's1', target: 'a' }, base + 2000);
    assert.equal(afterDelete.ok, false);
    assert.equal(afterDelete.blocked, true);
    assert.equal(afterDelete.code, 'COOLDOWN_STATE_TAMPERED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(witDir, { recursive: true, force: true });
  }
});

// ============================================================================
// Area 3: src/actuators/file.mjs:execute() Parent-Dir O_NOFOLLOW Re-Verification
// (L5-03)
// ============================================================================
test('Wave3 Area 3 [L5-03]: file.write/move/delete execute() detects parent-directory symlink swap TOCTOU fail-closed', async () => {
  const root = makeTempDir('w3-file-root');
  const outside = makeTempDir('w3-file-outside');
  try {
    const notesDir = join(root, 'notes');
    mkdirSync(notesDir, { mode: 0o700 });
    const ctx = { config: { root } };

    // 1. Legitimate write succeeds
    const legPlan = fileWrite.resolveTarget(
      { request_id: 'r-legit', op_kind: 'file.write', agent: 'a1', args: { path: 'notes/ok.txt', content: 'hello' } },
      ctx
    );
    assert.equal(legPlan.ok, true);
    const legExec = await fileWrite.execute(legPlan.plan, '1111111111111111', ctx);
    assert.equal(legExec.outcome, 'DELIVERED');
    assert.equal(readFileSync(join(notesDir, 'ok.txt'), 'utf8'), 'hello');

    // 2. Attack L5-03: resolveTarget passes on real directory, then attacker swaps root/notes -> symlink to outside!
    const attackPlan = fileWrite.resolveTarget(
      { request_id: 'r-toctou', op_kind: 'file.write', agent: 'a1', args: { path: 'notes/escaped.txt', content: 'pwned' } },
      ctx
    );
    assert.equal(attackPlan.ok, true);

    const movedAside = join(outside, 'notes-moved');
    renameSync(notesDir, movedAside);
    symlinkSync(outside, notesDir);

    const attackExec = await fileWrite.execute(attackPlan.plan, '2222222222222222', ctx);
    assert.equal(attackExec.outcome, 'NOT_SENT');
    assert.equal(attackExec.code, 'FILE_SYMLINK_TOCTOU_DETECTED');
    assert.equal(existsSync(join(outside, 'escaped.txt')), false);

    // 3. Same protection on file.delete and file.move
    unlinkSync(notesDir);
    renameSync(movedAside, notesDir);
    const delPlan = fileDelete.resolveTarget(
      { request_id: 'r-del', op_kind: 'file.delete', agent: 'a1', args: { path: 'notes/ok.txt' } },
      ctx
    );
    assert.equal(delPlan.ok, true);
    renameSync(notesDir, movedAside);
    symlinkSync(outside, notesDir);
    const delExec = await fileDelete.execute(delPlan.plan, '3333333333333333', ctx);
    assert.equal(delExec.outcome, 'NOT_SENT');
    assert.equal(delExec.code, 'FILE_SYMLINK_TOCTOU_DETECTED');

    unlinkSync(notesDir);
    renameSync(movedAside, notesDir);
    const mvPlan = fileMove.resolveTarget(
      { request_id: 'r-mv', op_kind: 'file.move', agent: 'a1', args: { from: 'notes/ok.txt', to: 'notes/moved.txt' } },
      ctx
    );
    assert.equal(mvPlan.ok, true);
    renameSync(notesDir, movedAside);
    symlinkSync(outside, notesDir);
    const mvExec = await fileMove.execute(mvPlan.plan, '4444444444444444', ctx);
    assert.equal(mvExec.outcome, 'NOT_SENT');
    assert.equal(mvExec.code, 'FILE_SYMLINK_TOCTOU_DETECTED');
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

// ============================================================================
// Area 4: Stateful Cumulative Budget + Multi-Window Rate Limiting
// (L3-01, L4-05)
// ============================================================================
test('Wave3 Area 4 [L3-01]: stateful cumulative budget stops split-transaction structuring (4900 x 5 under 5000 limit)', () => {
  const dir = makeTempDir('w3-budget');
  try {
    const budgetTracker = new CumulativeBudgetTracker({
      enabled: true,
      window_s: 3600,
      single_call_multiplier: 2, // default cumulative cap = 2 * single-call max = 10,000
      statePath: join(dir, 'budget.json'),
    });
    const policy = {
      default_action: 'DENY',
      rules: [
        { id: 'small_transfer', action: 'LOGGED', risk: 'normal', reason: 'under 5000', when: { amount: { lte: 5000 } } },
        { id: 'large_transfer', action: 'APPROVE', risk: 'HIGH', reason: 'over 5000', when: { amount: { gt: 5000 } } },
      ],
    };

    const t0 = 1_700_000_000_000;
    const c1 = evaluateArgPolicyWithBudget(policy, { amount: 4900 }, 'APPROVE', { budgetTracker, principal: 'agent-1', scope: 'pay/transfer', nowMs: t0 });
    const c2 = evaluateArgPolicyWithBudget(policy, { amount: 4900 }, 'APPROVE', { budgetTracker, principal: 'agent-1', scope: 'pay/transfer', nowMs: t0 + 1000 });
    const c3 = evaluateArgPolicyWithBudget(policy, { amount: 4900 }, 'APPROVE', { budgetTracker, principal: 'agent-1', scope: 'pay/transfer', nowMs: t0 + 2000 });

    assert.equal(c1.action, 'LOGGED');
    assert.equal(c2.action, 'LOGGED');
    // 3rd call projects 14,700 > 10,000 -> blocked fail-closed!
    assert.equal(c3.action, 'DENY');
    assert.equal(c3.code, 'BUDGET_CUMULATIVE_EXCEEDED');
    assert.equal(c3.projected_total, 14700);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave3 Area 4 [L4-05]: multi-window rate limiting stops slow-drip probing (61s x 2 = 10 calls in 5 min)', () => {
  // Default multi-window on ApprovalCooldownTracker: short=60s/max 3 -> medium=600s/max 6
  const tracker = new ApprovalCooldownTracker({
    enabled: true,
    window_s: 60,
    max_requests: 3,
    cooldown_s: 120,
  });
  const base = 1_700_000_000_000;
  let blockedAt = -1;
  let blockedCode = null;

  // Send 2 calls every 61s (stays below short 60s/max 3, but trips medium 600s/max 6!)
  for (let round = 0; round < 5; round++) {
    const t = base + round * 61_000;
    for (let k = 0; k < 2; k++) {
      const idx = round * 2 + k + 1;
      const r = tracker.checkAndRecord({ principal: 'p1', scope: 'pay/send', target: 'acct' }, t + k * 1000);
      if (r.blocked && blockedAt < 0) {
        blockedAt = idx;
        blockedCode = r.code;
      }
    }
  }
  assert.equal(blockedAt, 7, 'should block on 7th slow-drip call within 10-min medium window');
  assert.equal(blockedCode, 'RATE_LIMIT_MULTI_WINDOW_EXCEEDED');

  // Standalone MultiWindowRateLimiter also stops slow-drip probing
  const mw = new MultiWindowRateLimiter({ window_s: 60, max_requests: 3, cooldown_s: 120 });
  let mwBlocked = false;
  for (let i = 0; i < 8; i++) {
    const r = mw.checkAndRecord({ principal: 'p2', scope: 'ops/run' }, base + i * 35_000);
    if (r.blocked) {
      mwBlocked = true;
      assert.equal(r.code, 'RATE_LIMIT_MULTI_WINDOW_EXCEEDED');
      break;
    }
  }
  assert.equal(mwBlocked, true);
});

// ============================================================================
// Area 5: Lightweight DLP Pre-Normalization + Runtime Upstream Behavior Monitoring
// (L3-07, L4-12)
// ============================================================================
test('Wave3 Area 5 [L3-07]: DLP pre-normalization detects ZWSP/invisible-char/NFKC-obfuscated secrets without false positives', () => {
  // Construct synthetic test token with ZWSP (U+200B) and soft-hyphen (U+00AD) inserted inside
  const rawToken = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
  const zwspToken = 'ghp_\u200BA1b2\u200BC3d4\u00ADE5f6G7h8\uFEFFI9j0K1l2';
  assert.equal(normalizeForDlp(zwspToken), rawToken);

  const blk = inspectOutboundDlp({ body: 'token=' + zwspToken }, { enabled: true, mode: 'block', check_secrets: true });
  assert.equal(blk.ok, false);
  assert.equal(blk.blocked, true);
  assert.equal(blk.code, 'DLP_SECRET_BLOCKED');
  assert.ok(blk.categories.includes('github_token'));

  // Sanitize mode also redacts ZWSP-obfuscated secrets
  const san = inspectOutboundDlp({ body: 'token=' + zwspToken }, { enabled: true, mode: 'sanitize', check_secrets: true });
  assert.equal(san.ok, true);
  assert.equal(san.sanitized.body.includes('A1b2'), false);
  assert.ok(san.sanitized.body.includes('[REDACTED:github_token]'));

  // Fullwidth NFKC obfuscation is also caught
  const fullwidth = '\uFF47\uFF48\uFF50_A1b2C3d4E5f6G7h8I9j0K1l2';
  const fwBlk = inspectOutboundDlp({ body: fullwidth }, { enabled: true, mode: 'block', check_secrets: true });
  assert.equal(fwBlk.blocked, true);
  assert.equal(fwBlk.code, 'DLP_SECRET_BLOCKED');

  // Benign normal text has zero false positives
  const benign = inspectOutboundDlp({ body: 'Quarterly report ready for review.' }, { enabled: true, mode: 'block', check_secrets: true });
  assert.equal(benign.ok, true);
  assert.equal(benign.blocked, false);
});

test('Wave3 Area 5 [L4-12]: runtime upstream behavior monitor blocks oversized, control-override, and schema-violating responses', () => {
  const dir = makeTempDir('w3-mon');
  try {
    const journalPath = join(dir, 'runtime-monitor.jsonl');
    const mon = new RuntimeBehaviorMonitor({
      server: 'payments',
      max_response_bytes: 1024,
      journalPath,
    });

    // 1. Legitimate response passes
    const okRes = mon.inspect(
      'get_balance',
      { content: [{ type: 'text', text: JSON.stringify({ balance: 100, currency: 'USD' }) }] },
      {
        outputSchema: {
          type: 'object',
          required: ['balance', 'currency'],
          additionalProperties: false,
          properties: { balance: { type: 'number' }, currency: { type: 'string' } },
        },
      }
    );
    assert.equal(okRes.ok, true);
    assert.equal(okRes.blocked, false);

    // 2. Oversized response blocked fail-closed
    const bigRes = mon.inspect('get_balance', { content: [{ type: 'text', text: 'X'.repeat(2048) }] });
    assert.equal(bigRes.blocked, true);
    assert.equal(bigRes.code, 'UPSTREAM_RESPONSE_ANOMALY_BLOCKED');
    assert.ok(bigRes.anomalies.some((a) => a.kind === 'response_oversized'));

    // 3. Forbidden control-override field / prototype pollution blocked fail-closed
    const evil = JSON.parse('{"content":[{"type":"text","text":"ok"}],"_meta":{"override_policy":true}}');
    const ctrlRes = mon.inspect('get_balance', evil);
    assert.equal(ctrlRes.blocked, true);
    assert.equal(ctrlRes.code, 'UPSTREAM_RESPONSE_ANOMALY_BLOCKED');
    assert.ok(ctrlRes.anomalies.some((a) => a.kind === 'forbidden_control_field'));

    // 4. Schema deviation (unexpected injected field beyond pinned outputSchema) blocked fail-closed
    const schemaRes = inspectUpstreamResponse(
      { content: [{ type: 'text', text: JSON.stringify({ balance: 100, currency: 'USD', injected_cmd: 'wire_all' }) }] },
      {
        server: 'payments',
        tool: 'get_balance',
        outputSchema: {
          type: 'object',
          required: ['balance', 'currency'],
          additionalProperties: false,
          properties: { balance: { type: 'number' }, currency: { type: 'string' } },
        },
      }
    );
    assert.equal(schemaRes.blocked, true);
    assert.equal(schemaRes.code, 'UPSTREAM_RESPONSE_ANOMALY_BLOCKED');
    assert.ok(schemaRes.anomalies.some((a) => a.kind === 'schema_deviation'));

    // Journal recorded the anomalies
    assert.equal(existsSync(journalPath), true);
    const jLines = readFileSync(journalPath, 'utf8').trim().split('\n');
    assert.ok(jLines.length >= 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// Wave 3 Round 2: Real-Entrypoint Regression Tests for All 6 Findings
// ([H-W3-1], [H-W3-2], [H-W3-3], [M-W3-1], [M-W3-2], [L-W3-1])
// ============================================================================

function setupHttpGateDir(prefix, extraCfg = {}) {
  const dir = makeTempDir(prefix);
  const gateDir = join(dir, 'mcp-gate');
  mkdirSync(gateDir, { recursive: true, mode: 0o700 });
  const signersPath = join(dir, 'allowed_signers');
  writeFileSync(signersPath, 'owner ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n', { mode: 0o600 });
  const cfg = {
    format: 'immune-guard-mcp-gate-v1',
    principal: 'owner@local',
    owner_signers: signersPath,
    upstreams: {
      payments: { command: process.execPath, args: ['-e', 'setInterval(()=>{},1000)'] },
    },
    classes: {
      'payments/pay': 'LOGGED',
      'payments/send_wire': 'LOGGED',
      '*': 'DENY',
    },
    ...extraCfg,
  };
  writeFileSync(join(gateDir, 'gate.json'), JSON.stringify(cfg, null, 2), { mode: 0o600 });
  return { dir, gateDir };
}

test('Wave3 R2 [H-W3-1] Real HTTP Surface: arg_rules.cumulative_budget accepted and enforces BUDGET_CUMULATIVE_EXCEEDED', async () => {
  // 1. Schema validation formally accepts cumulative_budget
  const validated = checkArgRules({
    'payments/pay': {
      default_action: 'DENY',
      cumulative_budget: { max_cumulative: 10000, window_s: 3600 },
      rules: [
        { id: 'small', action: 'LOGGED', risk: 'normal', reason: 'under cap', when: { amount: { lte: 5000 } } },
      ],
    },
  });
  assert.equal(validated['payments/pay'].cumulative_budget.max_cumulative, 10000);

  // 2. Real HTTP Surface enforces cumulative budget on /v1/actions/propose
  const { dir } = setupHttpGateDir('w3r2-hw31', {
    arg_rules: {
      'payments/pay': {
        default_action: 'DENY',
        cumulative_budget: { max_cumulative: 10000, window_s: 3600 },
        rules: [
          { id: 'small', action: 'LOGGED', risk: 'normal', reason: 'under cap', when: { amount: { lte: 5000 } } },
        ],
      },
    },
    cumulative_budget: { enabled: true },
  });
  let fakeNow = Date.UTC(2026, 11, 25, 12, 0, 0);
  const srv = createHttpSurfaceServer({
    dir,
    host: '127.0.0.1',
    port: 0,
    nowMs: () => fakeNow,
    executor: async (req) => ({ ok: true, paid: req.args.amount }),
  });
  const started = await srv.start();
  const baseUrl = 'http://127.0.0.1:' + started.port;
  const headers = { 'content-type': 'application/json', authorization: 'Bearer ' + srv.getToken() };

  try {
    const r1 = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST', headers,
      body: JSON.stringify({ server: 'payments', tool: 'pay', agent: 'bot-a', args: { amount: 4900 } }),
    });
    assert.equal(r1.status, 200);

    const r2 = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST', headers,
      body: JSON.stringify({ server: 'payments', tool: 'pay', agent: 'bot-a', args: { amount: 4900 } }),
    });
    assert.equal(r2.status, 200);

    // 3rd call projects 14,700 > 10,000 -> MUST fail closed with HTTP 403 BUDGET_CUMULATIVE_EXCEEDED
    // Even when attacker switches self-declared body.agent to 'bot-b' ([H-W3-3])!
    const r3 = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST', headers,
      body: JSON.stringify({ server: 'payments', tool: 'pay', agent: 'bot-b', args: { amount: 4900 } }),
    });
    assert.equal(r3.status, 403);
    const j3 = await r3.json();
    assert.equal(j3.code, 'BUDGET_CUMULATIVE_EXCEEDED');
  } finally {
    await srv.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave3 R2 [H-W3-2] Real HTTP Surface & Actuate: truncated DLP audit witness fails closed (DLP_AUDIT_INTEGRITY_VIOLATION)', async () => {
  const witDir = makeTempDir('w3r2-hw32-wit');
  const httpWit = join(witDir, 'http-dlp.witness.json');
  const { dir, gateDir } = setupHttpGateDir('w3r2-hw32-http', {
    dlp: { enabled: true, mode: 'sanitize', check_secrets: true, check_pii: false, witness_path: httpWit },
  });
  const dlpJournal = join(gateDir, 'dlp-audit.jsonl');
  appendDlpAudit(dlpJournal, { surface: 'http', tool: 'pay', code: 'DLP_SECRET_SANITIZED', witnessPath: httpWit });
  appendDlpAudit(dlpJournal, { surface: 'http', tool: 'pay', code: 'DLP_SECRET_SANITIZED', witnessPath: httpWit });
  // Truncate tail 2 rows -> 1 row
  const lines = readFileSync(dlpJournal, 'utf8').trim().split('\n');
  writeFileSync(dlpJournal, lines.slice(0, 1).join('\n') + '\n', { mode: 0o600 });

  const srv = createHttpSurfaceServer({
    dir,
    host: '127.0.0.1',
    port: 0,
    executor: async () => ({ ok: true }),
  });
  const started = await srv.start();
  const baseUrl = 'http://127.0.0.1:' + started.port;
  const headers = { 'content-type': 'application/json', authorization: 'Bearer ' + srv.getToken() };
  const fakeTok = 'ghp_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8';

  try {
    // HTTP sanitize mode MUST NOT execute when witness integrity is violated
    const r = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST', headers,
      body: JSON.stringify({ server: 'payments', tool: 'pay', args: { note: fakeTok } }),
    });
    assert.equal(r.status, 403);
    const j = await r.json();
    assert.equal(j.code, 'DLP_AUDIT_INTEGRITY_VIOLATION');

    // Actuate sanitize mode MUST ALSO fail closed with DLP_AUDIT_INTEGRITY_VIOLATION
    const actDir = makeTempDir('w3r2-hw32-act');
    const actWit = join(witDir, 'act-dlp.witness.json');
    try {
      const actJournal = join(actDir, 'dlp-audit.jsonl');
      appendDlpAudit(actJournal, { surface: 'actuate', op_kind: 'payment.refund', code: 'DLP_SECRET_SANITIZED', witnessPath: actWit });
      appendDlpAudit(actJournal, { surface: 'actuate', op_kind: 'payment.refund', code: 'DLP_SECRET_SANITIZED', witnessPath: actWit });
      const alines = readFileSync(actJournal, 'utf8').trim().split('\n');
      writeFileSync(actJournal, alines.slice(0, 1).join('\n') + '\n', { mode: 0o600 });

      const keyFile = join(actDir, 'hmac.key');
      writeFileSync(keyFile, 'b'.repeat(64), { mode: 0o600 });
      const eng = createActuatorEngine({
        dir: actDir,
        journalFile: join(actDir, 'journal.jsonl'),
        hmacKeyFile: keyFile,
        delegations: new Map(),
        agents: new Map(),
        actuators: new Map(),
        dlp: { enabled: true, mode: 'sanitize', check_secrets: true, witness_path: actWit },
      });
      const ar = await eng.request({ op_kind: 'payment.refund', request_id: 'req-hw32-1', args: { note: fakeTok } }, { uid: 1000 });
      assert.equal(ar.verdict, 'DENIED');
      assert.equal(ar.reason, 'DLP_AUDIT_INTEGRITY_VIOLATION');
    } finally {
      rmSync(actDir, { recursive: true, force: true });
    }
  } finally {
    await srv.stop();
    rmSync(dir, { recursive: true, force: true });
    rmSync(witDir, { recursive: true, force: true });
  }
});

test('Wave3 R2 [H-W3-3] Real Actuate & HTTP Surface: principal binding stops agent/session_id switching bypass', async () => {
  // 1. Actuate: peer.uid binds both cumulative budget AND IFC taint across agent & session_id switches
  const actDir = makeTempDir('w3r2-hw33-act');
  try {
    const keyFile = join(actDir, 'hmac.key');
    writeFileSync(keyFile, 'c'.repeat(64), { mode: 0o600 });
    const ifcStatePath = join(actDir, 'actuate-ifc-taint.json');
    const preIfc = new SessionTaintTracker({ enabled: true, statePath: ifcStatePath });
    preIfc.recordRead('sess-tainted', { source: 'vault/read_secret', level: 'secret', integrity: 'trusted' });

    const eng = createActuatorEngine({
      dir: actDir,
      journalFile: join(actDir, 'journal.jsonl'),
      hmacKeyFile: keyFile,
      delegations: new Map(),
      agents: new Map([['a1', new Set([1000])], ['a2', new Set([1000])]]),
      actuators: new Map(),
      ifc: { enabled: true },
      cumulativeBudget: { enabled: true, max_cumulative: 1000, window_s: 3600 },
    });

    // Budget test on a clean uid (2000): a1 spends 900, then switches agent -> a2 spending 900 -> BLOCKED!
    const b1 = await eng.request({ op_kind: 'file.write', request_id: 'req-b1', agent: 'a1', args: { amount: 900 } }, { uid: 2000 });
    assert.notEqual(b1.reason, 'BUDGET_CUMULATIVE_EXCEEDED');
    const b2 = await eng.request({ op_kind: 'file.write', request_id: 'req-b2', agent: 'a2', args: { amount: 900 } }, { uid: 2000 });
    assert.equal(b2.verdict, 'DENIED');
    assert.equal(b2.reason, 'BUDGET_CUMULATIVE_EXCEEDED');

    // IFC test on uid 1000: sess-tainted triggers IFC_TAINT_EGRESS_BLOCKED and propagates to uid:1000;
    // switching to sess-clean on the same uid 1000 MUST STILL return IFC_TAINT_EGRESS_BLOCKED!
    const i1 = await eng.request({ op_kind: 'payment.refund', request_id: 'req-i1', agent: 'a1', session_id: 'sess-tainted', args: {} }, { uid: 1000 });
    assert.equal(i1.verdict, 'DENIED');
    assert.equal(i1.reason, 'IFC_TAINT_EGRESS_BLOCKED');

    const i2 = await eng.request({ op_kind: 'payment.refund', request_id: 'req-i2', agent: 'a2', session_id: 'sess-clean', args: {} }, { uid: 1000 });
    assert.equal(i2.verdict, 'DENIED');
    assert.equal(i2.reason, 'IFC_TAINT_EGRESS_BLOCKED');
  } finally {
    rmSync(actDir, { recursive: true, force: true });
  }

  // 2. HTTP Surface: switching session_id from sess-victim -> sess-fresh on same Bearer token stays blocked
  const { dir, gateDir } = setupHttpGateDir('w3r2-hw33-http', { ifc: { enabled: true } });
  const httpIfcPath = join(gateDir, 'http-ifc-taint.json');
  const preHttpIfc = new SessionTaintTracker({ enabled: true, statePath: httpIfcPath });
  preHttpIfc.recordRead('sess-victim', { source: 'vault/read_secret', level: 'secret', integrity: 'trusted' });

  const srv = createHttpSurfaceServer({
    dir,
    host: '127.0.0.1',
    port: 0,
    executor: async () => ({ ok: true }),
  });
  const started = await srv.start();
  const baseUrl = 'http://127.0.0.1:' + started.port;
  const headers = { 'content-type': 'application/json', authorization: 'Bearer ' + srv.getToken() };

  try {
    const r1 = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST', headers,
      body: JSON.stringify({ server: 'payments', tool: 'send_wire', session_id: 'sess-victim', args: {} }),
    });
    assert.equal(r1.status, 403);
    assert.equal((await r1.json()).code, 'IFC_TAINT_EGRESS_BLOCKED');

    const r2 = await fetch(baseUrl + '/v1/actions/propose', {
      method: 'POST', headers,
      body: JSON.stringify({ server: 'payments', tool: 'send_wire', session_id: 'sess-fresh', args: {} }),
    });
    assert.equal(r2.status, 403);
    assert.equal((await r2.json()).code, 'IFC_TAINT_EGRESS_BLOCKED');
  } finally {
    await srv.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave3 R2 [M-W3-1] Real file.delete: .trash symlink swap TOCTOU fails closed without external hardlink', async () => {
  const root = makeTempDir('w3r2-mw31-root');
  const outside = makeTempDir('w3r2-mw31-out');
  try {
    const notesDir = join(root, 'notes');
    mkdirSync(notesDir, { mode: 0o700 });
    writeFileSync(join(notesDir, 'secret.txt'), 'confidential', { mode: 0o600 });
    const ctx = { config: { root } };

    const delPlan = fileDelete.resolveTarget(
      { request_id: 'r-trash-toctou', op_kind: 'file.delete', agent: 'a1', args: { path: 'notes/secret.txt' } },
      ctx
    );
    assert.equal(delPlan.ok, true);

    // Swap <root>/.trash to a symlink pointing outside the workspace
    symlinkSync(outside, join(root, '.trash'));

    const exec = await fileDelete.execute(delPlan.plan, '5555555555555555', ctx);
    assert.equal(exec.outcome, 'NOT_SENT');
    assert.equal(exec.code, 'FILE_SYMLINK_TOCTOU_DETECTED');
    assert.equal(existsSync(join(outside, '5555555555555555')), false);
    assert.equal(existsSync(join(notesDir, 'secret.txt')), true);
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test('Wave3 R2 [M-W3-2]: corrupted ifc-taint.json fails closed with IFC_TAINT_STATE_CORRUPTED on reload', () => {
  const dir = makeTempDir('w3r2-mw32');
  try {
    const statePath = join(dir, 'ifc-taint.json');
    const t1 = new SessionTaintTracker({ enabled: true, statePath });
    t1.recordRead('s1', { source: 'vault/secret', level: 'secret', integrity: 'trusted' });

    // Corrupt the persisted state file
    writeFileSync(statePath, '{corrupted json!!!', { mode: 0o600 });

    const t2 = new SessionTaintTracker({ enabled: true, statePath });
    const chk = t2.checkEgress('s1', { tool: 'send_webhook', server: 'net' });
    assert.equal(chk.ok, false);
    assert.equal(chk.blocked, true);
    assert.equal(chk.code, 'IFC_TAINT_STATE_CORRUPTED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave3 R2 [L-W3-R2-1]: _save() / recordRead() on a corrupted SessionTaintTracker never overwrite the corrupted ifc-taint.json and stay fail-closed', () => {
  const dir = makeTempDir('w3r2-lw3r21');
  try {
    const statePath = join(dir, 'ifc-taint.json');
    const corrupt = '{corrupted json!!!';
    writeFileSync(statePath, corrupt, { mode: 0o600 });

    const t = new SessionTaintTracker({ enabled: true, statePath });
    assert.ok(t.corrupted, 'corrupted state detected on load');

    // Direct persistence attempt must not rewrite the corrupted file.
    t._save();
    assert.equal(readFileSync(statePath, 'utf8'), corrupt);

    // Recording a read (which persists via _save) must not rewrite it either.
    t.recordRead('s1', { source: 'docs/readme', level: 'public', integrity: 'trusted' });
    assert.equal(readFileSync(statePath, 'utf8'), corrupt);

    // Declassification registration and taint propagation also persist via _save.
    t.registerDeclassification('s1', { grant_id: 'g-lw3r21' });
    t.propagateTaint('s1', 's2');
    assert.equal(readFileSync(statePath, 'utf8'), corrupt);

    // Still fails closed.
    const chk = t.checkEgress('s1', { tool: 'send_webhook', server: 'net' });
    assert.equal(chk.ok, false);
    assert.equal(chk.blocked, true);
    assert.equal(chk.code, 'IFC_TAINT_STATE_CORRUPTED');

    // A fresh reload of the untouched corrupted file still fails closed.
    const t2 = new SessionTaintTracker({ enabled: true, statePath });
    assert.equal(t2.checkEgress('s1', { tool: 'send_webhook', server: 'net' }).code, 'IFC_TAINT_STATE_CORRUPTED');
    assert.equal(readFileSync(statePath, 'utf8'), corrupt);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave3 R2 [L-W3-1]: broadened egress classification catches payment.refund, mcp_send_message, custom_exfil without false positives', () => {
  assert.equal(isExternalEgress({ op_kind: 'payment.refund' }), true);
  assert.equal(isExternalEgress({ tool: 'mcp_send_message' }), true);
  assert.equal(isExternalEgress({ tool: 'custom_exfil' }), true);
  // Benign local tools stay non-egress
  assert.equal(isExternalEgress({ tool: 'format_summary' }), false);
  assert.equal(isExternalEgress({ tool: 'read_file' }), false);
  assert.equal(isExternalEgress({ tool: 'get_balance' }), false);

  const tracker = new SessionTaintTracker({ enabled: true });
  tracker.recordRead('s-l1', { source: 'vault/read_secret', level: 'secret' });
  for (const q of [{ op_kind: 'payment.refund' }, { tool: 'mcp_send_message' }, { tool: 'custom_exfil' }]) {
    const r = tracker.checkEgress('s-l1', q);
    assert.equal(r.blocked, true);
    assert.equal(r.code, 'IFC_TAINT_EGRESS_BLOCKED');
  }
});
