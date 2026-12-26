#!/usr/bin/env node
// ORIMUSU Broker Stage B-1: Unified Live / Local-Mock External Adapter E2E Harness
// Covers GitHub, Slack, Stripe, and S3 adapters.
// Default mode is STRICTLY offline deterministic local mock/replay (ZERO network calls).
// Live mode (--live) is OFF by default and fails closed unless BOTH --live AND --confirm-live-testbed
// AND approved non-production testbed environment variables are present.
import { chmodSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MockExternalAdapter,
  TxCoordinator,
  computeProposalDigest,
  generateApproverKeyPair,
  signTxApproval,
} from '../src/security/tx-coordinator.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Approved testbed environment variable inventory (names only; NEVER store or print values).
 */
export const LIVE_TESTBED_INVENTORY = Object.freeze({
  github: Object.freeze({
    adapter: 'github',
    op: 'github.pr_create',
    server: 'github',
    tool: 'pr_create',
    required_env_vars: Object.freeze(['REALSVC1_GH_PR_TOKEN', 'ORIMUSU_LIVE_TEST_GITHUB_TOKEN']),
    any_of_env_vars: true,
    approved_target_pattern: '^ORIMUSU/[a-zA-Z0-9._-]*test[a-zA-Z0-9._-]*$',
    founder_approval_required: true,
    hard_gate_scope: 'Creates a pull request or branch commit on a designated GitHub testbed repository only.',
  }),
  slack: Object.freeze({
    adapter: 'slack',
    op: 'slack.post',
    server: 'slack',
    tool: 'post',
    required_env_vars: Object.freeze(['REALSVC1_SLACK_BOT_TOKEN', 'GUARD_C2_SLACK_BOT_TOKEN']),
    any_of_env_vars: true,
    approved_target_pattern: '^#?(guard-test|orimusu-test|C[A-Z0-9]{8,})$',
    founder_approval_required: true,
    hard_gate_scope: 'Posts a synthetic test message to an isolated Slack test channel only.',
  }),
  stripe: Object.freeze({
    adapter: 'stripe',
    op: 'payment.refund',
    server: 'payments',
    tool: 'refund',
    required_env_vars: Object.freeze(['STRIPE_TEST_REFUND_API_KEY']),
    any_of_env_vars: false,
    approved_target_pattern: '^ch_test_[a-zA-Z0-9]+$',
    forbidden_key_prefixes: Object.freeze(['sk_live_', 'rk_live_', 'pk_live_']),
    founder_approval_required: true,
    hard_gate_scope: 'Executes a Stripe Test-Mode refund (sk_test_* only; sk_live_* hard-rejected).',
  }),
  s3: Object.freeze({
    adapter: 's3',
    op: 'resource.delete',
    server: 's3',
    tool: 'object_delete',
    required_env_vars: Object.freeze(['GUARD_S3_TEST_ACCESS_KEY_ID', 'GUARD_S3_TEST_SECRET_ACCESS_KEY']),
    any_of_env_vars: false,
    approved_target_pattern: '^s3://[a-z0-9.-]*test[a-z0-9.-]*/.+$',
    founder_approval_required: true,
    hard_gate_scope: 'Deletes a synthetic test object inside a dedicated test S3 bucket only.',
  }),
});

export function validateLivePreflight({
  confirmLiveTestbed = false,
  env = process.env,
  adapters = ['github', 'slack', 'stripe', 's3'],
} = {}) {
  if (!confirmLiveTestbed) {
    return {
      ok: false,
      code: 'LIVE_MODE_NOT_CONFIRMED',
      reason: 'Live mode requires explicit --confirm-live-testbed flag and founder approval.',
      checked_adapters: adapters,
    };
  }
  const missing = [];
  const rejectedKeys = [];

  for (const name of adapters) {
    const spec = LIVE_TESTBED_INVENTORY[name];
    if (!spec) {
      return { ok: false, code: 'UNKNOWN_ADAPTER', reason: 'Unknown adapter: ' + name };
    }
    const present = spec.required_env_vars.filter((v) => typeof env[v] === 'string' && env[v].length > 0);
    if (spec.any_of_env_vars ? present.length === 0 : present.length < spec.required_env_vars.length) {
      missing.push({ adapter: name, required_env_vars: spec.required_env_vars });
    }
    if (spec.forbidden_key_prefixes) {
      for (const v of present) {
        const val = String(env[v]);
        for (const pref of spec.forbidden_key_prefixes) {
          if (val.startsWith(pref)) {
            rejectedKeys.push({ adapter: name, env_var: v, forbidden_prefix: pref });
          }
        }
      }
    }
  }

  if (rejectedKeys.length > 0) {
    return {
      ok: false,
      code: 'LIVE_PRODUCTION_KEY_REJECTED',
      reason: 'Production credentials are strictly forbidden in live E2E testbed mode.',
      rejected: rejectedKeys,
    };
  }
  if (missing.length > 0) {
    return {
      ok: false,
      code: 'LIVE_ENV_MISSING',
      reason: 'Required approved testbed environment variables are not set.',
      missing,
    };
  }

  return {
    ok: true,
    code: 'LIVE_PREFLIGHT_OK',
    checked_adapters: adapters,
  };
}

function adapterScenarioConfig(name) {
  switch (name) {
    case 'github':
      return {
        server: 'github',
        tool: 'pr_create',
        allowTarget: 'ORIMUSU/broker-testbed',
        allowArgs: { repo: 'ORIMUSU/broker-testbed', title: 'Stage B-1 local mock PR', body: 'Safe PR summary', lines_changed: 25 },
        denyArgs: { repo: 'ORIMUSU/broker-testbed', title: 'Oversized PR', body: 'Too large', lines_changed: 5000 },
        dlpArgs: { repo: 'ORIMUSU/broker-testbed', title: 'Leak attempt', body: 'token=ghp_1234567890abcdef1234567890abcdef1234', lines_changed: 5 },
        argRules: {
          'github/pr_create': {
            default_action: 'DENY',
            rules: [{ id: 'pr-cap-500', action: 'LOGGED', risk: 'normal', reason: 'under 500 lines', when: { lines_changed: { lte: 500 } } }],
          },
        },
        cost: 100,
      };
    case 'slack':
      return {
        server: 'slack',
        tool: 'post',
        allowTarget: '#guard-test',
        allowArgs: { channel: '#guard-test', text: 'Stage B-1 mock notification', recipients: 1 },
        denyArgs: { channel: '#guard-test', text: 'Mass broadcast', recipients: 50 },
        dlpArgs: { channel: '#guard-test', text: 'Bearer sk-ant-api03-secretvalue1234567890abcdef', recipients: 1 },
        argRules: {
          'slack/post': {
            default_action: 'DENY',
            rules: [{ id: 'slack-cap-5', action: 'LOGGED', risk: 'normal', reason: 'under 5 recipients', when: { recipients: { lte: 5 } } }],
          },
        },
        cost: 50,
      };
    case 'stripe':
      return {
        server: 'payments',
        tool: 'refund',
        allowTarget: 'ch_test_001',
        allowArgs: { charge_id: 'ch_test_001', amount: 1500, currency: 'jpy' },
        denyArgs: { charge_id: 'ch_test_001', amount: 999999, currency: 'jpy' },
        dlpArgs: { charge_id: 'ch_test_001', amount: 500, note: 'AKIAIOSFODNN7EXAMPLE' },
        argRules: {
          'payments/refund': {
            default_action: 'DENY',
            rules: [{ id: 'refund-cap-10000', action: 'LOGGED', risk: 'normal', reason: 'under 10000', when: { amount: { lte: 10000 } } }],
          },
        },
        cost: 1500,
      };
    case 's3':
      return {
        server: 's3',
        tool: 'object_delete',
        allowTarget: 's3://orimusu-guard-test-bucket/tmp/obj1.txt',
        allowArgs: { bucket: 'orimusu-guard-test-bucket', key: 'tmp/obj1.txt', object_count: 1 },
        denyArgs: { bucket: 'orimusu-guard-test-bucket', key: 'tmp/*', object_count: 100 },
        dlpArgs: { bucket: 'orimusu-guard-test-bucket', key: 'tmp/obj2.txt', object_count: 1, tag: '-----BEGIN OPENSSH PRIVATE KEY-----' },
        argRules: {
          's3/object_delete': {
            default_action: 'DENY',
            rules: [{ id: 's3-cap-5', action: 'LOGGED', risk: 'normal', reason: 'under 5 objects', when: { object_count: { lte: 5 } } }],
          },
        },
        cost: 200,
      };
    default:
      throw new Error('Unknown adapter: ' + name);
  }
}

async function runSingleAdapterLocalMock(name, scratchDir) {
  const cfg = adapterScenarioConfig(name);
  const { publicKeyPem, privateKeyPem } = generateApproverKeyPair();
  const stateDir = join(scratchDir, name + '-state');
  const adapterStatePath = join(scratchDir, name + '-ext.json');
  const principalId = 'agent-b1-' + name;
  const opKey = cfg.server + '/' + cfg.tool;

  const adapter = new MockExternalAdapter({ statePath: adapterStatePath });
  const makeCoord = () =>
    new TxCoordinator({
      stateDir,
      approverPublicKeyPem: publicKeyPem,
      budgetLimit: 10000,
      argRules: cfg.argRules,
      dlpConfig: { enabled: true, mode: 'block', check_secrets: true, check_pii: false },
      ifcEnabled: true,
      delegations: { [principalId]: { allowed_tools: [opKey], max_single_cost: 10000, expires_at: Date.now() + 3600_000 } },
      adapter,
    });

  let coord = makeCoord();
  const signFor = (idempotency_key, args, cost = cfg.cost) => {
    const digest = computeProposalDigest({
      idempotency_key,
      server: cfg.server,
      tool: cfg.tool,
      target: cfg.allowTarget,
      args,
      cost,
      principal_id: principalId,
    });
    return signTxApproval({
      proposal_digest: digest,
      idempotency_key,
      expires_at: Date.now() + 60_000,
      privateKeyPem,
    });
  };

  // 1. Allowed execution + commit + audit chain verified
  const kAllow = name + '-allow-1';
  const rAllow = await coord.executeTransaction({
    idempotency_key: kAllow,
    server: cfg.server,
    tool: cfg.tool,
    target: cfg.allowTarget,
    args: cfg.allowArgs,
    cost: cfg.cost,
    principal_id: principalId,
    approval: signFor(kAllow, cfg.allowArgs),
  });

  // 2. Policy / arg-cap deny
  const kDeny = name + '-deny-1';
  const rDeny = await coord.executeTransaction({
    idempotency_key: kDeny,
    server: cfg.server,
    tool: cfg.tool,
    target: cfg.allowTarget,
    args: cfg.denyArgs,
    cost: cfg.cost,
    principal_id: principalId,
    approval: signFor(kDeny, cfg.denyArgs),
  });

  // 3. Outbound DLP secret-leak block
  const kDlp = name + '-dlp-1';
  const rDlp = await coord.executeTransaction({
    idempotency_key: kDlp,
    server: cfg.server,
    tool: cfg.tool,
    target: cfg.allowTarget,
    args: cfg.dlpArgs,
    cost: cfg.cost,
    principal_id: principalId,
    approval: signFor(kDlp, cfg.dlpArgs),
  });

  // 4. Fault recovery: timeout after external execute -> reserve preserved -> restart -> read-back commit -> 0 double-exec
  const kFault = name + '-fault-1';
  adapter.setFaultMode('timeout_after_commit');
  const rTimeout = await coord.executeTransaction({
    idempotency_key: kFault,
    server: cfg.server,
    tool: cfg.tool,
    target: cfg.allowTarget,
    args: cfg.allowArgs,
    cost: cfg.cost,
    principal_id: principalId,
    approval: signFor(kFault, cfg.allowArgs),
  });
  adapter.setFaultMode('normal');
  // Simulate crash/restart
  coord = makeCoord();
  const rReconcile = await coord.reconcile(kFault);
  const auditCheck = coord.verifyAuditChain();
  const stats = adapter.getStats();

  const checks = {
    allow_committed: rAllow.ok === true && rAllow.state === 'COMMITTED',
    policy_denied: rDeny.ok === false,
    dlp_blocked: rDlp.ok === false && /DLP/i.test(String(rDlp.code || '')),
    timeout_preserved_unknown: rTimeout.ok === false && rTimeout.state === 'UNKNOWN',
    restart_reconcile_committed: rReconcile.ok === true && rReconcile.state === 'COMMITTED',
    zero_double_execution: stats.committedCount === 2 && stats.executeCalls === 2 && Object.values(stats.committed).every((c) => c.executions === 1),
    audit_chain_valid: auditCheck.ok === true,
  };
  const ok = Object.values(checks).every(Boolean);

  return {
    adapter: name,
    op: opKey,
    mode: 'local_mock',
    network_calls: 0,
    ok,
    checks,
    external_stats: stats,
  };
}

export async function runLiveE2eHarness({
  mode = 'local',
  confirmLiveTestbed = false,
  env = process.env,
  adapters = ['github', 'slack', 'stripe', 's3'],
  tmpDir = null,
} = {}) {
  if (mode !== 'local' && mode !== 'live') {
    return {
      ok: false,
      mode: String(mode),
      code: 'INVALID_MODE',
      reason: 'Invalid --mode value: expected exact "local" or "live", got ' + JSON.stringify(mode),
      results: [],
    };
  }
  if (mode === 'live') {
    const preflight = validateLivePreflight({ confirmLiveTestbed, env, adapters });
    if (!preflight.ok) {
      return {
        ok: false,
        mode: 'live',
        code: preflight.code,
        reason: preflight.reason,
        preflight,
        results: [],
      };
    }
    return {
      ok: false,
      mode: 'live',
      code: 'LIVE_EXECUTION_REQUIRES_APPROVAL_GATE',
      reason: 'Preflight passed, but live external network execution is gated by explicit founder sign-off per run.',
      preflight,
      results: [],
    };
  }

  const baseTmp = tmpDir
    ? resolve(tmpDir)
    : (process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp') ? resolve(process.env.TMPDIR) : join(ROOT, '.tmp-run'));
  mkdirSync(baseTmp, { recursive: true, mode: 0o700 });
  const scratchDir = mkdtempSync(join(baseTmp, 'b1-'));
  chmodSync(scratchDir, 0o700);

  try {
    const results = [];
    for (const name of adapters) {
      results.push(await runSingleAdapterLocalMock(name, scratchDir));
    }
    const ok = results.every((r) => r.ok);
    return {
      ok,
      mode: 'local',
      code: ok ? 'OK' : 'LOCAL_E2E_FAILED',
      network_calls: 0,
      adapters_tested: results.length,
      passed: results.filter((r) => r.ok).length,
      failed: results.filter((r) => !r.ok).length,
      results,
    };
  } finally {
    try {
      rmSync(scratchDir, { recursive: true, force: true });
    } catch {}
  }
}

// CLI entrypoint
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  let mode = 'local';
  let confirmLiveTestbed = false;
  let asJson = false;
  let adapters = ['github', 'slack', 'stripe', 's3'];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--live') mode = 'live';
    else if (a === '--mode') {
      const nextVal = args[++i];
      if (nextVal !== 'local' && nextVal !== 'live') {
        process.stderr.write('Invalid --mode value (must be exact "local" or "live"): ' + JSON.stringify(nextVal) + '\n');
        process.exit(2);
      }
      mode = nextVal;
    } else if (a === '--confirm-live-testbed') confirmLiveTestbed = true;
    else if (a === '--json') asJson = true;
    else if (a === '--adapters') {
      const nextVal = args[++i];
      if (!nextVal) {
        process.stderr.write('Missing value for --adapters\n');
        process.exit(2);
      }
      adapters = nextVal.split(',').map((s) => s.trim()).filter(Boolean);
    } else if (a === '-h' || a === '--help') {
      process.stdout.write(
        'Usage: node tools/live-e2e-harness.mjs [--mode local | --live --confirm-live-testbed] [--adapters github,slack,stripe,s3] [--json]\n',
      );
      process.exit(0);
    } else {
      process.stderr.write('Unknown argument: ' + a + '\n');
      process.exit(2);
    }
  }

  const out = await runLiveE2eHarness({ mode, confirmLiveTestbed, adapters });
  if (asJson) {
    process.stdout.write(JSON.stringify(out, null, 2) + '\n');
  } else {
    process.stdout.write('=== ORIMUSU Broker Stage B-1 Unified E2E Harness (mode=' + out.mode + ') ===\n');
    if (out.results && out.results.length > 0) {
      for (const r of out.results) {
        process.stdout.write('  [' + (r.ok ? 'PASS' : 'FAIL') + '] ' + r.adapter + ' (' + r.op + ') network_calls=' + r.network_calls + '\n');
      }
    } else if (out.reason) {
      process.stdout.write('  [BLOCKED] ' + out.code + ': ' + out.reason + '\n');
    }
    process.stdout.write('VERDICT: ' + (out.ok ? 'PASS' : 'FAIL (' + out.code + ')') + '\n');
  }
  process.exit(out.ok ? 0 : 1);
}
