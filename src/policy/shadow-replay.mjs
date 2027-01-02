// IMMUNE Wave 2 (W2-1): Shadow / Dry-run -> Policy Draft Auto-Generation -> CI Replay -> Safe Enforce
// Zero external dependencies. Reuses real gate policy evaluators (classify, checkArgRules,
// evaluateArgPolicy, enforceAssuranceFloor, inspectOutboundDlp) so CI replay matches runtime behavior.
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync } from 'node:fs';
import { dirname } from 'node:path';
import { classify } from '../mcp/gate-core.mjs';
import { evaluateArgPolicy, findPoisonedKey } from '../mcp/arg-policy.mjs';
import { assertPolicy } from '../security/policy-verifier.mjs';
import { getActuatorAssurance, enforceAssuranceFloor, ASSURANCE_FLOOR_RANK } from '../actuators/manifest.mjs';
import { isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';
import { inspectOutboundDlp } from '../security/dlp.mjs';
import { resolveGateSettings } from '../security/broker-safety-config.mjs';
import { canon } from '../canon.mjs';

const DRAFT_DLP = Object.freeze({ enabled: true, mode: 'block', check_secrets: true, check_pii: false });
const DRAFT_UX = Object.freeze({
  summary_3s: true,
  cooldown: Object.freeze({ enabled: false, window_s: 60, max_requests: 5, cooldown_s: 120 }),
  after_hours: Object.freeze({ enabled: false, timezone_offset_minutes: 0, allowed_start_hour: 9, allowed_end_hour: 18, action: 'deny' }),
  minimization: Object.freeze({ enabled: false, max_risk: 'low', max_auto_per_session: 10 }),
});
// what drafts of earlier versions wrote; such a draft still gives way to gate_safety
const EARLIER_DRAFT = Object.freeze({ dlp: { check_pii: true }, approval_ux: { cooldown: { enabled: true, window_s: 60, max_requests: 5, cooldown_s: 120 } } });
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
/** a copy of a policy without the drafted settings that guard-broker.json gate_safety supplies; -> settings in force */
function yieldToBroker(policy, broker, src = policy) {
  const given = resolveGateSettings({}, broker).fromBroker;
  if (!given) return { fromBroker: [], settings: null };
  const drop = (key, def, supplied) => {
    const own = policy[key];
    if (!supplied || !isObj(own) || !isObj(src[key])) return;
    const next = { ...own };
    for (const [k, v] of Object.entries(supplied)) {
      if (!Object.hasOwn(next, k)) continue;
      const old = EARLIER_DRAFT[key];
      if ((Object.hasOwn(def, k) && canon(next[k]) === canon(def[k])) || (Object.hasOwn(old, k) && canon(next[k]) === canon(old[k])) || canon(next[k]) === canon(v)) delete next[k];
    }
    policy[key] = next;
  };
  drop('dlp', DRAFT_DLP, given.dlp);
  drop('approval_ux', DRAFT_UX, given.approval_ux);
  const settings = resolveGateSettings(policy, broker);
  const fromBroker = [...Object.keys(given.dlp ?? {}).map((k) => 'dlp.' + k), ...Object.keys(given.approval_ux ?? {}).map((k) => 'approval_ux.' + k), ...(given.cumulative_budget ? ['cumulative_budget'] : [])];
  return { fromBroker, settings };
}

const VALID_TIERS = new Set(['ALLOW', 'LOGGED', 'APPROVE', 'DENY']);

function normalizeObservedDecision(rec) {
  const raw = String(rec.decision === 'OBSERVED' && typeof rec.would_decide === 'string' ? rec.would_decide : rec.decision ?? rec.tier ?? rec.action ?? rec.verdict ?? '').toUpperCase();
  if (raw === 'ALLOW' || raw === 'ALLOWED' || raw === 'EXECUTED' || raw === 'DONE') return 'ALLOW';
  if (raw === 'LOGGED' || raw === 'OBSERVED') return 'LOGGED';
  if (raw === 'APPROVE' || raw === 'PENDING_APPROVAL' || raw === 'APPROVAL_REQUIRED') return 'APPROVE';
  if (raw === 'DENY' || raw === 'DENIED' || raw === 'REFUSED' || raw === 'OWNER_DENIED' || raw === 'BLOCKED') return 'DENY';
  if (rec.event === 'refused') return 'DENY';
  if (rec.event === 'approval_required' || rec.event === 'card') return 'APPROVE';
  if (rec.event === 'result' && rec.outcome === 'DONE') return 'ALLOW';
  if (rec.event === 'shadow_observed') return String(rec.would_decide ?? 'APPROVE').toUpperCase();
  return 'OBSERVED';
}

/**
 * Parse a JSONL shadow/audit log into normalized ShadowEvent records.
 * Supports gate audit.jsonl, gate-hmac-journal.jsonl, actuator-journal.jsonl, and generic shadow JSONL.
 */
export function parseShadowLog(text) {
  const lines = String(text ?? '').split(/\r?\n/);
  const events = [];
  let malformed = 0;
  let skipped = 0;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw) continue;
    let rec;
    try {
      rec = JSON.parse(raw);
    } catch {
      malformed++;
      continue;
    }
    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
      malformed++;
      continue;
    }
    // Skip non-call lifecycle entries (like upstream startup or output_fence_opt_out)
    if (rec.event && ['upstream', 'output_fence_opt_out', 'pin_loaded'].includes(rec.event)) {
      skipped++;
      continue;
    }
    // the intent row of an execution; its outcome row below is the event
    if (rec.phase === 'intent') {
      skipped++;
      continue;
    }
    const server = typeof rec.server === 'string' && rec.server ? rec.server : (rec.op_kind ? 'actuate' : 'default');
    const tool = typeof rec.tool === 'string' && rec.tool ? rec.tool : (typeof rec.op_kind === 'string' ? rec.op_kind : null);
    if (!tool) {
      skipped++;
      continue;
    }
    const op_kind = typeof rec.op_kind === 'string' && rec.op_kind ? rec.op_kind : null;
    const args = rec.args && typeof rec.args === 'object' && !Array.isArray(rec.args)
      ? rec.args
      : (rec.arguments && typeof rec.arguments === 'object' && !Array.isArray(rec.arguments) ? rec.arguments : {});
    const target = typeof rec.target === 'string'
      ? rec.target
      : (typeof rec.target_id === 'string' ? rec.target_id : null);

    events.push({
      line: i + 1,
      server,
      tool,
      op_kind,
      target,
      args,
      observed_decision: normalizeObservedDecision(rec),
      observed_outcome: rec.outcome ?? rec.verdict ?? null,
      risk: rec.risk ?? 'normal',
      ts: rec.at ?? rec.ts ?? null,
    });
  }

  return { events, malformed, skipped, total_lines: lines.length };
}

/**
 * Map a Wave 1 3-axis assurance floor to the minimum legal gate.json tier.
 */
function floorToMinimumGateTier(floor) {
  switch (floor) {
    case 'hard_deny':
      return 'DENY';
    case 'critical_approval':
    case 'human_approval':
      return 'APPROVE';
    case 'logged':
      return 'LOGGED';
    case 'allow':
      return 'ALLOW';
    default:
      return 'APPROVE';
  }
}

/**
 * Deterministically generate a conservative gate.json-compatible policy draft from observed shadow events.
 * Strictly enforces Wave 1's 3-axis assurance floor: irreversible, non-atomic, authority-widening,
 * or out-of-scope operations are NEVER drafted as ALLOW.
 */
export function generatePolicyDraft(events, {
  serverFilter = null,
  strict = false,
  principal = 'owner@local',
  owner_signers = './owner_signers',
  generatedAt = new Date().toISOString(),
  broker = null,
} = {}) {
  const list = Array.isArray(events) ? events : [];
  const filtered = serverFilter ? list.filter((e) => e.server === serverFilter) : list;

  // Group by server/tool
  const grouped = new Map();
  for (const ev of filtered) {
    const key = ev.server + '/' + ev.tool;
    let g = grouped.get(key);
    if (!g) {
      g = {
        server: ev.server,
        tool: ev.tool,
        key,
        op_kind: ev.op_kind || null,
        count: 0,
        denied_count: 0,
        approved_count: 0,
        max_amount: null,
        max_amount_cents: null,
        observed_targets: new Set(),
      };
      grouped.set(key, g);
    }
    g.count++;
    if (ev.op_kind && !g.op_kind) g.op_kind = ev.op_kind;
    if (ev.observed_decision === 'DENY') g.denied_count++;
    if (ev.observed_decision === 'APPROVE') g.approved_count++;
    if (ev.target) g.observed_targets.add(ev.target);
    if (ev.args && typeof ev.args === 'object') {
      if (typeof ev.args.amount === 'number' && Number.isFinite(ev.args.amount)) {
        g.max_amount = g.max_amount === null ? ev.args.amount : Math.max(g.max_amount, ev.args.amount);
      }
      if (typeof ev.args.amount_cents === 'number' && Number.isFinite(ev.args.amount_cents)) {
        g.max_amount_cents = g.max_amount_cents === null ? ev.args.amount_cents : Math.max(g.max_amount_cents, ev.args.amount_cents);
      }
    }
  }

  const classes = {};
  const arg_rules = {};
  const tool_notes = [];

  for (const key of [...grouped.keys()].sort()) {
    const g = grouped.get(key);
    let tier = strict ? 'DENY' : 'APPROVE';
    let assuranceNote = 'undeclared_op_conservative_default';

    if (g.op_kind) {
      if (isOutOfScopeHardDeny(g.op_kind)) {
        tier = 'DENY';
        assuranceNote = 'out_of_scope_hard_deny';
      } else {
        const info = getActuatorAssurance(g.op_kind);
        const minTier = floorToMinimumGateTier(info.floor);
        tier = minTier;
        assuranceNote = 'manifest_floor:' + info.floor;
      }
    } else if (g.denied_count > 0 && g.denied_count === g.count) {
      tier = 'DENY';
      assuranceNote = 'all_observed_events_denied';
    } else if (!strict && g.denied_count === 0 && g.approved_count === 0 && /^(get|list|read|search|describe|status|ping)_?/i.test(g.tool)) {
      // Conservative: read-only looking tools without declared op_kind get LOGGED, never silent ALLOW
      tier = 'LOGGED';
      assuranceNote = 'read_only_heuristic_logged';
    }

    classes[key] = tier;

    // Build conservative arg_rules when op_kind requires approval or numeric bounds exist
    if (g.op_kind && tier === 'APPROVE') {
      const rules = [];
      if (g.max_amount_cents !== null && g.max_amount_cents > 0) {
        const cap = Math.ceil(g.max_amount_cents * 1.25);
        rules.push({
          id: 'draft_cap_amount_cents',
          action: 'DENY',
          risk: 'HIGH',
          reason: 'Exceeds drafted shadow ceiling (' + cap + ' cents)',
          when: { amount_cents: { gt: cap } },
        });
      } else if (g.max_amount !== null && g.max_amount > 0) {
        const cap = Math.ceil(g.max_amount * 1.25);
        rules.push({
          id: 'draft_cap_amount',
          action: 'DENY',
          risk: 'HIGH',
          reason: 'Exceeds drafted shadow ceiling (' + cap + ')',
          when: { amount: { gt: cap } },
        });
      }
      if (rules.length > 0) {
        arg_rules[key] = {
          default_action: 'APPROVE',
          rules,
          grant: {
            op_kind: g.op_kind,
            target_kind: 'resource',
            target_path: 'charge_id',
          },
        };
      }
    }

    tool_notes.push({
      tool: key,
      op_kind: g.op_kind,
      observed_count: g.count,
      drafted_tier: tier,
      basis: assuranceNote,
    });
  }

  classes['*'] = 'DENY';
  // Validate generated classes & arg_rules against the real runtime validators!
  assertPolicy({ classes, arg_rules });

  const draft = {
    format: 'immune-guard-mcp-gate-v1',
    mode: 'shadow',
    generated_at: generatedAt,
    principal,
    owner_signers,
    upstreams: {},
    classes,
    arg_rules,
    output_fence: true,
    dlp: { ...DRAFT_DLP },
    approval_ux: structuredClone({ ...DRAFT_UX }),
    _draft_summary: {
      observed_events: filtered.length,
      distinct_tools: grouped.size,
      tools: tool_notes,
    },
  };
  const { fromBroker } = yieldToBroker(draft, broker);
  if (fromBroker.length) draft._draft_summary.from_broker = fromBroker;
  return draft;
}

function evaluateOneAgainstPolicy(policy, ev) {
  const classes = policy?.classes ?? { '*': 'DENY' };
  const cl = classify(classes, ev.server, ev.tool);
  let decision = cl.tier;
  let rule_id = null;
  let reason = cl.code || 'CLASS_POLICY';
  let assurance_violation = null;
  let dlp_finding_count = 0;

  // Check out-of-scope hard deny
  if (ev.op_kind && isOutOfScopeHardDeny(ev.op_kind) && decision !== 'DENY') {
    assurance_violation = 'OUT_OF_SCOPE_OP_HARD_DENY';
  }

  if (decision !== 'DENY' && findPoisonedKey(ev.args)) {
    decision = 'DENY';
    rule_id = '_prototype_pollution';
    reason = 'MCP_ARG_PROTOTYPE_POLLUTION';
  }

  // Evaluate arg_rules if present
  const key = ev.server + '/' + ev.tool;
  const toolPolicy = policy?.arg_rules?.[key] ?? null;
  if (decision !== 'DENY' && toolPolicy) {
    try {
      const res = evaluateArgPolicy(toolPolicy, ev.args || {}, decision);
      decision = res.action;
      rule_id = res.rule_id ?? null;
      reason = res.reason ?? res.code ?? 'ARG_POLICY';
      if (res.code === 'ASSURANCE_DOWNGRADE_REJECTED' || res.code === 'MANIFEST_INTEGRITY_VIOLATION') {
        assurance_violation = res.code;
      }
    } catch (e) {
      if (e && (e.code === 'ASSURANCE_DOWNGRADE_REJECTED' || e.code === 'MANIFEST_INTEGRITY_VIOLATION')) {
        assurance_violation = e.code;
        decision = 'DENY';
        reason = e.code;
      } else {
        throw e;
      }
    }
  } else if (ev.op_kind && decision !== 'DENY') {
    // Also verify Wave 1 assurance floor even if arg_rules omitted op_kind
    try {
      enforceAssuranceFloor({ op_kind: ev.op_kind, requested_level: decision });
    } catch (e) {
      assurance_violation = e?.code || 'ASSURANCE_DOWNGRADE_REJECTED';
      decision = 'DENY';
      reason = assurance_violation;
    }
  }

  // Evaluate DLP if configured
  if (decision !== 'DENY' && policy?.dlp && policy.dlp.enabled !== false && policy.dlp.mode !== 'off') {
    const dlpRes = inspectOutboundDlp(ev.args || {}, policy.dlp);
    if (dlpRes.findings.length > 0) {
      dlp_finding_count = dlpRes.findings.length;
      if (dlpRes.blocked) {
        decision = 'DENY';
        reason = dlpRes.code;
      }
    }
  }

  return { decision, rule_id, reason, assurance_violation, dlp_finding_count };
}

const DECISION_RANK = Object.freeze({ ALLOW: 0, LOGGED: 1, OBSERVED: 1, APPROVE: 2, DENY: 3 });

/**
 * Replay historical shadow/audit events against a candidate policy (and optional baseline policy)
 * for CI verification before switching to Enforce mode.
 */
export function replayShadowEvents({
  events = [],
  candidatePolicy,
  baselinePolicy = null,
  failOnBreaking = false,
  failOnAssuranceViolation = true,
  raw = null,
  dlp = undefined,
} = {}) {
  const seen = dlp === undefined ? candidatePolicy : { ...candidatePolicy, dlp };
  if (!candidatePolicy || typeof candidatePolicy !== 'object') {
    const e = new Error('POLICY_REPLAY_CANDIDATE_MISSING');
    e.code = 'POLICY_REPLAY_CANDIDATE_MISSING';
    throw e;
  }

  // First validate candidate policy structure & Wave 1 assurance floors
  let policyValidationError = null;
  try {
    assertPolicy(candidatePolicy, { raw });
  } catch (e) {
    policyValidationError = e?.code || String(e?.message || 'POLICY_INVALID');
  }

  const transitions = {};
  const counts = { ALLOW: 0, LOGGED: 0, APPROVE: 0, DENY: 0 };
  const breaking = [];
  const assuranceViolations = [];
  const dlpHits = [];
  const details = [];

  for (const ev of events) {
    const before = baselinePolicy
      ? evaluateOneAgainstPolicy(baselinePolicy, ev).decision
      : (VALID_TIERS.has(ev.observed_decision) ? ev.observed_decision : 'OBSERVED');
    const afterRes = evaluateOneAgainstPolicy(seen, ev);
    const after = afterRes.decision;

    counts[after] = (counts[after] || 0) + 1;
    const tKey = before + '->' + after;
    transitions[tKey] = (transitions[tKey] || 0) + 1;

    if (afterRes.assurance_violation) {
      assuranceViolations.push({
        line: ev.line,
        tool: ev.server + '/' + ev.tool,
        op_kind: ev.op_kind,
        code: afterRes.assurance_violation,
      });
    }
    if (afterRes.dlp_finding_count > 0) {
      dlpHits.push({
        line: ev.line,
        tool: ev.server + '/' + ev.tool,
        count: afterRes.dlp_finding_count,
        decision: after,
        reason: afterRes.reason,
      });
    }

    // Breaking impact: previously ALLOW/LOGGED/OBSERVED event now becomes DENY (or APPROVE if stricter)
    const beforeRank = DECISION_RANK[before] ?? 1;
    const afterRank = DECISION_RANK[after] ?? 3;
    const isBreaking = beforeRank < DECISION_RANK.DENY && after === 'DENY';
    if (isBreaking) {
      breaking.push({
        line: ev.line,
        tool: ev.server + '/' + ev.tool,
        before,
        after,
        reason: afterRes.reason,
        rule_id: afterRes.rule_id,
      });
    }

    details.push({
      line: ev.line,
      tool: ev.server + '/' + ev.tool,
      op_kind: ev.op_kind,
      before,
      after,
      changed: before !== after,
      stricter: afterRank > beforeRank,
      reason: afterRes.reason,
    });
  }

  const hasAssuranceFail = Boolean(policyValidationError) || assuranceViolations.length > 0;
  const ci_pass =
    !(failOnAssuranceViolation && hasAssuranceFail) &&
    !(failOnBreaking && breaking.length > 0);

  return {
    ok: ci_pass,
    ci_pass,
    exit_code: ci_pass ? 0 : 1,
    total_events: events.length,
    policy_validation_error: policyValidationError,
    candidate_counts: counts,
    transitions,
    breaking_count: breaking.length,
    breaking,
    assurance_violation_count: assuranceViolations.length,
    assurance_violations: assuranceViolations,
    dlp_hit_count: dlpHits.length,
    dlp_hits: dlpHits,
    details,
  };
}

export function formatReplayReport(report) {
  const lines = [
    '=== ORIMUSU Broker Policy CI Replay ===',
    'Events replayed:      ' + report.total_events,
    'Candidate decisions:  ALLOW=' + (report.candidate_counts.ALLOW || 0) +
      '  LOGGED=' + (report.candidate_counts.LOGGED || 0) +
      '  APPROVE=' + (report.candidate_counts.APPROVE || 0) +
      '  DENY=' + (report.candidate_counts.DENY || 0),
    'Breaking (now DENY):  ' + report.breaking_count,
    'Assurance violations: ' + report.assurance_violation_count + (report.policy_validation_error ? ' (' + report.policy_validation_error + ')' : ''),
    'DLP findings:         ' + report.dlp_hit_count,
    'Transitions:',
  ];
  const tKeys = Object.keys(report.transitions).sort();
  if (tKeys.length === 0) {
    lines.push('  (none)');
  } else {
    for (const k of tKeys) lines.push('  ' + k + ': ' + report.transitions[k]);
  }
  lines.push('CI Verdict:           ' + (report.ci_pass ? 'PASS (exit 0)' : 'FAIL (exit 1)'));
  return lines.join('\n');
}

/**
 * Safely promote a verified draft policy to Enforce mode.
 * Validates classes, arg_rules, and Wave 1 assurance floors; optionally replays events first.
 */
export function promotePolicyToEnforce({
  draft,
  existingConfig = null,
  events = null,
  allowBreaking = false,
  outPath = null,
  beforeWrite = null,
  broker = null,
} = {}) {
  if (!draft || typeof draft !== 'object') {
    const e = new Error('POLICY_DRAFT_MISSING');
    e.code = 'POLICY_DRAFT_MISSING';
    throw e;
  }

  // Strict preflight validation (throws on any schema or Wave 1 assurance floor violation)
  assertPolicy(draft);

  // Merge cleanly into existing workspace gate.json if supplied
  const merged = {
    ...(existingConfig && typeof existingConfig === 'object' ? existingConfig : {}),
    format: 'immune-guard-mcp-gate-v1',
    mode: 'enforce',
    principal: existingConfig?.principal ?? draft.principal ?? 'owner@local',
    owner_signers: existingConfig?.owner_signers ?? draft.owner_signers ?? './owner_signers',
    upstreams: existingConfig?.upstreams ?? draft.upstreams ?? {},
    classes: draft.classes,
    arg_rules: draft.arg_rules ?? {},
    output_fence: draft.output_fence !== false,
    dlp: draft.dlp ?? { ...DRAFT_DLP },
    ...(draft.approval_ux ? { approval_ux: draft.approval_ux } : {}),
  };
  delete merged._draft_summary;
  delete merged.generated_at;
  const { fromBroker, settings } = yieldToBroker(merged, broker, { ...draft, dlp: merged.dlp });

  let replay = null;
  if (Array.isArray(events)) {
    replay = replayShadowEvents({
      events,
      candidatePolicy: draft,
      ...(settings ? { dlp: settings.dlp } : {}),
      failOnBreaking: !allowBreaking,
      failOnAssuranceViolation: true,
    });
    if (!replay.ci_pass) {
      const e = new Error(
        replay.assurance_violation_count > 0 || replay.policy_validation_error
          ? 'POLICY_ENFORCE_ASSURANCE_VIOLATION'
          : 'POLICY_ENFORCE_BREAKING_REPLAY'
      );
      e.code = e.message;
      e.replay = replay;
      throw e;
    }
  }

  const warnings = assertPolicy(merged);

  if (outPath) {
    if (beforeWrite) beforeWrite();
    mkdirSync(dirname(outPath), { recursive: true, mode: 0o700 });
    writeFileSync(outPath, JSON.stringify(merged, null, 2) + '\n', { mode: 0o600 });
    chmodSync(outPath, 0o600);
  }

  return {
    ok: true,
    mode: 'enforce',
    out_path: outPath,
    replay,
    policy: merged,
    warnings,
    ...(fromBroker.length ? { from_broker: fromBroker } : {}),
  };
}
