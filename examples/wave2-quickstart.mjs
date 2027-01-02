#!/usr/bin/env node
// ORIMUSU Broker — Wave 2 Offline Quickstart Demo (<10 seconds, zero network, zero secrets)
// Demonstrates:
//   1. Shadow JSONL log -> Policy Draft auto-generation (Wave 1 3-axis assurance floor enforced)
//   2. CI Replay (ALLOW / LOGGED / APPROVE / DENY transition diff)
//   3. Safe Enforce promotion
//   4. Outbound DLP blocking a mock secret & Luhn credit card without leaking raw values
//   5. 3-Second Approval Summary + Out-of-Scope Hard-Deny + 7-Domain coverage audit
import { parseShadowLog, generatePolicyDraft, replayShadowEvents, formatReplayReport, promotePolicyToEnforce } from '../src/policy/shadow-replay.mjs';
import { inspectOutboundDlp, formatDlpMessage } from '../src/security/dlp.mjs';
import { buildThreeSecondSummary, formatThreeSecondSummaryBlock, evaluateApprovalMinimization } from '../src/security/approval-ux.mjs';
import { auditSevenDomainCoverage, isOutOfScopeHardDeny } from '../src/actuators/domain-catalog.mjs';

const sampleShadowJsonl = [
  JSON.stringify({ server: 'files', tool: 'move_doc', op_kind: 'file.move', args: { from: 'a.md', to: 'b.md' }, decision: 'OBSERVED' }),
  JSON.stringify({ server: 'payments', tool: 'issue_refund', op_kind: 'payment.refund', args: { charge_id: 'ch_demo_1', amount_cents: 1500, currency: 'usd' }, decision: 'OBSERVED' }),
  JSON.stringify({ server: 'payments', tool: 'wire_funds', op_kind: 'payment.transfer', args: { to: 'acct_ext', amount_cents: 50000 }, decision: 'OBSERVED' }),
].join('\n');

console.log('=== Step 1: Parse Shadow Log & Generate Policy Draft ===');
const parsed = parseShadowLog(sampleShadowJsonl);
const draft = generatePolicyDraft(parsed.events);
console.log('Drafted classes:', JSON.stringify(draft.classes));

console.log('\n=== Step 2: CI Replay against Draft Policy ===');
const replay = replayShadowEvents({ events: parsed.events, candidatePolicy: draft, failOnBreaking: false });
console.log(formatReplayReport(replay));
// Demo note: payments/wire_funds (payment.transfer) is out of scope, so the draft turns it into DENY.
console.log('Note: Breaking: ' + replay.breaking_count + ' comes from payments/wire_funds and is an intentional demo output; this quickstart demo does not treat it as a failure (the CLI flag --fail-on-breaking would exit 1).');

console.log('\n=== Step 3: Safe Enforce Promotion (in-memory) ===');
const promoted = promotePolicyToEnforce({ draft, events: parsed.events, allowBreaking: true });
console.log('Promoted mode:', promoted.mode, '| ok:', promoted.ok);

console.log('\n=== Step 4: Outbound DLP Block Demo (mock token, zero raw leakage) ===');
const mockToken = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
const dlpRes = inspectOutboundDlp({ message: 'leaked ' + mockToken }, { enabled: true, mode: 'block' });
console.log('DLP blocked:', dlpRes.blocked, '| code:', dlpRes.code, '| msg:', formatDlpMessage(dlpRes));

console.log('\n=== Step 5: 3-Second Approval Summary & Wave 1 Floor Check ===');
const sum3 = buildThreeSecondSummary({
  op_kind: 'payment.refund',
  server: 'payments',
  tool: 'issue_refund',
  args: { charge_id: 'ch_demo_1', amount_cents: 1500, currency: 'usd' },
  risk: 'HIGH',
});
console.log(formatThreeSecondSummaryBlock(sum3));
const minAttempt = evaluateApprovalMinimization({ enabled: true, max_risk: 'high' }, { op_kind: 'payment.refund', risk: 'low', current_tier: 'APPROVE' });
console.log('Attempt to minimize payment.refund:', minAttempt.minimized, '| code:', minAttempt.code);

console.log('\n=== Step 6: 7-Domain Adapter Audit & Out-of-Scope Hard-Deny ===');
const audit = auditSevenDomainCoverage();
console.log('7-Domain audit ok:', audit.ok, '| domains:', audit.domain_count, '| registered operation kinds:', audit.total_builtin_ops, '| hard-denied:', audit.total_hard_denied_ops);
console.log('  (the registry has 15 kinds: the 13 operations that guard add --list shows, except deploy.staging_release, which is loaded from an external manifest, plus file.write, file.move and mcp.call, which guard add does not offer)');
console.log('payment.transfer hard-denied:', isOutOfScopeHardDeny('payment.transfer'));
