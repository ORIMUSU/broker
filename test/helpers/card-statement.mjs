// Test-only: a Guard approval statement for a Broker operation, as the Guard issues it.
import { randomBytes } from 'node:crypto';
import { buildStatement } from '../../src/approval.mjs';
import { buildCorePreview } from '../../src/actuate-preview.mjs';

export function cardStatement(op_kind, target, text = 'hello', extra = {}, exp = Date.now() + 600000) {
  return buildStatement({ kind: 'approve', guard: 'g', epoch: 1, op: 'x', nonce: randomBytes(16).toString('hex'), fp: 'f', labels: { c: 'public', i: 'high' },
    recipient: { id: target }, purpose: { text: 'p' }, reasons: ['BROKER_OPERATION'], issued_at: new Date(exp - 600000).toISOString(),
    expires_at: new Date(exp).toISOString(), policy: 'p', env: 'E-C', preview: { files: [], text }, op_kind, bind_sha256: 'a'.repeat(64), ...extra }).bytes.toString('utf8');
}

/** the same for an operation from an actuator manifest: with its hash-bound structured preview */
export function manifestStatement(op_kind, target, { risk_class = 'state_change', reversible = true, budget, precondition, note = null, text = 'hello', body_sha256 = 'b'.repeat(64) } = {}) {
  const p = buildCorePreview({ op_kind, target_kind: 'k', target_id: target, ownerSpec: { risk_class, reversible }, budget, precondition, body_content: text, body_sha256, adapter_note: note });
  if (!p.ok) throw new Error(p.code);
  return cardStatement(op_kind, target, text, { preview_sha256: p.preview_sha256, preview_obj: p.preview_obj });
}
