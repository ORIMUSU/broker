// IMMUNE Guard: shared approval card formatter used by BOTH terminal watch (tools/guard-approve-mcp.mjs)
// and the local Web approval UI (src/web-approve-server.mjs). Zero dependencies.
//
// Security invariant:
// - The top summary (What / Where / What changes) is derived deterministically ONLY from normalized,
//   signed payload fields. Agent-supplied free text (note, description, reason, summary, comment,
//   message, etc.) is NEVER mixed into the top summary and is always separated under
//   "Agent's description (agent-supplied)".
// - MCP gate and HTTP card summaries are built only from the server, the tool and owner-declared fields;
//   the call arguments are shown separately under "Call arguments (caller-supplied)".
// - Amount, currency, risk and reversibility come only from signed structured fields and the operation manifest.
//   The body text of a Broker operation is never parsed.
// - Reversibility ("REVERSIBLE") is shown ONLY when confirmed by structured operation metadata.
import { createHash } from 'node:crypto';
import { reviewText } from './mcp/gate-core.mjs';
import { parseStatement, REFUND_OP, isRefundAmount, isRefundCurrency, previewObjMatches } from './approval.mjs';
import { AXES } from './actuators/index.mjs';
import { getActuatorAssurance, ASSURANCE_FLOOR_RANK } from './actuators/manifest.mjs';
import { GRANT_HIGH_RISK_OPS } from './grant.mjs';
import { declaredAmount, declaredAmountText, CALL_ARGS_LABEL } from './security/approval-ux.mjs';

export const AGENT_NOTE_LABEL = "Agent's description (agent-supplied)";

export const WHAT_CARD_LIMIT = 160;
export const WHAT_TRUNC_HINT = '... (press s for full)';

const AGENT_FREE_TEXT_KEYS = new Set([
  'note',
  'description',
  'reason',
  'summary',
  'comment',
  'message',
  'rationale',
  'explanation',
  'requester_note',
  'memo',
  'justification',
]);

const HIGH_RISK_GATE_TOOL_RE = /(?:^|[._-])(delete|remove|drop|destroy|wipe|purge|refund|pay|transfer|charge|exec|shell|sudo|push|release|publish|force|reset|kill|terminate|revoke)(?:$|[._-])/i;

const sha = (b) => createHash('sha256').update(b).digest('hex');

export function oneLine(s, n = 160) {
  return String(s ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ').slice(0, n);
}

export function whatForWatch(full, shown) {
  const t = String(full ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
  if (t.length <= WHAT_CARD_LIMIT) return shown;
  const keep = Math.max(0, WHAT_CARD_LIMIT - WHAT_TRUNC_HINT.length);
  let pre = t.slice(0, keep);
  const last = pre.charCodeAt(pre.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) pre = pre.slice(0, -1);
  return pre + WHAT_TRUNC_HINT;
}

export function highRiskConfirmToken(pendingId) {
  return 'approve ' + String(pendingId ?? '').slice(0, 10);
}

export function isHighRiskGateCard(card, recentRejection = false) {
  if (!card || typeof card !== 'object') return true;
  if (recentRejection === true) return true;
  if (card.review) return true;
  if (card.risk === 'HIGH' || card.risk === 'high') return true;
  const pr = card.policy && typeof card.policy === 'object' ? card.policy.risk : undefined;
  if (pr === 'HIGH' || pr === 'high') return true;
  const d = card.declared_op;
  if (d !== undefined && (!d || typeof d !== 'object' || typeof d.op_kind !== 'string' || operationRisk(d.op_kind).high)) return true;
  return HIGH_RISK_GATE_TOOL_RE.test(String(card.tool ?? ''));
}

function shortSha(s) {
  if (typeof s !== 'string') return '';
  const cleaned = s.startsWith('sha256:') ? s.slice(7) : s;
  return cleaned.slice(0, 8);
}

function looksLikeSha(s) {
  return typeof s === 'string' && /^(?:[0-9a-f]{40,64}|sha256:[0-9a-f]{64})$/i.test(s);
}

const FIXED_TZ_ABBR = Object.freeze({
  UTC: 'UTC',
  'Etc/UTC': 'UTC',
  'Etc/GMT': 'UTC',
  'Asia/Tokyo': 'JST',
  'Asia/Seoul': 'KST',
  'Asia/Shanghai': 'CST',
  'Asia/Taipei': 'CST',
  'Asia/Hong_Kong': 'HKT',
  'Asia/Singapore': 'SGT',
  'Asia/Bangkok': 'ICT',
  'Asia/Jakarta': 'WIB',
  'Asia/Manila': 'PHT',
  'Asia/Kolkata': 'IST',
  'Asia/Calcutta': 'IST',
  'Asia/Dubai': 'GST',
  'Pacific/Honolulu': 'HST',
  'America/Phoenix': 'MST',
});

/**
 * Return a readable short timezone abbreviation (e.g. "JST" for Asia/Tokyo instead of "GMT+9",
 * while keeping DST-accurate Intl abbreviations such as EST/EDT, PST/PDT, GMT/BST, and falling back
 * safely for unknown or international zones).
 */
export function formatTimezoneAbbr(date = new Date(), timeZone) {
  const d = date instanceof Date ? date : new Date(date);
  let resolvedTz = '';
  let intlTz = '';
  try {
    const fmt = new Intl.DateTimeFormat('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZoneName: 'short',
      ...(timeZone ? { timeZone } : {}),
    });
    resolvedTz = timeZone || fmt.resolvedOptions().timeZone || '';
    intlTz = fmt.formatToParts(d).find((p) => p.type === 'timeZoneName')?.value ?? '';
  } catch {
    if (typeof timeZone === 'string' && Object.hasOwn(FIXED_TZ_ABBR, timeZone)) {
      return FIXED_TZ_ABBR[timeZone];
    }
    return 'UTC';
  }
  if (resolvedTz && Object.hasOwn(FIXED_TZ_ABBR, resolvedTz)) {
    return FIXED_TZ_ABBR[resolvedTz];
  }
  return intlTz || 'UTC';
}

/**
 * Format an ISO expiry timestamp as local time + timezone abbreviation + remaining time,
 * e.g. "12:38 JST (10m left)", "12:38 JST (<1m left)", "12:38 JST (expired)".
 */
export function formatLocalExpiry(expiresAt, nowMs = Date.now(), opts = {}) {
  const raw = oneLine(expiresAt, 40);
  const ms = Date.parse(expiresAt);
  if (!Number.isFinite(ms)) return raw || 'unknown';

  const d = new Date(ms);
  let hhmm = '';
  let tz = '';
  try {
    const fmt = new Intl.DateTimeFormat('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZoneName: 'short',
      ...(opts.timeZone ? { timeZone: opts.timeZone } : {}),
    });
    const parts = fmt.formatToParts(d);
    const h = parts.find((p) => p.type === 'hour')?.value ?? '';
    const m = parts.find((p) => p.type === 'minute')?.value ?? '';
    hhmm = (h === '24' ? '00' : h) + ':' + m;
    tz = formatTimezoneAbbr(d, opts.timeZone);
  } catch {
    const pad = (x) => String(x).padStart(2, '0');
    hhmm = pad(d.getHours()) + ':' + pad(d.getMinutes());
    tz = 'local';
  }

  const diffSec = Math.round((ms - nowMs) / 1000);
  let rem;
  if (diffSec <= 0) {
    rem = 'expired';
  } else if (diffSec < 60) {
    rem = '<1m left';
  } else if (diffSec < 3600) {
    rem = Math.round(diffSec / 60) + 'm left';
  } else {
    const hrs = Math.floor(diffSec / 3600);
    const mins = Math.round((diffSec % 3600) / 60);
    rem = mins > 0 ? (hrs + 'h ' + mins + 'm left') : (hrs + 'h left');
  }

  return (hhmm + (tz ? ' ' + tz : '') + ' (' + rem + ')').trim();
}

function tryParseJsonObject(text) {
  if (typeof text !== 'string') return null;
  const trimmed = text.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;
  try {
    const v = JSON.parse(trimmed);
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

const CURRENCY_DIGITS = Object.freeze(Object.fromEntries(([
  [0, 'BIF CLP DJF GNF JPY KMF KRW PYG RWF VND VUV XAF XOF XPF'],
  [2, 'AED AUD BRL CAD CHF CNY CZK DKK EUR GBP HKD ILS INR MXN MYR NOK NZD PHP PLN SAR SEK SGD THB USD ZAR'],
  [3, 'BHD JOD KWD OMR TND'],
]).flatMap(([d, codes]) => codes.split(' ').map((c) => [c, d]))));

function decimal(n, d) {
  const s = String(n);
  if (!d) return s;
  const p = s.padStart(d + 1, '0');
  return p.slice(0, -d) + '.' + p.slice(-d);
}
function refundText(n, c) {
  if (!Object.hasOwn(CURRENCY_DIGITS, c)) return n + ' minor units ' + c;
  const d = CURRENCY_DIGITS[c];
  return decimal(n, d) + ' ' + c + (d ? ' (' + n + ' minor units)' : '');
}

// Bodies the Broker itself renders or reads from its own store. Shown verbatim as what happens, never interpreted.
const BROKER_BODY_OPS = new Set(['authority.grant', 'resource.delete', 'git.push_commits', 'file.move', 'file.delete']);
const RISK_CLASSES = new Set(['money', 'delete', 'send', 'state_change', 'other']);

/** risk and reversibility of one Broker operation from the operation manifest, AXES and the hash-verified core fields */
export function operationRisk(opKind, core = null) {
  const m = getActuatorAssurance(opKind);
  if (m.registered) {
    const ax = Object.hasOwn(AXES, opKind) ? AXES[opKind] : { reversible: false, widens_authority: true };
    const riskClass = m.axes.risk_class;
    const widens = m.axes.widens_authority !== false || ax.widens_authority !== false;
    const reversibility = m.axes.reversibility === 'reversible' && ax.reversible !== true ? 'irreversible' : m.axes.reversibility;
    const high = widens || GRANT_HIGH_RISK_OPS.has(opKind) || riskClass === 'money' || riskClass === 'delete'
      || reversibility === 'irreversible' || ASSURANCE_FLOOR_RANK[m.floor] >= ASSURANCE_FLOOR_RANK.critical_approval;
    return { riskClass, widens, reversibility, high, known: true };
  }
  if (core && RISK_CLASSES.has(core.risk_class) && typeof core.reversible === 'boolean') {
    const high = core.reversible !== true || core.risk_class === 'money' || core.risk_class === 'delete';
    return { riskClass: core.risk_class, widens: false, reversibility: core.reversible ? 'reversible' : 'irreversible', high, known: true };
  }
  return { riskClass: 'other', widens: true, reversibility: 'irreversible', high: true, known: false };
}


function extractRequesterNoteFromObj(obj) {
  if (!obj || typeof obj !== 'object') return null;
  for (const k of AGENT_FREE_TEXT_KEYS) {
    if (Object.hasOwn(obj, k) && typeof obj[k] === 'string' && obj[k].trim()) {
      return reviewText(obj[k].trim());
    }
  }
  return null;
}

function stripTargetPrefix(target, prefix) {
  const t = String(target ?? '');
  return t.startsWith(prefix) ? t.slice(prefix.length) : t;
}

function buildDeterministicBrokerSummary({ opKind, target, fields, amount }) {
  const op = oneLine(opKind || 'operation', 64);
  const tgt = oneLine(target || 'unknown target', 120);

  if (op === 'deploy.staging_release' || op.startsWith('deploy.')) {
    const env = typeof fields.env === 'string' && fields.env ? oneLine(fields.env, 32) : stripTargetPrefix(tgt, 'deploy:');
    const fromSha = typeof fields.expected_current_sha === 'string' ? shortSha(fields.expected_current_sha) : '';
    const toSha = typeof fields.artifact_sha === 'string' ? shortSha(fields.artifact_sha) : '';
    if (fromSha && toSha) return 'Deploy to ' + env + ' \u00b7 ' + fromSha + ' \u2192 ' + toSha;
    if (toSha) return 'Deploy to ' + env + ' \u00b7 ' + toSha;
    return 'Deploy to ' + env;
  }

  if (op === 'git.push_commits' || op === 'git.push') {
    const ref = stripTargetPrefix(stripTargetPrefix(tgt, 'git-commits:'), 'git:');
    const tip = typeof fields.head === 'string' ? shortSha(fields.head)
      : (typeof fields.commit === 'string' ? shortSha(fields.commit) : '');
    return tip ? ('Push commits to ' + ref + ' \u00b7 ' + tip) : ('Push commits to ' + ref);
  }

  if (op === 'payment.refund' || op === 'stripetest.refund') {
    const pi = stripTargetPrefix(tgt, 'stripe-test:');
    return amount ? ('Refund ' + amount + ' on ' + pi) : ('Refund on ' + pi);
  }

  if (op === 'resource.delete' || op === 'file.delete' || op === 'objstore.delete') {
    return 'Delete ' + tgt;
  }

  if (op === 'file.write') {
    return 'Write file ' + tgt;
  }

  if (op === 'file.move') {
    return 'Move file ' + tgt;
  }

  if (op === 'slack.post' || op === 'discord.post') {
    const svc = op.startsWith('slack.') ? 'Slack' : 'Discord';
    return 'Post to ' + svc + ' \u00b7 ' + tgt;
  }

  if (op === 'github.pr_create') {
    return 'Create GitHub PR \u00b7 ' + tgt;
  }

  if (op === 'github.release') {
    return 'Publish GitHub release \u00b7 ' + tgt;
  }

  if (op === 'http.request') {
    const method = typeof fields.method === 'string' ? oneLine(fields.method.toUpperCase(), 12) : 'HTTP';
    return method + ' request \u00b7 ' + tgt;
  }

  if (op === 'mail.send') {
    return 'Send email \u00b7 ' + tgt;
  }

  if (op === 'flagops.rollout_set') {
    const pct = fields.percent !== undefined ? (' \u00b7 ' + oneLine(String(fields.percent), 12) + '%') : '';
    return 'Set rollout on ' + tgt + pct;
  }

  return amount ? (op + ' \u00b7 ' + tgt + ' \u00b7 ' + amount) : (op + ' \u00b7 ' + tgt);
}

function buildFactualBrokerRiskLine({ opKind, target, riskClass, reversible, reversibility, amount, widens, known }) {
  const tgt = oneLine(target || 'target', 90);
  if (!known) return 'Unknown operation on ' + tgt + ' with no verified operation metadata; treated as high risk.';
  if (riskClass === 'money') {
    return 'External financial side effect on ' + tgt + (amount ? ' (' + amount + ')' : ' (no signed amount)') + '; irreversible once executed.';
  }
  if (widens) return 'Grants or exercises authority on ' + tgt + '; effects may be used immediately and are hard to take back.';
  if (riskClass === 'delete') {
    return reversible === true ? 'Removes ' + tgt + '; operation metadata marks it recoverable.' : 'Destructive deletion on ' + tgt + '; removed data may not be recoverable.';
  }
  if (opKind.startsWith('deploy.')) {
    const revTxt = reversible === true ? 'reversible by redeploying previous artifact' : 'irreversible';
    return 'External deployment to ' + tgt + ' (' + revTxt + ').';
  }
  if (opKind === 'git.push_commits' || opKind === 'git.push') {
    return 'External git ref update on ' + tgt + '; can be undone only by a later compensating change.';
  }
  if (reversible === true) return 'External state change on ' + tgt + '; operation metadata marks it reversible.';
  if (reversibility === 'compensatable') return 'External state change on ' + tgt + '; can be undone only by a later compensating change.';
  return 'Irreversible external side effect on ' + tgt + '; cannot be undone once executed.';
}

/**
 * Normalize a Broker MCP card ([mcp-broker]) into the unified view model.
 */
export function formatBrokerApprovalCard(card, { nowMs = Date.now(), timeZone } = {}) {
  const opKind = String(card?.op_kind ?? '');
  const target = String(card?.target ?? '');
  const statement = typeof card?.statement === 'string' ? card.statement : '';
  const statementSha = typeof card?.statement_sha256 === 'string'
    ? card.statement_sha256
    : (statement ? sha(Buffer.from(statement, 'utf8')) : '');

  let st = null;
  try { const v = parseStatement(statement); if (v && typeof v === 'object' && !Array.isArray(v) && v.v === 1 && v.kind === 'approve') st = v; } catch { st = null; }
  const pvText = typeof st?.preview?.text === 'string' ? st.preview.text : '';

  const previewOk = !!st && previewObjMatches(st);
  const core = previewOk && st.preview_obj !== undefined ? st.preview_obj.core_fields : null;
  const consistent = !!st && previewOk && st.kind === 'approve'
    && (st.op_kind === undefined || st.op_kind === opKind)
    && st.recipient?.id === target
    && (st.preview_sha256 === undefined || core !== null);

  const fields = {};
  if (core) {
    for (const [k, v] of Object.entries(core)) if (v !== undefined && v !== null) fields[k] = v;
    const bf = core.bound_fields;
    if (bf && typeof bf === 'object' && !Array.isArray(bf)) for (const [k, v] of Object.entries(bf)) if (!Object.hasOwn(fields, k) && (typeof v === 'string' || Number.isSafeInteger(v))) fields[k] = v;
  }

  let amount = null;
  let currency = null;
  let amountBad = false;
  if (st && (opKind === REFUND_OP || Object.hasOwn(st, 'refund_amount_minor') || Object.hasOwn(st, 'refund_currency'))) {
    if (opKind === REFUND_OP && isRefundAmount(st.refund_amount_minor) && isRefundCurrency(st.refund_currency)) {
      currency = st.refund_currency;
      amount = refundText(st.refund_amount_minor, currency);
    } else amountBad = true;
  } else if (core && core.amount !== undefined) {
    const e = core.exponent ?? 0;
    if (Number.isSafeInteger(core.amount) && core.amount >= 0 && typeof core.unit === 'string' && /^[A-Za-z0-9_.-]{1,32}$/.test(core.unit) && Number.isInteger(e) && e >= 0 && e <= 6) {
      currency = core.unit;
      amount = decimal(core.amount, e) + ' ' + core.unit + (e ? ' (' + core.amount + ' x 10^-' + e + ')' : '');
    } else amountBad = true;
  }

  const op = operationRisk(opKind, consistent ? core : null);
  const riskClass = op.riskClass;
  if (riskClass === 'money' && !amount) amountBad = true;
  const reversible = op.reversibility === 'reversible' ? true : op.reversibility === 'irreversible' ? false : null;
  const isHighRiskOp = op.high || !consistent || amountBad;
  const recentRejection = card?.recent_target_rejection === true;
  const highRisk = isHighRiskOp || recentRejection;

  const summary = buildDeterministicBrokerSummary({ opKind, target, fields, amount });

  const body = pvText ? reviewText(pvText) : '';
  const brokerBody = BROKER_BODY_OPS.has(opKind);
  const noteParts = [];
  if (core && typeof st.preview_obj.adapter_note === 'string' && st.preview_obj.adapter_note.trim()) noteParts.push(reviewText(st.preview_obj.adapter_note));
  if (body && !brokerBody) noteParts.push(body);
  const requesterNote = noteParts.length ? noteParts.join('\n\n') : null;

  const pre = core && core.precondition && typeof core.precondition === 'object' ? core.precondition : null;
  let whatFull = summary;
  if (core && core.bound_fields && typeof core.bound_fields === 'object') for (const [k, v] of Object.entries(core.bound_fields)) if (!(pre && pre.kind === k && pre.expected === v) && !String(core.target_id).endsWith(':' + String(v))) whatFull += ' · ' + oneLine(reviewText(k + '=' + String(v)), 180);
  if (pre && typeof pre.kind === 'string') whatFull += ' · requires ' + oneLine(reviewText(pre.kind + '=' + String(pre.expected)), 120);
  if (brokerBody && body) whatFull = body;
  const what = whatForWatch(whatFull, oneLine(whatFull, WHAT_CARD_LIMIT));

  const fullShas = [];
  for (const [k, v] of Object.entries(fields)) {
    if (looksLikeSha(v)) fullShas.push({ label: k, value: String(v) });
  }
  if (st && looksLikeSha(st.bind_sha256)) fullShas.push({ label: 'bind_sha256', value: st.bind_sha256 });

  const riskLine = !st ? 'The statement cannot be read; do not approve without inspecting it.'
    : !consistent ? 'The statement fields do not match this card or lack verified operation metadata; treat as high risk.'
    : buildFactualBrokerRiskLine({ opKind, target, riskClass, reversible, reversibility: op.reversibility, amount, widens: op.widens, known: op.known });
  const warning = recentRejection
    ? 'A similar request on this target was recently rejected — verify this is not an automated retry.'
    : null;

  const badge = highRisk
    ? (reversible === false ? '[HIGH RISK · IRREVERSIBLE]' : '[HIGH RISK]')
    : (reversible === true ? '[NORMAL · REVERSIBLE]' : '[NORMAL]');

  const reversibilityLabel = reversible === true ? 'REVERSIBLE' : (reversible === false ? 'IRREVERSIBLE' : null);

  return {
    source: 'mcp-broker',
    sourceLabel: '[mcp-broker] (guard-mcp)',
    pending_id: String(card?.pending_id ?? ''),
    op_kind: opKind,
    target,
    summary,
    what,
    what_full: whatFull,
    amount,
    currency,
    riskClass,
    reversibility: op.reversibility,
    requesterNote: requesterNote ? oneLine(requesterNote, 400) : null,
    requesterNoteFull: requesterNote,
    risk: highRisk ? 'HIGH' : 'normal',
    highRisk,
    recentRejection,
    reversible,
    reversibilityLabel,
    badge,
    riskLine,
    warning,
    expires_at: String(card?.expires_at ?? ''),
    expiresDisplay: formatLocalExpiry(card?.expires_at, nowMs, { timeZone }),
    confirmToken: highRisk ? highRiskConfirmToken(card?.pending_id) : null,
    statement_sha256: statementSha,
    details: {
      source: '[mcp-broker] (guard-mcp)',
      pending_id: String(card?.pending_id ?? ''),
      op_kind: opKind,
      target,
      statement_sha256: statementSha,
      full_shas: fullShas,
      full_payload: statement,
    },
  };
}

/**
 * Parse and normalize a Generic MCP Gate card ([mcp-gate]) into the unified view model.
 */
export function formatGateApprovalCard(card, { recentRejection = false, cardSha256 = '', nowMs = Date.now(), timeZone } = {}) {
  const server = reviewText(String(card?.server ?? ''));
  const tool = reviewText(String(card?.tool ?? ''));
  const opLabel = server + '/' + tool;
  const target = 'mcp://' + opLabel;
  const highRisk = isHighRiskGateCard(card, recentRejection);

  const pvRaw = typeof card?.preview === 'string' ? card.preview : '';
  const pvFull = reviewText(pvRaw);
  const pvJson = tryParseJsonObject(pvRaw);

  // Extract agent-supplied requester note separately (NEVER into summary)
  const requesterNote = pvJson ? extractRequesterNoteFromObj(pvJson) : null;

  // Only the server, the tool and what the owner declared; the call arguments are shown apart under their own label
  const amount = pvJson && sha(Buffer.from(pvRaw, 'utf8')) === card?.args_sha256 ? declaredAmountText(declaredAmount(card?.declared_op, pvJson)) : null;
  const declKind = card?.declared_op && typeof card.declared_op.op_kind === 'string' ? oneLine(reviewText(card.declared_op.op_kind), 48) : null;
  const facts = [declKind, amount].filter(Boolean);
  const summary = 'MCP ' + oneLine(opLabel, 80) + (facts.length ? ' \u00b7 ' + facts.join(', ') : '');

  // Honest reversibility: MCP gate tools do NOT provide verified rollback metadata, so NEVER claim REVERSIBLE.
  const reversible = highRisk ? false : null;
  const reversibilityLabel = reversible === true ? 'REVERSIBLE' : (reversible === false ? 'IRREVERSIBLE' : null);

  const badge = highRisk
    ? (reversible === false ? '[HIGH RISK · IRREVERSIBLE]' : '[HIGH RISK]')
    : (reversible === true ? '[NORMAL · REVERSIBLE]' : '[NORMAL]');

  const policyObj = card?.policy && typeof card.policy === 'object' ? card.policy : null;
  const ruleId = typeof policyObj?.rule_id === 'string' ? oneLine(reviewText(policyObj.rule_id), 64) : null;
  const ruleReason = typeof policyObj?.reason === 'string' && policyObj.reason ? oneLine(reviewText(policyObj.reason), 160) : null;
  const grantFallback = typeof policyObj?.grant_fallback === 'string' ? oneLine(reviewText(policyObj.grant_fallback), 64) : null;

  const riskLine = card?.review
    ? 'Tool definition changed or unpinned for ' + oneLine(opLabel, 64) + '; inspect full definition diff in details before approving.'
    : ruleId
      ? ('Policy rule ' + ruleId + (ruleReason ? ': ' + ruleReason : '') + (grantFallback ? ' (grant fallback: ' + grantFallback + ')' : '') + '.')
      : highRisk
        ? 'High-risk external MCP tool call on ' + oneLine(target, 80) + '; side effects may not be reversible.'
        : 'External MCP tool call on ' + oneLine(target, 80) + '; reversibility is not confirmed by tool metadata.';

  const warning = recentRejection
    ? 'A similar request on this target was recently rejected — verify this is not an automated retry.'
    : null;

  const what = whatForWatch(pvFull, oneLine(pvFull, WHAT_CARD_LIMIT));
  const fullShas = [];
  if (typeof card?.args_sha256 === 'string') fullShas.push({ label: 'args_sha256', value: card.args_sha256 });
  if (typeof card?.tool_def_sha256 === 'string') fullShas.push({ label: 'tool_def_sha256', value: card.tool_def_sha256 });

  const statementSha = cardSha256 || (typeof card?.args_sha256 === 'string' ? card.args_sha256 : '');

  return {
    source: 'mcp-gate',
    sourceLabel: '[mcp-gate] (guard mcp serve)',
    pending_id: String(card?.card_id ?? ''),
    op_kind: opLabel,
    target,
    summary,
    what: what || '(press s to view full card)',
    what_full: pvFull,
    argsLabel: CALL_ARGS_LABEL,
    amount,
    requesterNote: requesterNote ? oneLine(requesterNote, 400) : null,
    requesterNoteFull: requesterNote,
    risk: highRisk ? 'HIGH' : 'normal',
    highRisk,
    recentRejection,
    reversible,
    reversibilityLabel,
    badge,
    riskLine,
    warning,
    expires_at: String(card?.expires_at ?? ''),
    expiresDisplay: formatLocalExpiry(card?.expires_at, nowMs, { timeZone }),
    confirmToken: highRisk ? highRiskConfirmToken(card?.card_id) : null,
    statement_sha256: statementSha,
    ...(ruleId ? { ruleId, ruleReason, ...(grantFallback ? { grantFallback } : {}) } : {}),
    details: {
      source: '[mcp-gate] (guard mcp serve)',
      pending_id: String(card?.card_id ?? ''),
      op_kind: opLabel,
      target,
      statement_sha256: statementSha,
      full_shas: fullShas,
      full_payload: pvFull,
    },
  };
}

/**
 * Render a unified card view model for terminal watch mode.
 * Full payload, full SHAs, Source, Pending ID, and Statement hash are kept in the [s] details view.
 */
export function formatTerminalWatchCard(view) {
  const lines = [
    '',
    '=== ORIMUSU Broker Approval Request ===',
    '  Summary      : ' + oneLine(view.summary, 160),
    '  Action       : ' + oneLine(view.op_kind, 64) + '  ' + view.badge,
    '  Target       : ' + oneLine(view.target, 120),
    ...(view.amount ? ['  Amount/Scope : ' + oneLine(view.amount, 80)] : []),
    ...(view.argsLabel ? [] : ['  What happens : ' + (view.what || '(press s to view full statement)')]),
    ...(view.riskClass ? ['  Risk class   : ' + oneLine(view.riskClass + ' · ' + view.reversibility, 64)] : []),
    ...(view.requesterNote ? ['  ' + AGENT_NOTE_LABEL + ': ' + whatForWatch(view.requesterNoteFull ?? view.requesterNote, oneLine(view.requesterNote, WHAT_CARD_LIMIT))] : []),
    '  Risk & Impact: ' + oneLine(view.riskLine, 200),
    ...(view.warning ? ['  Warning      : ' + oneLine(view.warning, 200)] : []),
    ...(view.argsLabel ? ['  ' + view.argsLabel + ': ' + (view.what || '(press s to view full card)')] : []),
    '  Expires      : ' + oneLine(view.expiresDisplay, 64),
    '  Details      : press [s] for Source, Pending ID, Statement hash, and full payload',
  ];
  return lines.join('\n') + '\n';
}

/**
 * Render the expanded [s] details block for terminal watch mode.
 */
export function formatTerminalCardDetails(view) {
  const d = view.details || {};
  const lines = [
    '  Source         : ' + oneLine(d.source ?? view.sourceLabel, 120),
    '  Pending ID     : ' + oneLine(d.pending_id ?? view.pending_id, 80),
    '  Statement hash : ' + oneLine(d.statement_sha256 ?? view.statement_sha256, 80),
  ];
  if (Array.isArray(d.full_shas) && d.full_shas.length > 0) {
    for (const item of d.full_shas) {
      lines.push('  SHA (' + oneLine(item.label, 32) + ') : ' + oneLine(item.value, 96));
    }
  }
  return lines.join('\n') + '\n';
}
