// What every signer of a gate or HTTP card checks right before it records an approval:
// the workspace kill switch, owner denials and the pin that issued the card.
import { classify, upstreamSha256 } from './gate-core.mjs';
import { gatePaths, readDenial, readDeniedTarget, loadPinDoc, pinServer, isGateCard, HTTP_CARD_ISSUER, gateInWorkspace, gateIfcSettings } from './generic-gate.mjs';
import { httpExecutorBinding } from '../http/http-pin.mjs';
import { gateKillSwitchCheck } from '../security/kill-switch-wiring.mjs';
import { gateIdentity } from '../security/tenant-isolation.mjs';
import { argPolicyOpKind } from './arg-policy.mjs';

/** the kill switch code that stops this card, or null */
export function cardKillSwitch(dir, cfg, card) {
  try {
    const ident = gateIdentity(dir, cfg, gateIfcSettings(dir, cfg).broker);
    const tp = cfg.arg_rules?.[card.server + '/' + card.tool];
    const ks = gateKillSwitchCheck(dir, cfg)({ server: card.server, tool: card.tool, op_kind: argPolicyOpKind(tp) ?? undefined, ...ident });
    return ks.blocked ? ks.code : null;
  } catch (e) { return typeof e?.code === 'string' ? e.code : 'KILL_SWITCH_STATE_CORRUPT'; }
}

/** OWNER_DENIED or MCP_DENIAL_UNREADABLE, or null */
export function cardDenial(P, card) {
  try { return readDenial(P, card.card_id) || readDeniedTarget(P, card.server, card.tool, card.args_sha256) ? 'OWNER_DENIED' : null; }
  catch { return 'MCP_DENIAL_UNREADABLE'; }
}

/** null when the card is bound to the pin in force, else a code. doc(kind) may confirm the pin with an anchor. */
export async function cardPinRefusal(dir, cfg, card, doc = (kind) => loadPinDoc(dir, cfg, kind)) {
  const P = gatePaths(dir);
  const http = card.issued_by === HTTP_CARD_ISSUER;
  if (!http && !isGateCard(card)) return 'CARD_ISSUER_UNKNOWN';
  const cl = classify(cfg.classes, card.server, card.tool);
  if (cl.tier === 'DENY') return cl.code || 'MCP_TOOL_DENIED';
  const kind = http ? 'http' : 'mcp';
  const d = await doc(kind);
  const pin = pinServer(dir, cfg, d, card.server, kind);
  if (!pin.ok) return pin.code;
  if (card.policy_sha256 !== pin.policy_sha256) return 'MCP_PIN_STALE';
  const def = Object.hasOwn(pin.tools, card.tool) ? pin.tools[card.tool] : null;
  let up = http ? null : upstreamSha256(cfg.upstreams[card.server]);
  if (http) {
    let gateSha = null;
    if (d.doc.follows_gate_pin) {
      const gate = pinServer(dir, cfg, await doc('mcp'), card.server);
      if (!gate.ok) return gate.code;
      if (!Object.hasOwn(gate.tools, card.tool)) return 'MCP_TOOL_NOT_PINNED';
      if ((gate.decisions[card.tool] ?? 'UNDECIDED') === 'DENY') return 'MCP_TOOL_DENIED';
      if ((gate.decisions[card.tool] ?? 'UNDECIDED') === 'UNDECIDED') return 'MCP_PIN_STALE';
      gateSha = gate.entry_sha256;
    } else if (gateInWorkspace(P, cfg)) return 'HTTP_GATE_MODE_CHANGED';
    up = httpExecutorBinding(d.doc.executor_sha256, gateSha, d.doc.launch ?? null);
    if (card.review !== undefined) return 'MCP_PIN_STALE';
  }
  if (card.upstream_sha256 !== up) return 'MCP_PIN_STALE';
  if (def !== null && pin.decisions[card.tool] === 'DENY' && (http || def === card.tool_def_sha256)) return 'MCP_TOOL_DENIED';
  if (!card.review && (def === null || def !== card.tool_def_sha256 || (pin.decisions[card.tool] ?? 'UNDECIDED') === 'UNDECIDED')) return 'MCP_PIN_STALE';
  return null;
}

/** the local signers' check: a refusal code, or null */
export async function cardApprovalRefusal(dir, cfg, card) {
  const P = gatePaths(dir);
  let pin;
  try { pin = await cardPinRefusal(dir, cfg, card); } catch (e) { pin = typeof e?.code === 'string' ? e.code : 'MCP_PIN_UNAVAILABLE'; }
  return cardKillSwitch(dir, cfg, card) ?? cardDenial(P, card) ?? pin;
}
