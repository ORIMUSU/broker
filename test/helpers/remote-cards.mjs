// Cards for remote-approval fixtures, bound to an HTTP pin made with "guard pin http".
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { sha256, canon } from '../../src/canon.mjs';
import { CARD_FORMAT } from '../../src/mcp/gate-core.mjs';
import { gatePaths, GATE_FORMAT, HTTP_CARD_ISSUER, loadGateConfig, loadPinDoc, pinServer } from '../../src/mcp/generic-gate.mjs';
import { httpExecutorBinding } from '../../src/http/http-pin.mjs';
import { fixtureOwnerKey, fixtureSigner, pinnedExecutor } from './http-pin.mjs';

export function pinRemoteCards(wsDir, tools) {
  const P = gatePaths(wsDir);
  mkdirSync(P.g, { recursive: true, mode: 0o700 });
  writeFileSync(P.signers, fixtureSigner(wsDir, 'owner'), { mode: 0o600 });
  const classes = Object.fromEntries(tools.map((t) => [t, 'APPROVE']));
  writeFileSync(P.config, JSON.stringify({ format: GATE_FORMAT, principal: 'owner', owner_signers: P.signers, owner_key: fixtureOwnerKey(wsDir), card_ttl_s: 300, upstreams: {}, classes: { ...classes, '*': 'DENY' } }, null, 2) + '\n', { mode: 0o600 });
  pinnedExecutor(wsDir);
}

export function remoteCard(wsDir, { server, tool, args, ttlMs = 300_000 }) {
  const P = gatePaths(wsDir);
  mkdirSync(P.cards, { recursive: true, mode: 0o700 });
  const cfg = loadGateConfig(wsDir);
  const d = loadPinDoc(wsDir, cfg, 'http');
  const pin = pinServer(wsDir, cfg, d, server, 'http');
  if (!pin.ok) throw new Error('fixture pin: ' + pin.code);
  const card_id = randomBytes(16).toString('hex');
  const preview = canon(args);
  const card = {
    format: CARD_FORMAT, card_id, issued_by: HTTP_CARD_ISSUER, server, tool, args_sha256: sha256(preview),
    tool_def_sha256: pin.tools[tool], upstream_sha256: httpExecutorBinding(d.doc.executor_sha256, null, d.doc.launch ?? null), policy_sha256: pin.policy_sha256,
    preview, created_at: new Date().toISOString(), expires_at: new Date(Date.now() + ttlMs).toISOString(),
  };
  writeFileSync(join(P.cards, card_id + '.json'), JSON.stringify(card, null, 2) + '\n', { mode: 0o600 });
  return card;
}
