// Test-only: a bare mcp-gate directory holding one gate.json, for policy snapshot tests.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gatePaths } from '../../src/mcp/generic-gate.mjs';

export const TOOL = 'payments/refund';
export const gatePolicy = (classes = {}, extra = {}) => ({
  format: 'immune-guard-mcp-gate-v1', principal: 'owner@guard', owner_signers: '/owners', upstreams: {},
  classes: { '*': 'DENY', [TOOL]: 'LOGGED', ...classes },
  arg_rules: { [TOOL]: { rules: [
    { id: 'too-big', action: 'DENY', when: { amount: { gt: 1000 } } },
    { id: 'small', action: 'LOGGED', when: { amount: { lte: 100 } } },
  ], default_action: 'APPROVE' } },
  ...extra,
});
export function gateWs(root, cfg = gatePolicy()) {
  const ws = join(root, 'ws'), P = gatePaths(ws);
  mkdirSync(P.g, { recursive: true, mode: 0o700 });
  const put = (c) => writeFileSync(P.config, JSON.stringify(c, null, 2) + '\n', { mode: 0o600 });
  put(cfg);
  return { ws, P, put, get: () => JSON.parse(readFileSync(P.config, 'utf8')), snap: (id) => join(P.g, 'policy-history', id + '.json') };
}
