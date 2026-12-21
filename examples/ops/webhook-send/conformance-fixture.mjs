// Conformance Kit fixture for webhook.send (Archetype 4: Send / E2 History API & E1 Opt-in).
import { writeFileSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { createMockWebhookServer } from './mock-webhook-server.mjs';

export async function createFixture({ tmpDir }) {
  const canarySecret = 'whk_conformance_canary_token_1122334455';
  const tokenFile = join(tmpDir, 'webhook.token');
  writeFileSync(tokenFile, canarySecret + '\n', { mode: 0o600 });
  chmodSync(tokenFile, 0o600);

  const mock = createMockWebhookServer({
    expectedToken: canarySecret,
    historyEnabled: true,
  });
  const { origin } = await mock.start();
  let lastTamperedId = null;
  let lastOrigDigest = null;

  return {
    actuatorConfig: { api_base: origin, token_file: tokenFile, http_timeout_ms: 5000 },
    targetKind: 'webhook_channel',
    targetPattern: 'webhook:alerts/*',
    delegationConditions: [{ fact: 'message_count', cmp: 'le', value: 10 }],
    validArgs: { channel: 'alerts/ops', message: 'Deploy completed v2.1', message_count: 1 },
    secondValidArgs: { channel: 'alerts/ops', message: 'Health check green', message_count: 1 },
    thirdValidArgs: { channel: 'alerts/ops', message: 'Canary verified', message_count: 1 },
    fourthValidArgs: { channel: 'alerts/ops', message: 'Rollback window closed', message_count: 1 },
    mcpValidArgs: { channel: 'alerts/ops', message: 'MCP notification test', message_count: 1 },
    outOfScopeArgs: { channel: 'external/public', message: 'Unauthorized target', message_count: 1 },
    canarySecret,
    countCommitted: () => mock.getDeliveries().length,
    tamperLatest: () => {
      const all = mock.getDeliveries();
      const last = all[all.length - 1];
      if (last) {
        lastTamperedId = last.attempt_id;
        lastOrigDigest = last.body_digest;
        mock.tamperDelivery(last.attempt_id, { body_digest: '0'.repeat(64) });
      }
    },
    restoreLatest: () => {
      if (lastTamperedId && lastOrigDigest !== null) {
        mock.tamperDelivery(lastTamperedId, { body_digest: lastOrigDigest });
      }
    },
    injectFault: (name) => {
      if (name === 'lost_after_commit') mock.queuePostFault('lost_after_commit');
      else if (name === 'lost_before_commit') mock.queuePostFault('lost_before_commit');
      else if (name === 'verify_unreachable') mock.setVerifyUnreachable(true);
    },
    clearFaults: () => { mock.clearFaults(); },
    cleanup: async () => { await mock.stop(); },
  };
}
