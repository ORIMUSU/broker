// Conformance Kit fixture for objstore.delete (Archetype 3: Delete / Versioned Tombstones).
import { writeFileSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { createMockObjStoreServer } from './mock-objstore-server.mjs';

const sha = (s) => createHash('sha256').update(s).digest('hex');

export async function createFixture({ tmpDir }) {
  const canarySecret = 'obs_conformance_canary_token_5555555555';
  const tokenFile = join(tmpDir, 'objstore.token');
  writeFileSync(tokenFile, canarySecret + '\n', { mode: 0o600 });
  chmodSync(tokenFile, 0o600);

  const s1 = sha('obj-1-v1');
  const s2 = sha('obj-2-v1');
  const s3 = sha('obj-3-v1');
  const s4 = sha('obj-4-v1');
  const s5 = sha('obj-5-v1');
  const s9 = sha('obj-9-other');

  const mock = createMockObjStoreServer({
    expectedToken: canarySecret,
    versioned: true,
    objects: {
      'staging-bucket/exports/item1.json': { state_sha: s1 },
      'staging-bucket/exports/item2.json': { state_sha: s2 },
      'staging-bucket/exports/item3.json': { state_sha: s3 },
      'staging-bucket/exports/item4.json': { state_sha: s4 },
      'staging-bucket/exports/item5.json': { state_sha: s5 },
      'prod-bucket/protected/item9.json': { state_sha: s9 },
    },
  });
  const { origin } = await mock.start();
  let lastTamperedId = null;
  let lastOrigSha = null;

  return {
    actuatorConfig: { api_base: origin, token_file: tokenFile, http_timeout_ms: 5000 },
    targetKind: 'objstore_object',
    targetPattern: 'objstore:staging-bucket/exports/*',
    delegationConditions: [],
    validArgs: { object_ref: 'staging-bucket/exports/item1.json', expected_state_sha: s1 },
    secondValidArgs: { object_ref: 'staging-bucket/exports/item2.json', expected_state_sha: s2 },
    thirdValidArgs: { object_ref: 'staging-bucket/exports/item3.json', expected_state_sha: s3 },
    fourthValidArgs: { object_ref: 'staging-bucket/exports/item4.json', expected_state_sha: s4 },
    mcpValidArgs: { object_ref: 'staging-bucket/exports/item5.json', expected_state_sha: s5 },
    outOfScopeArgs: { object_ref: 'prod-bucket/protected/item9.json', expected_state_sha: s9 },
    canarySecret,
    countCommitted: () => mock.getDeleteCount(),
    tamperLatest: () => {
      const all = mock.getTombstones();
      const last = all[all.length - 1];
      if (last) {
        lastTamperedId = last.attempt_id;
        lastOrigSha = last.deleted_state_sha;
        mock.tamperTombstone(last.attempt_id, { deleted_state_sha: 'f'.repeat(64) });
      }
    },
    restoreLatest: () => {
      if (lastTamperedId && lastOrigSha !== null) {
        mock.tamperTombstone(lastTamperedId, { deleted_state_sha: lastOrigSha });
      }
    },
    injectFault: (name) => {
      if (name === 'lost_after_commit') mock.queueDeleteFault('lost_after_commit');
      else if (name === 'lost_before_commit') mock.queueDeleteFault('lost_before_commit');
      else if (name === 'verify_unreachable') mock.setVerifyUnreachable(true);
    },
    clearFaults: () => { mock.clearFaults(); },
    cleanup: async () => { await mock.stop(); },
  };
}
