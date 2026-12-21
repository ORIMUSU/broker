// Conformance Kit fixture for ghstate.issue_update (Archetype 2: State Change / Broker Recheck, real GitHub REST L-1).
import { writeFileSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { createMockGhStateServer } from './mock-ghstate-server.mjs';

export async function createFixture({ tmpDir }) {
  const canarySecret = 'ghs_conformance_canary_token_9876543210';
  const tokenFile = join(tmpDir, 'ghstate.token');
  writeFileSync(tokenFile, canarySecret + '\n', { mode: 0o600 });
  chmodSync(tokenFile, 0o600);

  const mock = createMockGhStateServer({
    expectedToken: canarySecret,
    issues: {
      'acme/app#1': { repo: 'acme/app', issue_number: 1, state: 'open', title: 'Initial 1', etag: '"etag_v1_0001"' },
      'acme/app#2': { repo: 'acme/app', issue_number: 2, state: 'open', title: 'Initial 2', etag: '"etag_v1_0002"' },
      'acme/app#3': { repo: 'acme/app', issue_number: 3, state: 'open', title: 'Initial 3', etag: '"etag_v1_0003"' },
      'acme/app#4': { repo: 'acme/app', issue_number: 4, state: 'open', title: 'Initial 4', etag: '"etag_v1_0004"' },
      'acme/app#5': { repo: 'acme/app', issue_number: 5, state: 'open', title: 'Initial 5', etag: '"etag_v1_0005"' },
      'other/repo#9': { repo: 'other/repo', issue_number: 9, state: 'open', title: 'Other', etag: '"etag_v1_0009"' },
    },
  });
  const { origin } = await mock.start();
  let lastTamperedId = null;
  let lastOrigTitle = null;

  return {
    actuatorConfig: { api_base: origin, token_file: tokenFile, http_timeout_ms: 5000 },
    targetKind: 'ghstate_issue',
    targetPattern: 'ghstate:acme/app/issues/*',
    delegationConditions: [],
    validArgs: { issue_ref: 'acme/app/issues/1', state: 'closed', title: 'Resolved issue 1', expected_etag: '"etag_v1_0001"' },
    secondValidArgs: { issue_ref: 'acme/app/issues/2', state: 'closed', title: 'Resolved issue 2', expected_etag: '"etag_v1_0002"' },
    thirdValidArgs: { issue_ref: 'acme/app/issues/3', state: 'closed', title: 'Resolved issue 3', expected_etag: '"etag_v1_0003"' },
    fourthValidArgs: { issue_ref: 'acme/app/issues/4', state: 'closed', title: 'Resolved issue 4', expected_etag: '"etag_v1_0004"' },
    mcpValidArgs: { issue_ref: 'acme/app/issues/5', state: 'closed', title: 'Resolved issue 5', expected_etag: '"etag_v1_0005"' },
    outOfScopeArgs: { issue_ref: 'other/repo/issues/9', state: 'closed', title: 'Out of scope', expected_etag: '"etag_v1_0009"' },
    canarySecret,
    countCommitted: () => mock.getCommits().length,
    tamperLatest: () => {
      const all = mock.getCommits();
      const last = all[all.length - 1];
      if (last) {
        lastTamperedId = last.attempt_id;
        lastOrigTitle = last.title;
        mock.tamperCommit(last.attempt_id, { title: last.title + ' [TAMPERED]' });
      }
    },
    restoreLatest: () => {
      if (lastTamperedId && lastOrigTitle !== null) {
        mock.tamperCommit(lastTamperedId, { title: lastOrigTitle });
      }
    },
    injectFault: (name) => {
      if (name === 'lost_after_commit') mock.queuePatchFault('lost_after_commit');
      else if (name === 'lost_before_commit') mock.queuePatchFault('lost_before_commit');
      else if (name === 'verify_unreachable') mock.setVerifyUnreachable(true);
    },
    clearFaults: () => { mock.clearFaults(); },
    cleanup: async () => { await mock.stop(); },
  };
}
