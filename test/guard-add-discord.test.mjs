// guard add discord.post points at the Broker's webhook setting
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Harness, json, put } from '../tools/matrix-entrypoints.mjs';
import { scratchDir } from './helpers/matrix-scratch.mjs';

const s = scratchDir(), H = new Harness(s.dir);
test.after(async () => { await H.close(); s.remove(); });

test('guard add discord.post names the webhook setting of guard-broker.json', { timeout: 60000 }, async () => {
  const f = H.fresh();
  const out = H.ok('add', 'discord.post', '--dir', f.ws).out;
  assert.match(out, /"webhook" object to broker\/guard-broker\.json/);
  assert.doesNotMatch(out, /actuator-config\/discord\.post\.json/);
  assert.equal(existsSync(join(f.ws, 'broker', 'actuator-config', 'discord.post.json')), false);
  const del = json(join(f.ws, 'mcp', 'guard-mcp.json')).guard_wiring.host_options.delegations['discord.post'];
  const prep = () => H.prepare(f, { op_kind: 'discord.post', delegation_sha: del, args: { dest_id: 'discord:trial', content: 'hello' } });
  H.up(f);
  assert.equal((await prep()).code, 'WEBHOOK_NOT_READY');
  H.down(f);
  const url = join(f.ws, 'broker', 'webhook-url');
  writeFileSync(url, 'http://127.0.0.1:9/api/webhooks/1234567890123456789/dummy-token\n', { mode: 0o600 });
  put(f.broker, { ...json(f.broker), webhook: { dest_id: 'discord:trial', url_path: url, mode: 'observe', trial_expires_at: new Date(Date.now() + 86400000).toISOString(), test_loopback_only: true } });
  H.up(f);
  const r = await prep();
  assert.equal(r.verdict, 'PREPARED', JSON.stringify(r));
  H.down(f);
});
