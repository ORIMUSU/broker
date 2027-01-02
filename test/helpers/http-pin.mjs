// Test fixtures pin their HTTP executors with the normal "guard pin http" command.
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

/** a throwaway owner key for a fixture workspace this test created; returns the key path */
export function fixtureOwnerKey(dir) {
  const key = join(dir, 'fixture_owner');
  if (!existsSync(key)) {
    const r = spawnSync('/usr/bin/ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', key, '-q']);
    if (r.status !== 0) throw new Error('ssh-keygen failed');
    chmodSync(key, 0o600);
  }
  return key;
}
export const fixtureSigner = (dir, principal) => principal + ' ' + readFileSync(fixtureOwnerKey(dir) + '.pub', 'utf8').trim() + '\n';

/** writes an executor module into a fixture workspace and returns its path */
export function fixtureExecutor(dir, body = 'export async function execute() { return { ok: true }; }\n') {
  const f = join(dir, 'fixture-executor.mjs');
  writeFileSync(f, body, { mode: 0o600 });
  return f;
}

export function pinHttp(dir, executorModule = null, extra = []) {
  const cfg = JSON.parse(readFileSync(join(dir, 'mcp-gate', 'gate.json'), 'utf8'));
  const key = typeof cfg.owner_key === 'string' ? cfg.owner_key : join(dir, 'fixture_owner');
  const r = spawnSync(process.execPath, [join(ROOT, 'bin', 'guard.mjs'), 'pin', 'http', '--dir', dir, '--key', key, ...(executorModule ? ['--executor', executorModule] : ['--no-executor']), ...extra], { encoding: 'utf8', env: { ...process.env, GUARD_NO_NATIVE_NOTIFY: '1' } });
  if (r.status !== 0) throw new Error('guard pin http failed: ' + r.stderr + r.stdout);
  return executorModule;
}
/** writes an executor module and pins it */
export const pinnedExecutor = (dir, body) => pinHttp(dir, fixtureExecutor(dir, body));
