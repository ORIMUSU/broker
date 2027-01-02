// Local runtime shared by the LangGraph-style (03) and OpenAI Agents SDK-style (04) recipes.
// Starts the real ORIMUSU Broker v0.8.0-rc1 loopback HTTP API ("guard http-serve") on 127.0.0.1 with a
// practice workspace, and loads the real zero-dependency JS SDK from the Broker tree (read-only import).
// The executor is a SIMULATED payments ledger on local disk (lib/practice-executor.mjs).
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync, copyFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { RECIPES_DIR, brokerRoot, guard, readJson, writeJson } from './common.mjs';

export async function loadSdk(root) {
  return import(pathToFileURL(join(root, 'sdk', 'js', 'index.mjs')).href);
}

export async function startHttpBroker({ workDir, preset = 'logged' }) {
  const { root, bin, version } = brokerRoot();
  rmSync(workDir, { recursive: true, force: true });
  mkdirSync(workDir, { recursive: true, mode: 0o700 });
  const ws = join(workDir, 'guard-ws');
  let r = guard(bin, ['init', '--dir', ws]);
  if (r.status !== 0) throw new Error('guard init failed: ' + r.stderr);

  // wrap-config creates mcp-gate/gate.json, owner_signers and the grants directory layout.
  const cfg = join(workDir, 'practice-upstream-client.json');
  writeFileSync(cfg, JSON.stringify({ mcpServers: { payments: { command: process.execPath, args: [join(RECIPES_DIR, 'lib', 'practice-payments-mcp.mjs')] } } }, null, 2) + '\n');
  const policyFile = preset === 'logged' ? join(RECIPES_DIR, 'lib', 'refund-cap-logged.json') : join(root, 'presets', 'refund-cap.json');
  r = guard(bin, ['mcp', 'wrap-config', '--config', cfg, '--dir', ws, '--arg-rules', policyFile]);
  if (r.status !== 0) throw new Error('wrap-config failed: ' + r.stderr + r.stdout);

  const gatePath = join(ws, 'mcp-gate', 'gate.json');
  const gate = readJson(gatePath);
  gate.classes['payments/stripe_refund'] = 'APPROVE';
  writeJson(gatePath, gate, 0o600);
  const executor = join(RECIPES_DIR, 'lib', 'practice-executor.mjs');
  // with an MCP upstream configured, HTTP also obeys the gate pin
  r = guard(bin, ['pin', 'mcp', '--dir', ws]);
  if (r.status !== 0) throw new Error('pin mcp failed: ' + r.stderr + r.stdout);
  r = guard(bin, ['pin', 'http', '--dir', ws, '--executor', executor]);
  if (r.status !== 0) throw new Error('pin http failed: ' + r.stderr + r.stdout);

  const ledger = join(workDir, 'practice-ledger', 'http-ledger.jsonl');
  mkdirSync(join(workDir, 'practice-ledger'), { recursive: true, mode: 0o700 });
  const tokenFile = join(workDir, 'http-token.json');
  const child = spawn(process.execPath, [bin, 'http-serve', '--dir', ws, '--port', '0', '--token-file', tokenFile, '--executor', executor, '--json'], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, ORIMUSU_PRACTICE_LEDGER: ledger },
  });
  let out = '', err = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { err += d; });
  const deadline = Date.now() + 15000;
  while (!existsSync(tokenFile) && Date.now() < deadline && child.exitCode === null) await new Promise((res) => setTimeout(res, 50));
  if (!existsSync(tokenFile)) { child.kill('SIGKILL'); throw new Error('http-serve did not start: ' + out + err); }
  const tok = readJson(tokenFile);
  const sdk = await loadSdk(root);
  const client = new sdk.OrimusuBrokerClient({ baseUrl: tok.url, token: tok.token });

  const stop = async () => {
    if (child.exitCode === null) {
      child.kill('SIGTERM');
      await new Promise((res) => { const t = setTimeout(() => { child.kill('SIGKILL'); res(); }, 3000); child.once('exit', () => { clearTimeout(t); res(); }); });
    }
  };
  return { root, bin, version, ws, workDir, ledger, url: tok.url, client, sdk, stop, startupStdout: out, tokenFileModeNote: tokenFile };
}

/** Scripted stand-in for the human owner: signs or denies a card with the workspace owner SSH key via the CLI. */
export function ownerApprove(bin, ws, cardId) {
  return guard(bin, ['mcp', 'approve', '--dir', ws, '--key', join(ws, 'owner', 'owner_ed25519'), '--card', cardId, '--yes']);
}
export function ownerDeny(bin, ws, cardId, reason) {
  return guard(bin, ['mcp', 'deny', '--dir', ws, '--card', cardId, '--reason', reason, '--yes']);
}

export async function verifyHmac(root, ws) {
  const mod = await import(pathToFileURL(join(root, 'src', 'mcp', 'gate-hmac-journal.mjs')).href);
  return mod.verifyGateHmacJournal(join(ws, 'mcp-gate', 'hmac-journal.jsonl'), join(ws, 'mcp-gate', 'journal.hmac.key'));
}
