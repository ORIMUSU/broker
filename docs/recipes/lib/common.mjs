// Shared helpers for the ORIMUSU Broker v0.6.0-rc1 integration recipes.
// Zero external dependencies (Node.js >= 22.15 built-ins only). Never writes into the Broker tree.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync, chmodSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { mkdtempSync, readdirSync, rmdirSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';

// Unix-socket path limit enforced by the Broker (GUARD_DIR_TOO_LONG): 107 bytes on Linux, 103 on macOS.
const SOCKET_PATH_MAX = process.platform === 'darwin' ? 103 : 107;
// Short per-run prefix so the fallback base <repoRoot>/.r still fits the socket limit.
const SHORT_PREFIX = 'r-';
const MKDTEMP_SUFFIX_LEN = 6;
// Longest socket path the Broker derives from a recipe work directory: <work>/guard-ws/run/broker.sock
const SOCKET_TAIL = join('guard-ws', 'run', 'broker.sock');

const createdBases = [];
let exitHookInstalled = false;
function removeCreatedBasesIfEmpty() {
  for (const b of createdBases) {
    try { if (readdirSync(b).length === 0) rmdirSync(b); } catch { /* already gone or not empty */ }
  }
}

function isSharedTemp(p) {
  const r = resolve(p);
  return ['/tmp', '/var/tmp', '/dev/shm'].some((s) => r === s || r.startsWith(s + '/'));
}

/** True when <base>/<short prefix + 6 chars>/guard-ws/run/broker.sock fits the Unix-socket limit. */
export function recipeBaseFitsSocketLimit(base) {
  const probe = join(resolve(base), SHORT_PREFIX + 'X'.repeat(MKDTEMP_SUFFIX_LEN), SOCKET_TAIL);
  return Buffer.byteLength(probe) <= SOCKET_PATH_MAX;
}

/** Relative path of the currently executing recipe script (falls back to a generic recipe path). */
export function currentRecipeScript() {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
  const argv1 = process.argv[1] ? resolve(process.argv[1]) : '';
  if (argv1.startsWith(repoRoot + '/') && argv1.endsWith('.mjs')) return argv1.slice(repoRoot.length + 1);
  return 'docs/recipes/<recipe>/verify.mjs';
}

export function recipeTempTooLongMessage(detail) {
  const script = currentRecipeScript();
  // R4-L1: the manual setup helper takes its workspace from --dir, so suggest a runnable --variant/--dir example.
  const example = script === 'docs/recipes/lib/setup-mcp-recipe.mjs'
    ? 'node docs/recipes/lib/setup-mcp-recipe.mjs --variant ' + setupVariantForExample() + ' --dir <short-practice-dir>'
    : 'ORIMUSU_RECIPE_TMP=' + resolve('.r') + ' node ' + script;
  return 'GUARD_DIR_TOO_LONG: ' + detail + '. Use a short private directory, for example: ' + example;
}

/** Variant for the setup-mcp-recipe.mjs example: the --variant actually passed, else claude. */
function setupVariantForExample() {
  const v = cliOption('--variant');
  return v === 'cursor' ? 'cursor' : 'claude';
}

/** Print a clean one-line English error (no Node stack trace) and exit 1. */
export function failRecipeTemp(detail) {
  removeCreatedBasesIfEmpty();
  process.stderr.write(recipeTempTooLongMessage(detail) + '\n');
  process.exit(1);
}

/** Convert an unexpected recipe error into a clean exit; GUARD_DIR_TOO_LONG never prints a stack trace. */
export function reportRecipeError(e) {
  const text = String((e && (e.stack || e.message)) || e);
  if (text.includes('GUARD_DIR_TOO_LONG') || (e && e.code === 'GUARD_DIR_TOO_LONG')) {
    failRecipeTemp('the recipe temporary directory is too long for the Broker Unix socket path limit (' + SOCKET_PATH_MAX + ' bytes)');
  }
  process.stderr.write('RECIPE_VERIFY_ERROR: ' + String((e && e.message) || e).split('\n')[0] + '\n');
  process.exitCode = 1;
}

/**
 * Private temporary directory for practice workspaces. The Broker refuses workspaces under
 * /tmp, /var/tmp or /dev/shm (GUARD_DIR_SHARED_TEMP), so the base is resolved in this order:
 *   1. ORIMUSU_RECIPE_TMP (explicit: honored as-is; fails cleanly if it is too long)
 *   2. TMPDIR (if set, private, and short enough)
 *   3. $HOME/.cache/orimusu-recipe-tmp (if short enough)
 *   4. XDG_RUNTIME_DIR/orimusu-recipe-tmp (if set, private, and short enough)
 *   5. <repoRoot>/.r (repo-local short fallback)
 *   6. os.tmpdir()/orimusu-recipe-tmp (last resort for external users, only if private)
 * If no candidate fits, a one-line GUARD_DIR_TOO_LONG error is printed and the process exits 1.
 * Callers delete the returned directory when done; bases created here are removed if left empty.
 */
export function makePrivateTempDir(prefix) {
  void prefix; // legacy long prefixes are replaced by SHORT_PREFIX to keep socket paths short
  const explicit = process.env.ORIMUSU_RECIPE_TMP || '';
  let base = null;
  if (explicit) {
    base = resolve(explicit);
    if (!recipeBaseFitsSocketLimit(base)) {
      failRecipeTemp('ORIMUSU_RECIPE_TMP is too long (' + Buffer.byteLength(base) + ' bytes): ' + base);
    }
  } else {
    const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
    const candidates = [];
    if (process.env.TMPDIR) candidates.push(resolve(process.env.TMPDIR));
    candidates.push(join(homedir(), '.cache', 'orimusu-recipe-tmp'));
    if (process.env.XDG_RUNTIME_DIR) candidates.push(join(resolve(process.env.XDG_RUNTIME_DIR), 'orimusu-recipe-tmp'));
    candidates.push(join(repoRoot, '.r'));
    const sysTmp = join(tmpdir(), 'orimusu-recipe-tmp');
    if (!isSharedTemp(sysTmp)) candidates.push(sysTmp);
    base = candidates.find((c) => !isSharedTemp(c) && recipeBaseFitsSocketLimit(c)) || null;
    if (!base) {
      failRecipeTemp('no short private temporary directory is available (TMPDIR, $HOME/.cache, XDG_RUNTIME_DIR and <repoRoot>/.r are missing or too long)');
    }
  }
  try {
    const existed = existsSync(base);
    mkdirSync(base, { recursive: true, mode: 0o700 });
    if (!existed && !createdBases.includes(base)) {
      createdBases.push(base);
      if (!exitHookInstalled) { exitHookInstalled = true; process.on('exit', removeCreatedBasesIfEmpty); }
    }
    return mkdtempSync(join(base, SHORT_PREFIX));
  } catch (e) {
    failRecipeTemp('cannot create the recipe temporary directory under ' + base + ' (' + (e && e.code ? e.code : 'error') + ')');
  }
}

export const RECIPES_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const POLISH_DIR = resolve(RECIPES_DIR, '..', '..');
/**
 * Locate the extracted ORIMUSU Broker v0.6.0-rc1 directory. No machine-specific path is built in.
 * Resolution order:
 *   1. CLI flag  --broker-dir <dir>
 *   2. env ORIMUSU_BROKER_DIR
 *   3. env ORIMUSU_BROKER_ROOT (kept for compatibility)
 *   4. relative candidates next to this recipes/ directory (for example a sibling
 *      orimusu-broker-0.6.0-rc1/ directory, or recipes/ placed inside the Broker tree)
 * If none contains bin/guard.mjs, a clear error asks for --broker-dir or ORIMUSU_BROKER_DIR.
 */
export function cliOption(name, argv = process.argv.slice(2)) {
  const i = argv.indexOf(name);
  if (i >= 0) return argv[i + 1] === undefined ? '' : argv[i + 1];
  const eq = argv.find((a) => a.startsWith(name + '='));
  return eq === undefined ? undefined : eq.slice(name.length + 1);
}

export function brokerRoot() {
  const explicit = cliOption('--broker-dir') || process.env.ORIMUSU_BROKER_DIR || process.env.ORIMUSU_BROKER_ROOT || '';
  const candidates = explicit ? [resolve(explicit)] : [
    resolve(RECIPES_DIR, '..', '..'),
    resolve(RECIPES_DIR, '..'),
    process.cwd(),
  ];
  const root = candidates.find((c) => existsSync(join(c, 'bin', 'guard.mjs'))) || candidates[0];
  const bin = join(root, 'bin', 'guard.mjs');
  if (!existsSync(bin)) {
    throw new Error('ORIMUSU Broker not found' + (explicit ? ' at ' + root : ' next to ' + RECIPES_DIR)
      + '. Pass --broker-dir <dir> or set ORIMUSU_BROKER_DIR to the extracted orimusu-broker-0.6.0-rc1 directory.');
  }
  const v = spawnSync(process.execPath, [bin, '--version'], { encoding: 'utf8' });
  const version = (v.stdout || '').trim();
  if (!/\d+\.\d+\.\d+/.test(version)) throw new Error('Expected ORIMUSU Broker version, got "' + version + '" from ' + bin);
  return { root, bin, version };
}

export function guard(bin, args, opts = {}) {
  const r = spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8', ...opts });
  return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '' };
}

export function freshDir(p) {
  rmSync(p, { recursive: true, force: true });
  mkdirSync(p, { recursive: true, mode: 0o700 });
  return p;
}

export const readJson = (p) => JSON.parse(readFileSync(p, 'utf8'));
export function writeJson(p, v, mode = 0o600) {
  writeFileSync(p, JSON.stringify(v, null, 2) + '\n', { mode });
  chmodSync(p, mode);
}

export function readJsonl(p) {
  if (!existsSync(p)) return [];
  return readFileSync(p, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

/**
 * Build a practice workspace with the refund-cap argument policy attached to a wrapped
 * stdio MCP server named "payments" (the practice upstream).
 * variant: "claude" | "cursor" decides the client config file name and shape.
 */
export function setupMcpWorkspace({ bin, workDir, variant, policyFile }) {
  const ws = join(workDir, 'guard-ws');
  const cfgDir = join(workDir, 'client');
  const ledgerDir = join(workDir, 'practice-ledger');
  rmSync(workDir, { recursive: true, force: true });
  mkdirSync(cfgDir, { recursive: true, mode: 0o700 });
  const log = [];
  let r = guard(bin, ['init', '--dir', ws]);
  log.push('$ guard init --dir <ws>\n' + r.stdout + r.stderr);
  if (r.status !== 0) throw new Error('guard init failed: ' + r.stderr);

  const upstream = join(RECIPES_DIR, 'lib', 'practice-payments-mcp.mjs');
  const entry = variant === 'cursor'
    ? { type: 'stdio', command: process.execPath, args: [upstream, '--ledger', ledgerDir] }
    : { command: process.execPath, args: [upstream, '--ledger', ledgerDir] };
  const clientCfg = join(cfgDir, variant === 'cursor' ? 'mcp.json' : 'claude_desktop_config.json');
  writeJson(clientCfg, { mcpServers: { payments: entry } }, 0o644);
  const before = readFileSync(clientCfg, 'utf8');

  r = guard(bin, ['mcp', 'wrap-config', '--config', clientCfg, '--dir', ws, '--arg-rules', policyFile]);
  log.push('$ guard mcp wrap-config --config <client config> --dir <ws> --arg-rules <policy>\n' + r.stdout + r.stderr);
  if (r.status !== 0) throw new Error('wrap-config failed: ' + r.stderr + r.stdout);

  // Classify the upstream tool. Argument rules decide per call; the tool-level class is the fallback.
  const gatePath = join(ws, 'mcp-gate', 'gate.json');
  const gate = readJson(gatePath);
  gate.classes['payments/stripe_refund'] = 'APPROVE';
  writeJson(gatePath, gate, 0o600);

  r = guard(bin, ['pin', 'mcp', '--dir', ws]);
  log.push('$ guard pin mcp --dir <ws>\n' + r.stdout + r.stderr);
  if (r.status !== 0) throw new Error('pin mcp failed: ' + r.stderr + r.stdout);
  return { ws, clientCfg, ledgerDir, before, wrapped: readFileSync(clientCfg, 'utf8'), log };
}

/** Minimal MCP stdio client (newline-delimited JSON-RPC 2.0). */
export class McpStdioClient {
  constructor(command, args, { clientName = 'recipe-verifier' } = {}) {
    this.child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    this.clientName = clientName;
    this.stderr = '';
    this.child.stderr.on('data', (d) => { this.stderr += d; });
    this.buf = '';
    this.waiters = new Map();
    this.nextId = 0;
    this.child.stdout.on('data', (d) => {
      this.buf += d;
      let i;
      while ((i = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, i);
        this.buf = this.buf.slice(i + 1);
        if (!line.trim()) continue;
        let m; try { m = JSON.parse(line); } catch { continue; }
        const w = this.waiters.get(m.id);
        if (w) { this.waiters.delete(m.id); w(m); }
      }
    });
  }
  request(method, params) {
    const id = ++this.nextId;
    return new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('MCP timeout on ' + method + ' stderr=' + this.stderr)), 20000);
      this.waiters.set(id, (m) => { clearTimeout(t); res(m); });
      this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }
  notify(method, params) { this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n'); }
  async initialize(protocolVersion = '2025-06-18') {
    const r = await this.request('initialize', { protocolVersion, capabilities: {}, clientInfo: { name: this.clientName, version: '1.0.0' } });
    this.notify('notifications/initialized', {});
    return r;
  }
  async close() {
    this.child.stdin.end();
    await new Promise((res) => { const t = setTimeout(() => { this.child.kill('SIGKILL'); res(); }, 3000); this.child.once('exit', () => { clearTimeout(t); res(); }); });
  }
}

export async function verifyHmacJournal(root, ws) {
  const mod = await import(pathToFileURL(join(root, 'src', 'mcp', 'gate-hmac-journal.mjs')).href);
  return mod.verifyGateHmacJournal(join(ws, 'mcp-gate', 'hmac-journal.jsonl'), join(ws, 'mcp-gate', 'journal.hmac.key'));
}

/** Tiny assertion collector. */
export function checker(lines) {
  const state = { pass: 0, fail: 0 };
  const check = (name, cond, detail = '') => {
    if (cond) { state.pass++; lines.push('PASS  ' + name + (detail ? '  -- ' + detail : '')); }
    else { state.fail++; lines.push('FAIL  ' + name + (detail ? '  -- ' + detail : '')); }
  };
  return { check, state };
}

export function gateMeta(resp) {
  return resp && resp.result && resp.result._meta && resp.result._meta['io.immune-guard/gate'];
}

/**
 * Evidence handling ([I-12]). By default verification writes nothing into the recipe folders:
 * runtime evidence goes to a private temporary directory that is removed again before exit.
 * Persistent evidence is written only when --write-evidence <dir> (or ORIMUSU_RECIPE_EVIDENCE_DIR)
 * is given; each recipe then writes into <dir>/<recipe-folder-name>/.
 */
export function writeEvidence(recipeDir, files) {
  const flag = cliOption('--write-evidence');
  if (flag !== undefined && (!flag || flag.startsWith('--'))) throw new Error('--write-evidence needs a directory');
  const requested = flag || process.env.ORIMUSU_RECIPE_EVIDENCE_DIR || '';
  const name = recipeDir.split(/[\\/]/).filter(Boolean).pop();
  if (requested) {
    const dest = join(resolve(requested), name);
    mkdirSync(dest, { recursive: true });
    for (const [f, c] of Object.entries(files)) writeFileSync(join(dest, f), c);
    return { persistent: true, dir: dest };
  }
  const tmp = makePrivateTempDir('orimusu-recipe-evidence-');
  try {
    for (const [f, c] of Object.entries(files)) writeFileSync(join(tmp, f), c);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  return { persistent: false, dir: null };
}
