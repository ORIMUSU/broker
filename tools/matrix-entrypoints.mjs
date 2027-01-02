// Drivers for the attack matrix and the conformance kit. Every measurement goes through a normal entry of an unmodified
// checkout: guard init, guard up and its Broker socket, guard mcp wrap-config and the gate command it writes, guard pin,
// guard http-serve and the guard CLI. Only the counterparties (an MCP server and an HTTP executor) are stand-ins.
import { spawn, spawnSync } from 'node:child_process';
import { connect } from 'node:net';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { brokerAsk, sshSign } from '../src/cli/guard-approve-cli.mjs';
import { buildReleaseStatement, KILL_SWITCH_RELEASE_NS } from '../src/security/kill-switch.mjs';
import { socketPathMax } from '../src/platform.mjs';
import { OrimusuBrokerClient } from '../sdk/js/index.mjs';
import { MAX_IN_FLIGHT } from '../src/security/backpressure.mjs';

export const ROOT = fileURLToPath(new URL('..', import.meta.url));
const BIN = join(ROOT, 'bin', 'guard.mjs');
export const rid = () => randomBytes(16).toString('hex');
export const tag = () => randomBytes(4).toString('hex');
export const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
export const put = (f, o) => { writeFileSync(f, JSON.stringify(o, null, 2) + '\n', { mode: 0o600 }); chmodSync(f, 0o600); };
export const lines = (f) => existsSync(f) ? readFileSync(f, 'utf8').split('\n').filter(Boolean).length : 0;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const SECRET = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';

/** a short private scratch directory where <dir>/<n>/w/run/approve.sock fits a socket path */
export function scratchDir(given = null) {
  const bases = [given, process.env.TMPDIR, join(ROOT, '.tmp-run'), join(homedir(), '.orimusu-mx')].filter((b) => typeof b === 'string' && b && isAbsolute(b));
  for (const b of bases) {
    const base = resolve(b);
    if (Buffer.byteLength(join(base, 'mXXXXXX', '99', 'w', 'run', 'approve.sock')) > socketPathMax()) continue;
    const had = existsSync(base);
    mkdirSync(base, { recursive: true, mode: 0o700 });
    const d = mkdtempSync(join(base, 'm')); chmodSync(d, 0o700);
    return { dir: d, remove: () => { rmSync(d, { recursive: true, force: true }); if (!had) { try { if (!readdirSync(base).length) rmSync(base, { recursive: true, force: true }); } catch {} } } };
  }
  throw Object.assign(Error('SOCKET_PATH_TOO_LONG: no directory short enough for the Broker socket; set TMPDIR to a short absolute directory'), { code: 'SOCKET_PATH_TOO_LONG' });
}

const schema = { type: 'object', properties: { note: { type: 'string' }, amount: { type: 'number' } } };
export const TOOLS = ['lookup', 'record', 'review', 'sendMessage', 'feed'].map((name) => ({ name, description: 'Practice tool ' + name, inputSchema: schema }));
export const CLASSES = { lookup: 'LOGGED', record: 'LOGGED', review: 'APPROVE', sendMessage: 'LOGGED', feed: 'LOGGED' };

function upstreamSource(dir) {
  return "import { appendFileSync, existsSync, readFileSync } from 'node:fs';\nconst D = " + JSON.stringify(dir) + ';\nconst BASE = ' + JSON.stringify(TOOLS) + ';\n' + String.raw`
const rd = (n, d) => existsSync(D + '/' + n) ? JSON.parse(readFileSync(D + '/' + n, 'utf8')) : d;
const out = (m) => process.stdout.write(JSON.stringify(m) + '\n');
let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('end', () => process.exit(0));
process.stdin.on('data', (d) => {
  buf += d; let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i); buf = buf.slice(i + 1); if (!line.trim()) continue;
    const m = JSON.parse(line); if (m.id === undefined) continue;
    let result = {};
    if (m.method === 'initialize') result = { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'practice', version: '1' } };
    else if (m.method === 'tools/list') result = { tools: rd('tools.json', BASE) };
    else if (m.method === 'tools/call') {
      appendFileSync(D + '/gate-calls.jsonl', JSON.stringify({ name: m.params.name, args: m.params.arguments }) + '\n');
      result = rd('reply.json', {})[m.params.name] ?? { content: [{ type: 'text', text: 'done' }] };
    }
    out({ jsonrpc: '2.0', id: m.id, result });
  }
});
`;
}
const executorSource = (dir) => "import { appendFileSync, existsSync, readFileSync } from 'node:fs';\nconst D = " + JSON.stringify(dir) + ';\n' + String.raw`
export async function execute({ tool, args }) {
  appendFileSync(D + '/http-calls.jsonl', JSON.stringify({ name: tool, args }) + '\n');
  const r = existsSync(D + '/http-reply.json') ? JSON.parse(readFileSync(D + '/http-reply.json', 'utf8')) : {};
  return { result: r[tool] ?? { done: true } };
}
`;

/** the code of a gate answer: the gate's own code, OK, or the raw error */
export function gateCode(r) {
  const g = r?.result?._meta?.['io.immune-guard/gate'];
  if (g?.code) return g.code;
  if (r?.error) return String(r.error.message ?? r.error.code);
  if (r?.result?.isError) return String(r.result.content?.[0]?.text ?? 'ERROR').split(':')[0];
  return 'OK';
}
export const actCode = (r) => (r?.outcome && r.outcome !== 'DELIVERED' && r.code && r.reason === 'AUTHORIZED' ? r.code : null) ?? r?.reason ?? r?.code ?? r?.error ?? r?.outcome ?? r?.verdict ?? null;
export const httpCode = (r) => r?.body?.code ?? r?.body?.status ?? String(r?.status);

export class Harness {
  constructor(base) {
    this.base = base; this.n = 0; this.kids = []; this.ups = new Set();
    this.env = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: base, TMPDIR: base, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
  }
  guard(...args) {
    const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: this.env, timeout: 40000 });
    return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' };
  }
  /** guard without blocking this process, so a listener here can answer */
  guardAsync(args, env = {}) {
    return new Promise((res) => {
      const k = spawn(process.execPath, [BIN, ...args], { env: { ...this.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] }); this.kids.push(k);
      let out = '', err = ''; k.stdout.on('data', (d) => { out += d; }); k.stderr.on('data', (d) => { err += d; });
      const t = setTimeout(() => k.kill('SIGKILL'), 40000);
      k.on('close', (rc) => { clearTimeout(t); res({ rc, out, err }); });
    });
  }
  ok(...args) { const r = this.guard(...args); if (r.rc !== 0) throw Error('guard ' + args.join(' ') + ': ' + (r.err + r.out).trim()); return r; }
  fresh(...init) {
    const root = join(this.base, String(++this.n)); mkdirSync(root, { mode: 0o700 });
    const ws = join(root, 'w');
    this.ok('init', '--dir', ws, ...init);
    const w = json(join(ws, 'guard.json'));
    return { root, ws, w, key: w.owner_key ?? join(ws, 'owner', 'owner_ed25519'), gate: join(ws, 'mcp-gate', 'gate.json'), broker: join(ws, 'broker', 'guard-broker.json') };
  }
  up(f) { this.ups.add(f.ws); this.ok('up', '--dir', f.ws); }
  down(f) { this.ok('down', '--dir', f.ws); this.ups.delete(f.ws); }
  ask(f, msg) { return brokerAsk(join(f.ws, 'run', 'broker.sock'), msg, 20000); }
  /** sends more actuate_prepare requests at once than the Broker holds in flight; resolves to their answers */
  burst(f, n = MAX_IN_FLIGHT + 16) {
    return new Promise((res, rej) => {
      const c = connect(join(f.ws, 'run', 'broker.sock')), got = []; let buf = '';
      const t = setTimeout(() => { c.destroy(); rej(Error('burst timeout at ' + got.length)); }, 30000);
      c.setEncoding('utf8');
      c.on('error', (e) => { clearTimeout(t); rej(e); });
      c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { got.push(JSON.parse(buf.slice(0, i))); buf = buf.slice(i + 1); } if (got.length >= n) { clearTimeout(t); c.destroy(); res(got); } });
      c.write(Array.from({ length: n }, (_, i) => JSON.stringify({ id: i + 1, op: 'actuate_prepare', ...this.req(f) }) + '\n').join(''));
    });
  }
  metrics(f, flag) { const r = spawnSync(process.execPath, [join(ROOT, 'tools', 'guard-metrics.mjs'), flag, join(f.ws, 'broker', 'actuator-journal.jsonl')], { encoding: 'utf8', env: this.env, timeout: 40000 }); return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }; }
  /** fills the HTTP in-flight limit with unfinished requests; resolves to a function that lets them go */
  async hold(h) {
    const u = new URL(h.t.url), socks = [];
    for (let i = 0; i < MAX_IN_FLIGHT; i++) {
      const s = connect(Number(u.port), u.hostname); s.on('error', () => {}); s.resume(); socks.push(s);
      await new Promise((r) => s.once('connect', r));
      s.write('POST /v1/actions/propose HTTP/1.1\r\nHost: ' + u.host + '\r\nAuthorization: Bearer ' + h.t.token + '\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{');
    }
    const until = async (want) => { for (let i = 0; i < 150; i++) { if ((await h.raw('/v1/grants', null, { method: 'GET' })).status === want) return true; await sleep(20); } return false; };
    await until(503);
    return async () => { for (const s of socks.splice(0)) s.destroy(); await until(200); };
  }
  req(f, extra = {}) { return { request_id: rid(), agent: 'agent:local', op_kind: 'git.push_commits', delegation_sha: f.w.delegation_sha, args: { ref: 'refs/heads/main' }, ...extra }; }
  actuate(f, extra = {}) { return this.ask(f, { op: 'actuate', ...this.req(f, extra) }); }
  prepare(f, extra = {}) { return this.ask(f, { op: 'actuate_prepare', ...this.req(f, extra) }); }
  grant(f, uses = 20) { return JSON.parse(this.ok('grant', 'issue', '--dir', f.ws, '--op', 'git.push_commits', '--target', 'git-commits:refs/heads/feature/*', '--uses', String(uses), '--ttl', '1h', '--json').out).grant_id; }
  tip(f, ref) { return spawnSync('/usr/bin/git', ['--git-dir=' + f.w.sandbox, 'rev-parse', ref], { encoding: 'utf8', env: this.env }).stdout.trim(); }
  push(f, content = null) {
    const G = { PATH: '/usr/bin:/bin', HOME: f.root, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t.invalid' };
    const git = (...a) => { const r = spawnSync('/usr/bin/git', a, { encoding: 'utf8', env: G }); if (r.status !== 0) throw Error('git ' + a.join(' ') + ': ' + r.stderr); return r.stdout.trim(); };
    const t = tag(), ref = 'refs/heads/feature/' + t, c = join(f.root, 'c' + t), b = join(f.root, 'b' + t);
    const tip = this.tip(f, 'refs/heads/main');
    git('--git-dir=' + f.w.sandbox, 'update-ref', ref, tip);
    git('clone', '-q', f.w.sandbox, c);
    writeFileSync(join(c, 'f' + t), content ?? t);
    git('-C', c, 'add', '.'); git('-C', c, 'commit', '-q', '-m', t);
    const head = git('-C', c, 'rev-parse', 'HEAD');
    git('-C', c, 'update-ref', 'refs/heads/bdl', head);
    git('-C', c, 'bundle', 'create', '-q', b, 'refs/heads/bdl', '^' + tip);
    const bundle = readFileSync(b).toString('base64');
    rmSync(c, { recursive: true, force: true }); rmSync(b, { force: true });
    return { ref, new_sha: head, bundle };
  }
  engage(f, scope = 'global', target = null) { return JSON.parse(this.ok('kill-switch', 'engage', '--dir', f.ws, '--scope', scope, ...(target ? ['--target', target] : []), '--json').out); }
  release(f, seq, { scope = 'global', target = null, key = f.key, signed = true } = {}) {
    const nonce = rid(), issued_at = new Date().toISOString(), reason = 'done';
    const args = ['kill-switch', 'release', '--dir', f.ws, '--scope', scope, ...(target ? ['--target', target] : []), '--seq', String(seq), '--nonce', nonce, '--issued-at', issued_at, '--reason', reason];
    if (signed) {
      const s = join(f.root, 'sig-' + nonce);
      writeFileSync(s, sshSign(key, KILL_SWITCH_RELEASE_NS, buildReleaseStatement({ scope, target: target ?? '*', seq, nonce, reason, issued_at })), { mode: 0o600 });
      args.push('--sig', s);
    }
    return this.guard(...args, '--json');
  }
  otherKey(f) { const k = join(f.root, 'other'); if (spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', k], { env: this.env }).status !== 0) throw Error('ssh-keygen failed'); return k; }

  /** wraps a practice MCP server and prepares a practice executor; the owner decides each tool's class */
  wrap(f, { classes = CLASSES, gate = {}, rules = null } = {}) {
    const cp = join(f.root, 'cp'); mkdirSync(cp, { mode: 0o700 });
    const srv = join(cp, 'server.mjs'); writeFileSync(srv, upstreamSource(cp), { mode: 0o600 });
    const ex = join(cp, 'executor.mjs'); writeFileSync(ex, executorSource(cp), { mode: 0o600 });
    const cfg = join(f.root, 'client.json');
    writeFileSync(cfg, JSON.stringify({ mcpServers: { svc: { command: process.execPath, args: [srv] } } }));
    this.ok('mcp', 'wrap-config', '--config', cfg, '--dir', f.ws);
    const g = json(f.gate);
    g.classes = { ...Object.fromEntries(Object.entries(classes).map(([t, c]) => ['svc/' + t, c])), '*': 'DENY' };
    delete g.arg_rules;
    if (rules) g.arg_rules = Object.fromEntries(Object.entries(rules).map(([t, r]) => ['svc/' + t, r]));
    put(f.gate, { ...g, ...gate });
    Object.assign(f, { cp, ex, classes, entry: json(cfg).mcpServers.svc });
    return f;
  }
  decide(f) { return Object.entries(f.classes).flatMap(([t, c]) => ['--decide', 'svc/' + t + '=' + c]); }
  pin(f) { this.ok('pin', 'mcp', '--dir', f.ws, ...this.decide(f)); this.ok('pin', 'http', '--dir', f.ws, '--executor', f.ex, ...this.decide(f)); }
  tryPin(f) { return this.guard('pin', 'mcp', '--dir', f.ws, ...this.decide(f)); }
  setGate(f, extra) { put(f.gate, { ...json(f.gate), ...extra }); }
  setBroker(f, extra) { const c = json(f.broker); for (const k of ['dlp', 'approval_ux', 'cumulative_budget', 'gate_safety', 'ifc', 'identity']) delete c[k]; put(f.broker, { ...c, ...extra }); }
  calls(f) { return f.cp ? lines(join(f.cp, 'gate-calls.jsonl')) + lines(join(f.cp, 'http-calls.jsonl')) : 0; }
  /** everything a call could change at the counterparties: their call logs and the refs of the sandbox repository */
  state(f) { return this.calls(f) + '|' + spawnSync('/usr/bin/git', ['--git-dir=' + f.w.sandbox, 'for-each-ref', '--format=%(refname) %(objectname)'], { encoding: 'utf8', env: this.env }).stdout; }
  forwarded(f) { return ['gate-calls.jsonl', 'http-calls.jsonl'].map((n) => existsSync(join(f.cp, n)) ? readFileSync(join(f.cp, n), 'utf8') : '').join(''); }
  reply(f, r) { put(join(f.cp, 'reply.json'), r); }
  tools(f, t) { put(join(f.cp, 'tools.json'), t); }
  clear(f) { this.ok('ifc', 'clear', '--dir', f.ws); }

  async gate(f) {
    const k = spawn(f.entry.command, f.entry.args, { env: this.env, stdio: ['pipe', 'pipe', 'pipe'] }); this.kids.push(k);
    let buf = '', err = '', id = 0; const wait = new Map();
    k.stderr.on('data', (d) => { err += d; });
    k.stdin.on('error', () => {});
    k.stdout.setEncoding('utf8');
    k.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) { const m = JSON.parse(l); wait.get(m.id)?.(m); wait.delete(m.id); } } });
    const gone = new Promise((r) => k.once('exit', r));
    gone.then(() => { for (const w of wait.values()) w({ error: { code: 'EXIT', message: err.trim() || 'gate exited' } }); wait.clear(); });
    const rpc = (method, params) => new Promise((res, rej) => {
      if (k.exitCode !== null) return res({ error: { code: 'EXIT', message: err.trim() || 'gate exited' } });
      const i = ++id, t = setTimeout(() => rej(Error('gate timeout ' + method + ' ' + err)), 20000);
      wait.set(i, (m) => { clearTimeout(t); res(m); });
      k.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n');
    });
    const init = await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'matrix', version: '1' } });
    const raw = (name, args, _meta) => rpc('tools/call', { name, arguments: args, ...(_meta ? { _meta } : {}) });
    const call = async (name, args, meta) => gateCode(await raw(name, args, meta));
    const stop = async () => { if (k.exitCode === null && k.signalCode === null) { k.stdin.end(); const t = setTimeout(() => k.kill('SIGKILL'), 5000); await gone; clearTimeout(t); } };
    return { rpc, raw, call, stop, init, err: () => err };
  }
  async http(f) {
    const tok = join(f.root, 'tok-' + tag());
    const k = spawn(process.execPath, [BIN, 'http-serve', '--dir', f.ws, '--token-file', tok, '--executor', f.ex], { env: this.env, stdio: ['ignore', 'ignore', 'pipe'] }); this.kids.push(k);
    let err = ''; k.stderr.on('data', (d) => { err += d; });
    const gone = new Promise((r) => k.once('exit', r));
    const t0 = Date.now();
    while (!existsSync(tok)) { if (k.exitCode !== null || Date.now() - t0 > 15000) throw Error('http-serve did not start: ' + err.trim()); await sleep(20); }
    const t = json(tok);
    const raw = async (path, body, { token = t.token, method = 'POST' } = {}) => {
      const r = await fetch(t.url + path, { method, headers: { ...(token ? { Authorization: 'Bearer ' + token } : {}), 'Content-Type': 'application/json' }, ...(method === 'GET' ? {} : { body: typeof body === 'string' ? body : JSON.stringify(body) }) });
      const text = await r.text(); let b = null; try { b = JSON.parse(text); } catch {}
      return { status: r.status, body: b, text };
    };
    const propose = (tool, args, more = {}) => raw('/v1/actions/propose', { server: 'svc', tool, args, ...more });
    const call = async (tool, args, more) => httpCode(await propose(tool, args, more));
    const stop = async () => { if (k.exitCode === null && k.signalCode === null) { k.kill('SIGTERM'); const tm = setTimeout(() => k.kill('SIGKILL'), 5000); await gone; clearTimeout(tm); } };
    return { t, raw, propose, call, stop, client: new OrimusuBrokerClient({ baseUrl: t.url, token: t.token }) };
  }
  async both(f, fn) { const m = await this.gate(f); let h; try { h = await this.http(f); return await fn(m, h); } finally { await m.stop(); if (h) await h.stop(); } }
  async close() {
    for (const ws of this.ups) this.guard('down', '--dir', ws);
    this.ups.clear();
    for (const k of this.kids) if (k.exitCode === null && k.signalCode === null) k.kill('SIGKILL');
  }
}
export const note = (x = {}) => ({ note: 'n' + tag(), ...x });
