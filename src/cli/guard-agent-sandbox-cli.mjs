// guard agent-sandbox: the opt-in bwrap sandbox for the agent of a strict workspace.
//   guard init --profile strict --agent-sandbox     opt in while creating the workspace
//   guard agent-sandbox enable|disable [--dir DIR]  opt an existing strict workspace in or out (as the workspace owner)
//   guard agent-sandbox run [--dir DIR] --work DIR [--ro PATH]... [--env NAME]... [--network] -- COMMAND [ARGS...]
// Opting in is recorded in guard.json and in agent-sandbox.json, which the agent user can read after the strict root steps.
import { spawnSync } from 'node:child_process';
import { chmodSync, closeSync, constants as C, existsSync, fsyncSync, lstatSync, openSync, readFileSync, realpathSync, renameSync, rmSync, writeSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { constants as osConstants } from 'node:os';
import { parseArgs } from 'node:util';
import { checkProfilePlatform } from '../platform.mjs';
import { DEFAULT_BWRAP_PATH, probeStrictSandbox, runAgentInStrictSandbox, buildStrictBwrapArgs } from '../security/strict-sandbox.mjs';

export const AGENT_SANDBOX_FILE = 'agent-sandbox.json';
const FORMAT = 'immune-guard-agent-sandbox-v1';
const USAGE = 'guard agent-sandbox enable|disable [--dir DIR], or guard agent-sandbox run [--dir DIR] --work DIR [--ro PATH]... [--env NAME]... [--network] -- COMMAND [ARGS...]';

function writeAtomic(f, text, mode) {
  const tmp = f + '.' + process.pid + '.tmp';
  const fd = openSync(tmp, C.O_WRONLY | C.O_CREAT | C.O_EXCL | C.O_NOFOLLOW, mode);
  try { writeSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
  chmodSync(tmp, mode);
  renameSync(tmp, f);
}

export function writeAgentSandboxMarker(d, w) {
  const m = { format: FORMAT, workspace: realpathSync(d), broker_user: w.broker_user, ...(w.agent_user ? { agent_user: w.agent_user } : {}), protected: [w.owner_key].filter((p) => typeof p === 'string' && isAbsolute(p)) };
  writeAtomic(join(d, AGENT_SANDBOX_FILE), JSON.stringify(m, null, 2) + '\n', 0o444);
}

const uidOf = (n) => {
  if (typeof n !== 'string' || !/^[a-z_][a-z0-9_-]{0,31}$/.test(n)) return null;
  const r = spawnSync('/usr/bin/id', ['-u', '--', n], { encoding: 'utf8' });
  const t = r.status === 0 ? String(r.stdout).trim() : '';
  return /^[0-9]+$/.test(t) ? Number(t) : null;
};

/** The opt-in record of a workspace: {on:false}, {on:true, marker} or {error}. Must belong to the workspace owner. */
export function readAgentSandboxMarker(d, lstat = lstatSync) {
  const f = join(d, AGENT_SANDBOX_FILE);
  let s;
  try { s = lstat(f); } catch (e) { return e && e.code === 'ENOENT' ? { on: false } : { error: f + ' cannot be inspected' }; }
  if (!s.isFile() || s.isSymbolicLink()) return { error: f + ' is a link or not a regular file' };
  let ds; try { ds = lstat(d); } catch { return { error: d + ' cannot be inspected' }; }
  if ((s.uid !== ds.uid && s.uid !== 0) || (s.mode & 0o022)) return { error: f + ' must belong to the workspace owner and not be writable by group or others' };
  let m; try { m = JSON.parse(readFileSync(f, 'utf8')); } catch { return { error: f + ' is not readable' }; }
  const user = (n) => typeof n === 'string' && /^[a-z_][a-z0-9_-]{0,31}$/.test(n);
  if (!m || m.format !== FORMAT || !user(m.broker_user) || (m.agent_user !== undefined && !user(m.agent_user)) || !Array.isArray(m.protected) || !m.protected.every((p) => typeof p === 'string' && isAbsolute(p))) return { error: f + ' is malformed' };
  let real = null; try { real = realpathSync(d); } catch {}
  if (m.workspace !== real) return { error: f + ' was made for another workspace' };
  if (uidOf(m.broker_user) === s.uid && s.uid !== 0) return { error: f + ' belongs to the Broker user' };
  return { on: true, marker: m };
}

/** One doctor row for a strict workspace. */
export function agentSandboxRow(d, w, lstat = lstatSync) {
  const want = w.agent_sandbox === true;
  const r = readAgentSandboxMarker(d, lstat);
  if (r.error) return ['FAIL', r.error, 'as the workspace owner: guard agent-sandbox disable --dir ' + d + ' && guard agent-sandbox enable --dir ' + d];
  if (!want && !r.on) return ['INFO', 'off (optional): the agent is not confined by guard; the strict layout relies on separate OS users', ''];
  if (want !== !!r.on) return ['FAIL', 'guard.json and ' + AGENT_SANDBOX_FILE + ' disagree', 'as the workspace owner: guard agent-sandbox disable --dir ' + d + ' && guard agent-sandbox enable --dir ' + d];
  const p = probeStrictSandbox();
  if (!p.ok) return ['FAIL', 'on, but the sandbox cannot start here: ' + p.reason, 'install bubblewrap at ' + DEFAULT_BWRAP_PATH + ' and allow unprivileged user namespaces, or guard agent-sandbox disable --dir ' + d];
  return ['PASS', 'on: guard agent-sandbox run starts the agent inside ' + p.version + ' (only processes started that way are confined)', ''];
}

function setOn(on, d, { fail, say, readWorkspace }) {
  const w = readWorkspace(d);
  if (w.profile !== 'strict') fail('GUARD_SANDBOX_STRICT_ONLY', 'the agent sandbox is an option of the strict profile: guard init --profile strict --broker-user NAME --agent-sandbox');
  const st = lstatSync(d);
  if (!st.isDirectory() || st.uid !== process.getuid()) fail('GUARD_SANDBOX_OWNER_ONLY', 'run this as the owner of ' + d);
  const g = join(d, 'guard.json');
  const gs = lstatSync(g);
  if (!gs.isFile() || gs.isSymbolicLink()) fail('GUARD_WORKSPACE_BAD', g + ' is not a regular file');
  const marker = join(d, AGENT_SANDBOX_FILE);
  if (on) {
    const p = probeStrictSandbox();
    if (!p.ok) fail(p.code, p.reason + '; install bubblewrap at ' + DEFAULT_BWRAP_PATH + ' and allow unprivileged user namespaces');
    writeAtomic(g, JSON.stringify({ ...w, agent_sandbox: true }, null, 2) + '\n', gs.mode & 0o777);
    writeAgentSandboxMarker(d, w);
    say('agent sandbox on for ' + d + '. Start the agent with: guard agent-sandbox run --dir ' + d + ' --work <agent folder> -- <command>');
  } else {
    const { agent_sandbox, ...rest } = w;
    rmSync(marker, { force: true });
    writeAtomic(g, JSON.stringify(rest, null, 2) + '\n', gs.mode & 0o777);
    say('agent sandbox off for ' + d);
  }
  return 0;
}

async function run(v, cmd, { fail, wsDir, paths }) {
  if (v['mcp-server'] !== undefined) fail('GUARD_SANDBOX_MCP_UNSUPPORTED', '--mcp-server is not supported: the MCP gate would run as the user starting the sandbox, who cannot read the kill switch in the Broker user\'s broker/ folder, so every call would be refused with KILL_SWITCH_STATE_CORRUPT. Leave it out and use the Broker socket named by GUARD_BROKER_SOCKET inside the sandbox');
  if (!v.work || !cmd.length) fail('GUARD_USAGE', USAGE);
  const d = wsDir(v);
  const r = readAgentSandboxMarker(d);
  if (r.error) fail('GUARD_SANDBOX_MARKER_BAD', r.error + '; as the workspace owner run guard agent-sandbox disable and enable again');
  if (!r.on) fail('GUARD_SANDBOX_OFF', 'the agent sandbox is not turned on for ' + d + '; the workspace owner turns it on with guard agent-sandbox enable --dir ' + d);
  const m = r.marker;
  const me = process.getuid();
  if (me === 0 || me === uidOf(m.broker_user)) fail('GUARD_SANDBOX_USER', 'start the agent as the agent user, not as root or the Broker user');
  if (m.agent_user && uidOf(m.agent_user) !== me) process.stderr.write('GUARD_WARNING: the agent sandbox was started by uid ' + me + ', not by the declared agent user ' + m.agent_user + '\n');
  const P = paths(m.workspace);
  let ss = null; try { ss = lstatSync(P.sock); } catch {}
  if (!ss || !ss.isSocket()) fail('GUARD_SANDBOX_NO_BROKER', P.sock + ' is missing; start the Broker for this workspace first');
  let work; try { work = realpathSync(resolve(v.work)); } catch { fail('GUARD_SANDBOX_WORK_BAD', v.work + ' does not exist'); }
  const ws = lstatSync(work);
  if (!ws.isDirectory() || ws.uid !== me) fail('GUARD_SANDBOX_WORK_BAD', '--work must be a folder owned by the user who starts the agent');
  const prot = [m.workspace, ...m.protected, '/etc/immune-guard'];
  const ro = (v.ro || []).map((p) => resolve(p));
  for (const p of ro) if (!existsSync(p)) fail('GUARD_SANDBOX_RO_MISSING', p + ' does not exist');
  const env = {};
  for (const k of v.env || []) {
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(k) || k.startsWith('GUARD_')) fail('GUARD_USAGE', '--env takes the name of an existing variable (GUARD_ names are set by guard)');
    if (process.env[k] === undefined) fail('GUARD_USAGE', '--env ' + k + ' is not set here');
    env[k] = process.env[k];
  }
  const opts = { agentWorkDir: work, socketDir: P.run, socketName: 'broker.sock', brokerStateDir: P.broker, protectedPaths: prot, extraRoBinds: ro,
    allowNetwork: !!v.network, command: cmd[0], args: cmd.slice(1) };
  const pre = buildStrictBwrapArgs({ ...opts, env });
  if (!pre.ok) fail(pre.code, pre.reason + ' (the work folder and --ro paths must lie outside the workspace and the owner key)');

  if (v.network) process.stderr.write('GUARD_WARNING: --network shares the host network, including services on this host\'s loopback\n');
  env.GUARD_BROKER_SOCKET = '/run/broker/broker.sock';
  const res = await runAgentInStrictSandbox({ ...opts, env });
  if (!res.ok) fail(res.code, res.reason);
  return res.signal ? 128 + (osConstants.signals[res.signal] || 0) : res.code;
}

export async function agentSandboxCmd(rest, deps) {
  const { fail } = deps;
  const pp = checkProfilePlatform('strict');
  if (!pp.ok) fail(pp.code, pp.next);
  const sub = rest[0];
  if (!['enable', 'disable', 'run'].includes(sub)) fail('GUARD_USAGE', USAGE);
  const opts = { enable: { dir: { type: 'string' } }, disable: { dir: { type: 'string' } },
    run: { dir: { type: 'string' }, work: { type: 'string' }, 'mcp-server': { type: 'string' }, ro: { type: 'string', multiple: true }, env: { type: 'string', multiple: true }, network: { type: 'boolean' } } }[sub];
  const args = rest.slice(1);
  const cut = args.indexOf('--');
  if (sub === 'run' && cut < 0) fail('GUARD_USAGE', USAGE);
  if (sub !== 'run' && cut >= 0) fail('GUARD_USAGE', USAGE);
  let v;
  try { v = parseArgs({ args: cut < 0 ? args : args.slice(0, cut), options: opts, allowPositionals: false }).values; }
  catch (e) { fail('GUARD_USAGE', String(e.message).split('\n')[0] + '; ' + USAGE); }
  if (sub === 'run') return run(v, args.slice(cut + 1), deps);
  return setOn(sub === 'enable', deps.wsDir(v), deps);
}
