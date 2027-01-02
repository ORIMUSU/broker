// A shared Unix-socket channel for the HTTP surface, and the credentials handed to its executor.
// --channel-dir DIR writes DIR/http.sock (0660) and DIR/http-token.json (0640) for the group of DIR.
// The HTTP surface itself stays on 127.0.0.1; the socket forwards to that port.
import { existsSync, chmodSync, chownSync, closeSync, constants as C, fchownSync, fchmodSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { socketPathMax } from '../platform.mjs';

const fail = (code, detail) => Object.assign(new Error(code + ': ' + detail), { code, detail });
const st = (p) => { try { return lstatSync(p); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } };
export const CHANNEL_SOCKET = 'http.sock', CHANNEL_TOKEN = 'http-token.json';

/** joins two sockets until either ends */
function pipe(a, b, live) {
  live.add(a); live.add(b);
  const drop = () => { live.delete(a); live.delete(b); a.destroy(); b.destroy(); };
  a.pipe(b); b.pipe(a);
  a.on('error', drop); b.on('error', drop);
  a.on('close', () => { live.delete(a); b.end(); });
  b.on('close', () => { live.delete(b); a.end(); });
}
function forward(target) {
  const live = new Set();
  const server = createServer((c) => pipe(c, connect(target), live));
  return {
    listen: (where) => new Promise((ok, no) => { server.once('error', no); server.listen(where, () => { server.off('error', no); ok(); }); }),
    close: () => new Promise((ok) => { for (const s of live) s.destroy(); server.close(() => ok()); }),
  };
}
const busy = (path) => new Promise((r) => { const s = connect(path); s.on('connect', () => { s.destroy(); r(true); }); s.on('error', () => r(false)); });

/** checks the shared directory before the server starts */
export function checkChannelDir(dir) {
  const d = resolve(dir);
  let s; try { s = st(d); } catch { s = null; }
  if (!s || !s.isDirectory() || s.isSymbolicLink()) throw fail('HTTP_CHANNEL_BAD', d + ' must be an existing directory');
  if (s.uid !== process.getuid()) throw fail('HTTP_CHANNEL_BAD', d + ' must belong to this user');
  if ((s.mode & 0o027) || (s.mode & 0o050) !== 0o050) throw fail('HTTP_CHANNEL_BAD', d + ' must be readable and passable by its group only (mode 0750 or 2750)');
  if (Buffer.byteLength(join(d, CHANNEL_SOCKET)) > socketPathMax()) throw fail('HTTP_CHANNEL_BAD', join(d, CHANNEL_SOCKET) + ' is too long for a socket');
  return { dir: d, gid: s.gid, socket: join(d, CHANNEL_SOCKET), token: join(d, CHANNEL_TOKEN) };
}

export async function openChannel(ch, info) {
  const old = st(ch.socket);
  if (old) {
    if (!old.isSocket()) throw fail('HTTP_CHANNEL_BAD', ch.socket + ' is not a socket');
    if (await busy(ch.socket)) throw fail('HTTP_CHANNEL_BUSY', ch.socket + ' is in use');
    unlinkSync(ch.socket);
  }
  const ot = st(ch.token);
  if (ot && !ot.isFile()) throw fail('HTTP_CHANNEL_BAD', ch.token + ' is not a regular file');
  const fw = forward({ host: '127.0.0.1', port: info.port });
  await fw.listen({ path: ch.socket });
  try {
    chownSync(ch.socket, process.getuid(), ch.gid);
    chmodSync(ch.socket, 0o660);
    const tmp = ch.token + '.tmp.' + randomBytes(6).toString('hex');
    const fd = openSync(tmp, C.O_WRONLY | C.O_CREAT | C.O_EXCL | C.O_NOFOLLOW, 0o600);
    try {
      writeFileSync(fd, JSON.stringify({ ...info, socket: ch.socket }, null, 2) + '\n', 'utf8');
      fchownSync(fd, process.getuid(), ch.gid);
      fchmodSync(fd, 0o640);
      closeSync(fd);
      renameSync(tmp, ch.token);
    } catch (e) { try { closeSync(fd); } catch {} try { unlinkSync(tmp); } catch {} throw e; }
  } catch (e) { await fw.close(); try { unlinkSync(ch.socket); } catch {} throw e?.code?.startsWith?.('HTTP_') ? e : fail('HTTP_CHANNEL_BAD', 'cannot share ' + ch.dir + ' with its group (' + (e.code || 'error') + ')'); }
  return { async close() { try { unlinkSync(ch.token); } catch {} await fw.close(); try { unlinkSync(ch.socket); } catch {} } };
}

/** the client side: 127.0.0.1:<port> in this network namespace forwards to the channel's socket */
export async function openRelay(dir) {
  const d = resolve(dir), token = join(d, CHANNEL_TOKEN), socket = join(d, CHANNEL_SOCKET);
  let t;
  try {
    const s = lstatSync(token);
    if (!s.isFile()) throw 0;
    t = JSON.parse(readFileSync(token, 'utf8'));
  } catch { throw fail('HTTP_RELAY_NO_CHANNEL', 'cannot read ' + token); }
  if (!Number.isInteger(t?.port) || t.port < 1 || t.port > 65535) throw fail('HTTP_RELAY_NO_CHANNEL', token + ' names no port');
  if (!lstatSync(socket, { throwIfNoEntry: false })?.isSocket()) throw fail('HTTP_RELAY_NO_CHANNEL', socket + ' is missing');
  const fw = forward({ path: socket });
  try { await fw.listen({ host: '127.0.0.1', port: t.port }); }
  catch (e) { throw fail('HTTP_RELAY_BIND', 'cannot listen on 127.0.0.1:' + t.port + ' (' + (e.code || 'error') + '); on the server\'s own network the port is already reachable'); }
  return { url: 'http://127.0.0.1:' + t.port, token, close: fw.close };
}

const NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/;
/** reads every file of a credentials directory: {values (frozen), redactions} */
export function readCredentials(dir) {
  const d = resolve(dir);
  const bad = (m) => fail('HTTP_CREDENTIALS_BAD', m);
  const me = process.getuid();
  const okMode = (s) => s.uid === me && !(s.mode & 0o077);
  let s; try { s = st(d); } catch { s = null; }
  if (!s || !s.isDirectory() || s.isSymbolicLink()) throw bad(d + ' must be an existing directory');
  if (!okMode(s)) throw bad(d + ' must belong to this user with no group or other access');
  const values = Object.create(null), red = new Set();
  let names; try { names = readdirSync(d); } catch { throw bad('cannot list ' + d); }
  if (!names.length || names.length > 64) throw bad(d + ' must hold 1 to 64 credential files');
  const leaves = (x) => {
    if (typeof x === 'string') { if (x.length >= 8) red.add(x); }
    else if (x && typeof x === 'object') for (const v of Object.values(x)) leaves(v);
  };
  for (const n of names.sort()) {
    if (!NAME.test(n)) throw bad('invalid credential file name in ' + d);
    let fd;
    try { fd = openSync(join(d, n), C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK); } catch { throw bad('cannot open credential ' + n); }
    try {
      const f = fstatSync(fd);
      if (!f.isFile() || f.nlink !== 1 || !okMode(f) || (f.mode & 0o111)) throw bad('credential ' + n + ' must be a private regular file of this user (0400 or 0600)');
      if (!f.size || f.size > 65536) throw bad('credential ' + n + ' must hold 1 to 65536 bytes');
      const v = readFileSync(fd, 'utf8').replace(/\r?\n$/, '');
      if (v.length < 8) throw bad('credential ' + n + ' is shorter than 8 characters');
      values[n] = v; red.add(v);
      try { leaves(JSON.parse(v)); } catch {}
    } finally { closeSync(fd); }
  }
  return { dir: d, values: Object.freeze(values), redactions: [...red].sort((a, b) => b.length - a.length) };
}

/**
 * Create a Unix-domain socket bridge that forwards streams to a loopback Broker HTTP port.
 * Allows a --unshare-net sandboxed agent to communicate ONLY through a mounted Unix socket.
 */
export function createUnixSocketHttpBridge({ socketPath, targetHost = '127.0.0.1', targetPort }) {
  if (existsSync(socketPath)) {
    try { unlinkSync(socketPath); } catch {}
  }
  const fw = forward({ host: targetHost, port: targetPort });
  return {
    async start() {
      await fw.listen({ path: socketPath, readableAll: false, writableAll: false });
      chmodSync(socketPath, 0o660);
      return { socketPath };
    },
    async stop() {
      await fw.close();
      try { if (existsSync(socketPath)) unlinkSync(socketPath); } catch {}
    },
  };
}

/** what the owner-signed HTTP pin records of the channel and credentials; null when neither is used */
export function httpLaunchBinding(channel, creds) {
  if (!channel && !creds) return null;
  return { channel: channel ? { dir: channel.dir, gid: channel.gid } : null, credentials: creds ? { dir: creds.dir, names: Object.keys(creds.values).sort() } : null };
}
