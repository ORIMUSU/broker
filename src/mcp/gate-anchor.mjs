// External anchoring of the gate journal (DIR/mcp-gate/hmac-journal.jsonl) and of the owner-signed MCP and HTTP pins.
// The settings are the "anchor" key of the workspace's Broker config (DIR/broker/guard-broker.json). They are used when
// require is high_risk or all. Each record lives under its own name on the same Tier 2 sinks:
//   mcp-gate-<id>.journal   seq and mac of the journal head
//   mcp-gate-<id>.pin-mcp   generation and SHA-256 of the signed MCP pin
//   mcp-gate-<id>.pin-http  the same for the HTTP pin
import { lstatSync, openSync, fstatSync, readSync, closeSync, realpathSync, constants as FS } from 'node:fs';
import { dirname, isAbsolute, join, sep, resolve } from 'node:path';
import { createHmac } from 'node:crypto';
import { canon, sha256, checkGatePath, readGateFile } from './gate-core.mjs';
import { ensureGateHmacKey, gateJournalCovering } from './gate-hmac-journal.mjs';
import { buildTier2Sinks, buildWitnessSink } from '../anchor/config.mjs';
import { createAnchorPolicy, parseAnchorConfig } from '../anchor/policy.mjs';
import { SINK_CODES } from '../anchor/sink.mjs';
import { withAsyncProcessLock } from '../security/process-lock.mjs';

export const GATE_ANCHOR_DOMAIN = 'orimusu-broker-gate-anchor-v1';
const fail = (code, detail) => Object.assign(Error(code), { code, ...(detail ? { detail } : {}) });
const codeOf = (e, d = SINK_CODES.UNAVAILABLE) => (e && typeof e.code === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(e.code) ? e.code : d);
const obj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const present = (p) => { try { lstatSync(p); return true; } catch (e) { return !(e && (e.code === 'ENOENT' || e.code === 'ENOTDIR')); } };

/** the generation of a signed pin document; 0 for one written before generations */
export const pinGeneration = (doc) => (doc && Number.isSafeInteger(doc.generation) && doc.generation > 0 ? doc.generation : 0);

function readBrokerConfig(file) {
  const bad = () => fail('ANCHOR_CONFIG_BAD', 'cannot read ' + file);
  const hidden = (e) => e.code === 'EACCES' || e.code === 'EPERM' ? fail('ANCHOR_CONFIG_UNREADABLE', file + ' cannot be read by this user; pass --anchor-config FILE (an anchor kept outside the workspace) or --no-anchor') : bad();
  let s;
  try { s = lstatSync(file); } catch (e) {
    if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return null;
    throw hidden(e);
  }
  if (!s.isFile() || s.size > 4 * 1024 * 1024) throw bad();
  let fd;
  try { fd = openSync(file, FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK); } catch (e) { throw hidden(e); }
  let text;
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > 4 * 1024 * 1024) throw bad();
    const b = Buffer.alloc(st.size); let n = 0;
    while (n < st.size) { const k = readSync(fd, b, n, st.size - n, n); if (!k) break; n += k; }
    text = b.subarray(0, n).toString('utf8');
    if (st.mode & 0o022) s = null;
  } finally { closeSync(fd); }
  let j; try { j = JSON.parse(text); } catch { throw bad(); }
  if (!obj(j)) throw bad();
  if (!s && j.anchor !== undefined) throw fail('ANCHOR_CONFIG_BAD', file + ' is writable by others');
  return j;
}

function parseSource(file, a) {
  if (a === undefined) return null;
  if (!obj(a)) throw fail('ANCHOR_CONFIG_BAD', 'anchor in ' + file + ' must be an object');
  const { witness, witness_socket, git, ...pol } = a;
  const p = parseAnchorConfig(pol);
  if (!p.ok) throw fail(p.code, 'check anchor in ' + file);
  if (p.cfg.require === 'off') return null;
  return { file, policy: p.cfg, pol, witness, witness_socket, git };
}

/** the launch flags of a gate command: null, { config } or { off: true } */
export function gateAnchorLaunch(values) {
  const c = values?.['anchor-config'], off = values?.['no-anchor'] === true;
  if (c !== undefined && off) throw fail('ANCHOR_CONFIG_BAD', 'pass --anchor-config or --no-anchor, not both');
  if (off) return { off: true };
  return c === undefined ? null : { config: resolve(c) };
}

/** an anchor named outside the workspace */
function readLaunchConfig(file, root) {
  const bad = (why) => fail('ANCHOR_CONFIG_BAD', '--anchor-config ' + file + ': ' + why);
  if (!isAbsolute(file)) throw bad('not an absolute path');
  let real, s;
  try { s = lstatSync(file); real = realpathSync(file); } catch { throw bad('cannot be read'); }
  if (!s.isFile()) throw bad('not a regular file');
  const ws = realpathSync(root);
  if (real === ws || real.startsWith(ws.endsWith(sep) ? ws : ws + sep)) throw bad('must be outside the workspace ' + ws);
  const me = process.getuid();
  const fd = (() => { try { return openSync(file, FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK); } catch { throw bad('cannot be read'); } })();
  let text;
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || (st.uid !== me && st.uid !== 0) || (st.mode & 0o022) || st.size > 65536) throw bad('must be a regular file of this user or root, not writable by others');
    const b = Buffer.alloc(st.size); let n = 0;
    while (n < st.size) { const k = readSync(fd, b, n, st.size - n, n); if (!k) break; n += k; }
    text = b.subarray(0, n).toString('utf8');
  } finally { closeSync(fd); }
  for (let d = dirname(real); ; d = dirname(d)) {
    const ds = lstatSync(d);
    if ((ds.uid !== me && ds.uid !== 0) || ((ds.mode & 0o022) && !(ds.mode & 0o1000))) throw bad('the folder ' + d + ' above it can be changed by others');
    if (d === dirname(d)) break;
  }
  let j; try { j = JSON.parse(text); } catch { throw bad('not JSON'); }
  const c = obj(j) ? parseSource(file, j) : null;
  if (!c) throw bad('holds an anchor object with require high_risk or all');
  return c;
}

/** the anchor settings that apply to the gate workspace dir, or null: the launch flag's config, else the Broker's */
export function resolveGateAnchorConfig(dir, launch = null) {
  const root = resolve(dir);
  const bdir = !present(join(root, 'guard.json')) && present(join(root, 'guard-broker.json')) ? root : join(root, 'broker');
  const file = join(bdir, 'guard-broker.json');
  const where = () => { try { return realpathSync(bdir); } catch { return join(realpathSync(root), 'broker'); } };
  if (!launch) {
    const c = parseSource(file, readBrokerConfig(file)?.anchor);
    return c && { ...c, bdir: where() };
  }
  const own = launch.off ? null : readLaunchConfig(launch.config, root);
  let theirs = null, hidden = false;
  try { theirs = parseSource(file, readBrokerConfig(file)?.anchor); } catch (e) { if (e.code !== 'ANCHOR_CONFIG_UNREADABLE') throw e; hidden = true; }
  if (launch.off) {
    if (theirs) throw fail('ANCHOR_CONFIG_BAD', '--no-anchor cannot turn off the anchor that ' + file + ' requires');
    if (!hidden) throw fail('ANCHOR_CONFIG_BAD', '--no-anchor is only for a Broker config this user cannot read');
    return null;
  }
  if (theirs) {
    const x = identityOf({ ...own, bdir: '' }), y = identityOf({ ...theirs, bdir: '' });
    if (x.sinks_sha256 !== y.sinks_sha256 || canon(own.policy) !== canon(theirs.policy)) throw fail('ANCHOR_CONFIG_MISMATCH', '--anchor-config ' + launch.config + ' differs from the anchor in ' + file);
  }
  return { ...own, bdir: where() };
}

/** the name under which a workspace's gate records are anchored */
export const gateAnchorId = (bdir) => 'mcp-gate-' + sha256('orimusu-gate-anchor-id-v1\u0000' + bdir).slice(0, 24);
/** what a signed pin records about its anchor */
function identityOf(c) {
  const sinks = {
    witness: c.witness ? { dir: c.witness.dir ?? null, key_path: c.witness.key_path ?? null, id: c.witness.id ?? 'witness' } : null,
    witness_socket: c.witness_socket ? { path: c.witness_socket.path ?? null, key_id: c.witness_socket.key_id ?? null, id: c.witness_socket.id ?? 'witness' } : null,
    git: c.git ? { bare: c.git.bare ?? null, remote: c.git.remote ?? null, branch: c.git.branch ?? 'refs/heads/anchors', id: c.git.id ?? 'git-anchor' } : null,
  };
  return Object.freeze({ id: gateAnchorId(c.bdir), sinks_sha256: sha256(canon(sinks)), policy_sha256: sha256(canon(c.policy)) });
}

/** null when a pin document and the anchor in force (or none) agree, else the refusal code */
export function pinAnchorMismatch(doc, anchor) {
  const rec = doc && Object.hasOwn(doc, 'anchor') ? doc.anchor : null;
  if (!anchor) return rec === null ? null : 'MCP_PIN_ANCHOR_REQUIRED';
  if (rec === null) return 'MCP_PIN_ANCHOR_MISSING';
  if (!obj(rec) || rec.id !== anchor.identity.id || rec.sinks_sha256 !== anchor.identity.sinks_sha256 || rec.policy_sha256 !== anchor.identity.policy_sha256) return 'MCP_PIN_ANCHOR_MISMATCH';
  return pinGeneration(doc) ? null : 'MCP_PIN_OUTDATED';
}

/** opens the external anchor of a gate workspace, or null when none is configured */
export function openGateAnchor(dir, P, launch = null, identityDir = null) {
  let c = launch?.resolved ?? resolveGateAnchorConfig(dir, launch);
  if (c && identityDir) c = { ...c, bdir: identityDir };
  if (!c && launch?.off) {
    // a pin that records an anchor cannot be set aside or signed over with --no-anchor
    for (const f of [P.pin, P.httpPin]) {
      if (!present(f)) continue;
      let d; try { d = JSON.parse(readGateFile(f).toString('utf8')); } catch { throw fail('MCP_PIN_UNREADABLE', f + ' cannot be read, so --no-anchor is refused'); }
      if (obj(d) && d.anchor != null) throw fail('MCP_PIN_ANCHOR_REQUIRED', f + ' records an external anchor; pass --anchor-config FILE');
    }
  }
  if (!c) return null;
  checkGatePath(P.g, { kind: 'dir', priv: true });
  let policy, pins;
  try {
    const sinks = [];
    if (c.witness !== undefined) sinks.push(buildWitnessSink(c.witness));
    // the gate keeps its own cache of the anchor repository, apart from the Broker's
    const git = obj(c.git) ? { ...c.git, work: join(resolve(P.g), 'anchor-git') } : c.git;
    sinks.push(...buildTier2Sinks({ witness_socket: c.witness_socket, git }));
    policy = createAnchorPolicy({ sinks, config: c.pol });
    pins = createAnchorPolicy({ sinks, config: c.pol });
  } catch (e) { throw fail(codeOf(e, 'ANCHOR_CONFIG_BAD'), (e?.detail ? e.detail + '; ' : '') + 'check anchor in ' + c.file); }
  const identity = identityOf(c);
  const journal = identity.id + '.journal';
  const pinName = (kind) => identity.id + (kind === 'http' ? '.pin-http' : '.pin-mcp');
  const key = ensureGateHmacKey(P);
  const macOf = (b) => createHmac('sha256', key).update(GATE_ANCHOR_DOMAIN + '\u0000' + canon(b)).digest('hex');
  const bodyOf = (name, seq, last_mac) => { const b = { v: 1, journal: name, seq, last_mac }; return { ...b, mac: macOf(b) }; };
  const lockPath = join(resolve(P.g), 'anchor.lock');
  const wait = Math.max(60_000, c.policy.timeout_ms * 8);
  const serial = async (fn) => {
    try { return await withAsyncProcessLock(lockPath, fn, { timeoutMs: wait, timeoutCode: 'ANCHOR_BUSY' }); }
    catch (e) { throw fail(codeOf(e), e?.detail); }
  };
  /** what each stream last held, kept while no sink has changed since */
  const known = new Map();
  const latest = async (pol, name) => {
    const st = await pol.stamp();
    if (!st.ok) throw fail(st.code, 'anchor sink ' + st.sink);
    const k = known.get(name);
    if (st.stamp !== null && k && k.stamp === st.stamp) return k.value;
    const value = await read(pol, name);
    if (st.stamp !== null) known.set(name, { stamp: st.stamp, value });
    return value;
  };
  const read = async (pol, name) => {
    const r = await pol.latest(name);
    if (!r.ok) throw fail(r.code, 'anchor sink ' + r.sink);
    const seen = [];
    for (const x of r.latest) {
      if (!x.body) continue;
      const want = bodyOf(name, x.body.seq, x.body.last_mac);
      // a record of another key: the journal's HMAC key was replaced
      if (canon(want) !== canon(x.body)) throw fail(SINK_CODES.ROLLBACK, 'anchor sink ' + x.sink + ' holds a record this journal key did not make');
      seen.push(x.body);
    }
    return { seen, all: r.latest.length };
  };
  const publish = async (pol, body) => { known.delete(body.journal); const r = await pol.publish(body); if (!r.ok) throw fail(r.code, 'anchor sink ' + r.sink); };
  /** checks that every anchored head is in the journal and, when advancing, records the current head */
  const syncJournal = async (advance) => {
    const { seen, all } = await latest(policy, journal);
    let head = gateJournalCovering(P);
    for (const b of seen) head = gateJournalCovering(P, { seq: b.seq, mac: b.last_mac });
    if (advance && head) {
      if (seen.length < all || seen.some((b) => b.seq < head.seq)) await publish(policy, bodyOf(journal, head.seq, head.mac));
      else await publish(policy, seen[0]);   // already held: clears the count of unanchored calls
    }
    return head;
  };
  /** the highest generation the anchor holds for a pin */
  const held = async (kind) => {
    const { seen, all } = await latest(pins, pinName(kind));
    let top = null;
    for (const b of seen) {
      if (top && b.seq === top.seq && b.last_mac !== top.last_mac) throw fail(SINK_CODES.FORK, 'anchor sinks disagree on ' + pinName(kind));
      if (!top || b.seq > top.seq) top = b;
    }
    return { seen, all, top };
  };
  const api = {
    identity, journal, require: c.policy.require,
    config: c.policy,
    checkJournal: () => serial(() => syncJournal(false)),
    /** the anchored journal heads each sink holds */
    heldHeads: () => serial(async () => { known.delete(journal); const r = await read(policy, journal); return { heads: r.seen.map((b) => ({ seq: b.seq, mac: b.last_mac })), sinks: r.all }; }),
    anchorJournal: () => serial(() => syncJournal(true)),
    /** confirms a loaded pin {ok, doc, sha256} against the anchor; resolves to the pin or {ok:false, code} */
    async verifyPin(kind, loaded) {
      if (loaded.ok) { const m = pinAnchorMismatch(loaded.doc, api); if (m) return { ok: false, code: m }; }
      try {
        return await serial(async () => {
          const { seen, all, top } = await held(kind);
          if (!loaded.ok) return top ? { ok: false, code: 'MCP_PIN_ROLLED_BACK' } : loaded;
          const g = pinGeneration(loaded.doc);
          if (top && (top.seq > g || (top.seq === g && top.last_mac !== loaded.sha256))) return { ok: false, code: 'MCP_PIN_ROLLED_BACK' };
          if (seen.length < all || seen.some((b) => b.seq < g)) await publish(pins, bodyOf(pinName(kind), g, loaded.sha256));
          return loaded;
        });
      } catch (e) { return { ok: false, code: codeOf(e) }; }
    },
    /** for signing the next pin: { generation, current } where current says whether the pin on disk matches the anchor */
    async nextPin(kind, loaded) {
      return serial(async () => {
        const { top } = await held(kind);
        const g = loaded.ok ? pinGeneration(loaded.doc) : 0;
        const current = !top || (loaded.ok && (g > top.seq || (g === top.seq && loaded.sha256 === top.last_mac)));
        return { generation: Math.max(g, top ? top.seq : 0) + 1, current };
      });
    },
    /** whether an execution of this kind must be anchored first; counts one that need not be */
    due(high) {
      const cls = high ? 'high' : 'logged';
      if (policy.needsPublish(cls)) return true;
      policy.noteLogged();
      return false;
    },
    /** anchors the head that holds a just written intent: null or the failure code */
    async confirmIntent() {
      try { await serial(() => syncJournal(true)); return null; } catch (e) { return codeOf(e); }
    },
    async flush() { try { await serial(() => syncJournal(true)); } catch {} },
  };
  return Object.freeze(api);
}
