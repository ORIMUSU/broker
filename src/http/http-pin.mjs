// The owner-signed pin of the HTTP surface (guard pin http): DIR/mcp-gate/http-pin.json and its signature.
// It binds the executor module's bytes, the tool definitions and the owner's decisions with the gate.json policy.
import { openSync, closeSync, fstatSync, readSync, realpathSync, constants as FS } from 'node:fs';
import { registerHooks } from 'node:module';
import { pathToFileURL } from 'node:url';
import { randomBytes } from 'node:crypto';
import { HTTP_PIN_FORMAT } from '../mcp/generic-gate.mjs';
import { SERVER_ID, TOOL_NAME, toolDefSha256, sha256, canon } from '../mcp/gate-core.mjs';
const fail = (code, detail) => Object.assign(new Error(code + ': ' + detail), { code, detail });

/** the bytes of an executor module and their digest */
export function readExecutor(path) {
  let real, fd;
  try { real = realpathSync(path); fd = openSync(real, FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK); } catch { throw fail('HTTP_EXECUTOR_NOT_FOUND', 'executor module not found: ' + path); }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > 64 * 1024 * 1024) throw fail('HTTP_EXECUTOR_BAD', 'executor module must be a regular file of at most 64 MiB');
    const b = Buffer.alloc(st.size);
    let n = 0;
    while (n < st.size) { const k = readSync(fd, b, n, st.size - n, null); if (k <= 0) break; n += k; }
    const bytes = b.subarray(0, n);
    return { path: real, bytes, sha256: sha256(bytes) };
  } finally { closeSync(fd); }
}

/** loads exactly the bytes that were hashed; with a digest, only bytes matching it */
export async function loadExecutor(path, expectedSha256) {
  const ex = readExecutor(path);
  if (typeof expectedSha256 !== 'string' || ex.sha256 !== expectedSha256) throw fail('HTTP_EXECUTOR_MISMATCH', 'the executor module is not the pinned one');
  const url = pathToFileURL(ex.path).href + '?orimusu=' + randomBytes(8).toString('hex');
  let fed = false;
  const hooks = registerHooks({ load(u, ctx, next) {
    const r = next(u, ctx);
    if (u !== url) return r;
    fed = true;
    return { ...r, source: ex.bytes };
  } });
  let mod;
  try { mod = await import(url); } catch (e) { throw fail('HTTP_EXECUTOR_BAD', 'executor module cannot be loaded (' + (e?.code || e?.name || 'error') + ')'); } finally { hooks.deregister(); }
  if (!fed) throw fail('HTTP_EXECUTOR_BAD', 'executor module source could not be bound to its digest');
  if (typeof mod.execute !== 'function') throw fail('HTTP_EXECUTOR_BAD', 'executor module must export an async execute({ server, tool, args, card_id, grant_id }) function');
  if (mod.readback !== undefined && typeof mod.readback !== 'function') throw fail('HTTP_EXECUTOR_BAD', 'readback must be a function');
  return { path: ex.path, sha256: ex.sha256, mod };
}

/** {"server/tool": definition} -> {server: {tool: sha256}} */
export function httpToolDigests(defs) {
  if (!defs || typeof defs !== 'object' || Array.isArray(defs)) throw fail('HTTP_TOOL_DEFS_BAD', 'tool definitions must be an object keyed by server/tool');
  const out = {};
  for (const [k, d] of Object.entries(defs)) {
    const i = k.indexOf('/'), s = k.slice(0, i), t = k.slice(i + 1);
    if (i < 1 || !SERVER_ID.test(s) || !TOOL_NAME.test(t) || !d || typeof d !== 'object' || Array.isArray(d)) throw fail('HTTP_TOOL_DEFS_BAD', 'bad tool definition ' + k);
    (out[s] ??= {})[t] = toolDefSha256({ ...d, name: t });
  }
  for (const s of Object.keys(out)) out[s] = Object.fromEntries(Object.keys(out[s]).sort().map((t) => [t, out[s][t]]));
  return out;
}

/** what an HTTP card and call are bound to besides the policy; gatePinSha256 covers the content of the MCP gate pin's entry when the workspace has one */
export const httpExecutorBinding = (executorSha256, gatePinSha256 = null, launch = null) => sha256(canon({ format: HTTP_PIN_FORMAT, executor_sha256: executorSha256 ?? null, ...(gatePinSha256 ? { gate_pin_sha256: gatePinSha256 } : {}), ...(launch ? { launch } : {}) }));
