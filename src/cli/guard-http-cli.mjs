// ORIMUSU Broker CLI: "orimusu-broker http-serve" / "guard http-serve"
// Starts the local loopback-only HTTP API surface backed by the shared Broker trust boundary.
import { existsSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { openRelay } from '../http/http-channel.mjs';
import { parseArgs } from 'node:util';
import { gateAnchorLaunch } from '../mcp/gate-anchor.mjs';
import { createHttpSurfaceServer, isLoopbackBindHost, DEFAULT_MAX_BODY_BYTES, HTTP_PROFILES } from '../http/http-surface.mjs';

export async function httpServeCmd(argv, { fail, say, wsDir, VERSION }) {
  let p;
  try {
    p = parseArgs({
      args: argv,
      allowPositionals: false,
      options: {
        dir: { type: 'string' },
        host: { type: 'string' },
        port: { type: 'string' },
        'token-file': { type: 'string' },
        'max-body-bytes': { type: 'string' },
        executor: { type: 'string' },
        'channel-dir': { type: 'string' },
        'credentials-dir': { type: 'string' },
        profile: { type: 'string' },
        'anchor-config': { type: 'string' },
        'no-anchor': { type: 'boolean' },
        json: { type: 'boolean' },
      },
    });
  } catch (e) {
    fail('GUARD_USAGE', 'guard http-serve --dir DIR [--host 127.0.0.1] [--port PORT] [--token-file FILE] [--channel-dir DIR] [--executor MODULE] [--credentials-dir DIR] [--profile light|strict] [--anchor-config FILE | --no-anchor] [--json] (' + String(e.message).split('\n')[0] + ')');
  }

  const v = p.values;
  const host = v.host ?? '127.0.0.1';
  if (!isLoopbackBindHost(host)) {
    fail('HTTP_NON_LOOPBACK_BIND', 'http-serve only binds to 127.0.0.1 (non-loopback bind is forbidden)');
  }

  const port = v.port !== undefined ? Number(v.port) : 0;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    fail('HTTP_BAD_PORT', '--port must be an integer 0..65535');
  }

  const maxBodyBytes = v['max-body-bytes'] !== undefined ? Number(v['max-body-bytes']) : DEFAULT_MAX_BODY_BYTES;
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 256 || maxBodyBytes > 262144) {
    fail('HTTP_BAD_MAX_BODY', '--max-body-bytes must be an integer 256..262144');
  }

  const profile = v.profile ?? 'light';
  if (!HTTP_PROFILES.includes(profile)) {
    fail('HTTP_BAD_PROFILE', '--profile must be light or strict (it is only reported on /v1/health)');
  }

  const dir = wsDir(v);
  const within = (p) => { const r = relative(dir, resolve(p)); return r === '' || (r !== '..' && !r.startsWith('../') && !isAbsolute(r)); };
  const channelDir = v['channel-dir'] !== undefined ? resolve(v['channel-dir']) : null;
  if (channelDir && within(channelDir)) fail('HTTP_CHANNEL_BAD', '--channel-dir must be outside the workspace');
  if (v['credentials-dir'] !== undefined) {
    if (!v.executor) fail('HTTP_CREDENTIALS_BAD', '--credentials-dir needs --executor MODULE');
    const cd = resolve(v['credentials-dir']);
    if (channelDir && (cd === channelDir || cd.startsWith(channelDir + '/') || channelDir.startsWith(cd + '/'))) fail('HTTP_CREDENTIALS_BAD', 'credentials must not share the channel directory');
  }
  const executorModule = v.executor ? resolve(v.executor) : null;
  if (executorModule && !existsSync(executorModule)) {
    fail('HTTP_EXECUTOR_NOT_FOUND', 'executor module not found: ' + executorModule + ' (for local practice, pass --executor docs/recipes/lib/practice-executor.mjs)');
  }

  let srv;
  try {
    srv = createHttpSurfaceServer({
      dir,
      host,
      port,
      maxBodyBytes,
      tokenFile: v['token-file'] ? resolve(v['token-file']) : null,
      executorModule,
      channelDir,
      credentialsDir: v['credentials-dir'] !== undefined ? resolve(v['credentials-dir']) : null,
      version: VERSION,
      profile,
      anchorLaunch: gateAnchorLaunch(v),
    });
  } catch (e) {
    if (e?.code === 'MCP_GATE_CONFIG_BAD') {
      const g = resolve(dir, 'mcp-gate', 'gate.json');
      if (e.policyCode === 'DUPLICATE_JSON_KEY') fail('DUPLICATE_JSON_KEY', g + ' has a key more than once (' + e.policyDetail + '); keep one of them and sign the pins again');
      fail('MCP_GATE_CONFIG_BAD', 'check ' + g + (e.detail ? ': ' + e.detail : ''));
    }
    if (e?.code === 'KILL_SWITCH_CONFIG_BAD' || String(e?.code).startsWith('IFC_') || e?.code === 'HTTP_CHANNEL_BAD' || e?.code === 'HTTP_CREDENTIALS_BAD') fail(e.code, e.detail);
    if (typeof e?.code === 'string' && /^(ANCHOR_|WITNESS_|GIT_|MCP_PIN_)/.test(e.code)) fail(e.code, e.detail || 'check the external anchor in broker/guard-broker.json');
    if (typeof e?.code === 'string' && /^MCP_HMAC_/.test(e.code)) fail(e.code, 'the journal does not verify; see guard journal gate --dir ' + dir);
    throw e;
  }

  let info;
  try { info = await srv.start(); } catch (e) {
    if (/^HTTP_(EXECUTOR_BAD|EXECUTOR_NOT_FOUND|CHANNEL_|LAUNCH_MISMATCH)/.test(e?.code ?? '')) fail(e.code, e.detail);
    if (typeof e?.code === 'string' && /^(ANCHOR_|MCP_PIN_|MCP_HMAC_)/.test(e.code)) fail(e.code, e.detail || 'check the external anchor in broker/guard-broker.json');
    throw e;
  }
  if (v.json) {
    // When --token-file is set, never echo the bearer token to stdout.
    say(JSON.stringify({
      ok: true,
      url: info.url,
      host: info.host,
      port: info.port,
      ...(v['token-file'] ? { token_file: resolve(v['token-file']) } : {}),
      ...(channelDir ? { channel_dir: channelDir } : {}),
    }));
  } else {
    say('ORIMUSU Broker HTTP surface listening on ' + info.url + (v['token-file'] ? ' (token file: ' + resolve(v['token-file']) + ')' : ''));
  }

  await new Promise((resolveStop) => {
    const shutdown = async () => {
      await srv.stop();
      resolveStop();
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}

/** guard http-relay --channel-dir DIR [--wait SECONDS]: makes a shared channel reachable on this side's 127.0.0.1 */
export async function httpRelayCmd(argv, { fail, say }) {
  let v;
  try { v = parseArgs({ args: argv, allowPositionals: false, options: { 'channel-dir': { type: 'string' }, wait: { type: 'string' }, json: { type: 'boolean' } } }).values; }
  catch (e) { fail('GUARD_USAGE', 'guard http-relay --channel-dir DIR [--wait SECONDS] [--json] (' + String(e.message).split('\n')[0] + ')'); }
  const wait = Number(v.wait ?? 0);
  if (!v['channel-dir'] || !Number.isInteger(wait) || wait < 0 || wait > 3600) fail('GUARD_USAGE', 'guard http-relay --channel-dir DIR [--wait SECONDS] [--json]');
  let r; const until = Date.now() + wait * 1000;
  for (;;) {
    try { r = await openRelay(v['channel-dir']); break; }
    catch (e) { if (e.code !== 'HTTP_RELAY_NO_CHANNEL' || Date.now() >= until) fail(e.code || 'HTTP_RELAY_NO_CHANNEL', e.detail || String(v['channel-dir'])); }
    await new Promise((ok) => setTimeout(ok, 200));
  }
  say(v.json ? JSON.stringify({ ok: true, url: r.url, token_file: r.token }) : 'relaying ' + r.url + ' (token file: ' + r.token + ')');
  await new Promise((done) => { const s = async () => { await r.close(); done(); }; process.once('SIGINT', s); process.once('SIGTERM', s); });
  return 0;
}
