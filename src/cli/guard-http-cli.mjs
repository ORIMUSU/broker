// ORIMUSU Broker CLI: "orimusu-broker http-serve" / "guard http-serve"
// Starts the local loopback-only HTTP API surface backed by the shared Broker trust boundary.
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createHttpSurfaceServer, isLoopbackBindHost, DEFAULT_MAX_BODY_BYTES } from '../http/http-surface.mjs';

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
        profile: { type: 'string' },
        json: { type: 'boolean' },
      },
    });
  } catch (e) {
    fail('GUARD_USAGE', 'guard http-serve --dir DIR [--host 127.0.0.1] [--port PORT] [--token-file FILE] [--executor MODULE] [--json] (' + String(e.message).split('\n')[0] + ')');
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

  const dir = wsDir(v);
  let executor = null;
  let readback = null;
  if (v.executor) {
    const modPath = resolve(v.executor);
    if (!existsSync(modPath)) {
      fail('HTTP_EXECUTOR_NOT_FOUND', 'executor module not found: ' + modPath + ' (for local practice, pass --executor docs/recipes/lib/practice-executor.mjs)');
    }
    const mod = await import(pathToFileURL(modPath).href);
    if (typeof mod.execute !== 'function') {
      fail('HTTP_EXECUTOR_BAD', 'executor module must export an async execute({ server, tool, args, card_id, grant_id }) function');
    }
    executor = mod.execute;
    if (typeof mod.readback === 'function') readback = mod.readback;
  }

  const srv = createHttpSurfaceServer({
    dir,
    host,
    port,
    maxBodyBytes,
    tokenFile: v['token-file'] ? resolve(v['token-file']) : null,
    executor,
    readback,
    version: VERSION,
    profile: v.profile === 'strict' ? 'strict' : 'light',
  });

  const info = await srv.start();
  if (v.json) {
    // When --token-file is set, never echo the bearer token to stdout.
    say(JSON.stringify({
      ok: true,
      url: info.url,
      host: info.host,
      port: info.port,
      ...(v['token-file'] ? { token_file: resolve(v['token-file']) } : {}),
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
