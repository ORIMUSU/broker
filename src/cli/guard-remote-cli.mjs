// ORIMUSU Broker CLI: "orimusu-broker remote-approve" / "guard remote-approve" (Phase 6A)
// Production-hardened Remote Web Approval & Slack Relay Server.
import { resolve } from 'node:path';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { gateAnchorLaunch } from '../mcp/gate-anchor.mjs';
import { createRemoteApproveServer, isLoopbackHost, DEFAULT_REMOTE_MAX_BODY_BYTES } from '../remote/remote-approve-server.mjs';

export async function remoteApproveCmd(argv, { fail, say, wsDir }) {
  let p;
  try {
    p = parseArgs({
      args: argv,
      allowPositionals: false,
      options: {
        dir: { type: 'string' },
        host: { type: 'string' },
        port: { type: 'string' },
        'allowed-hosts': { type: 'string' },
        'allowed-signers': { type: 'string' },
        krl: { type: 'string' },
        'revoked-fingerprints': { type: 'string' },
        'tls-cert': { type: 'string' },
        'tls-key': { type: 'string' },
        'tls-ca': { type: 'string' },
        'trust-proxy-https': { type: 'boolean' },
        'trusted-proxies': { type: 'string' },
        'token-file': { type: 'string' },
        'slack-signing-secret-file': { type: 'string' },
        'max-body-bytes': { type: 'string' },
        'anchor-config': { type: 'string' },
        'no-anchor': { type: 'boolean' },
        json: { type: 'boolean' },
      },
    });
  } catch (e) {
    fail('GUARD_USAGE', 'guard remote-approve --dir DIR [--host 127.0.0.1] [--port PORT] [--tls-cert FILE --tls-key FILE [--tls-ca FILE]] [--trust-proxy-https] [--allowed-hosts H1,H2] [--allowed-signers FILE] [--krl FILE] [--revoked-fingerprints FILE] [--token-file FILE] [--slack-signing-secret-file FILE] [--json] (' + String(e.message).split('\n')[0] + ')');
  }

  const v = p.values;
  const host = v.host ?? '127.0.0.1';
  const port = v.port !== undefined ? Number(v.port) : 0;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    fail('REMOTE_BAD_PORT', '--port must be an integer 0..65535');
  }
  const maxBodyBytes = v['max-body-bytes'] !== undefined ? Number(v['max-body-bytes']) : DEFAULT_REMOTE_MAX_BODY_BYTES;
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 256 || maxBodyBytes > 262144) {
    fail('REMOTE_BAD_MAX_BODY', '--max-body-bytes must be an integer 256..262144');
  }

  if (!isLoopbackHost(host) && !(v['tls-cert'] && v['tls-key']) && !v['trust-proxy-https']) {
    fail('REMOTE_TLS_REQUIRED', 'non-loopback bind requires --tls-cert and --tls-key (native HTTPS) or --trust-proxy-https');
  }

  const dir = wsDir(v);
  let slackSigningSecret = null;
  if (v['slack-signing-secret-file']) {
    slackSigningSecret = readFileSync(resolve(v['slack-signing-secret-file']), 'utf8').trim();
  }

  let anchorLaunch;
  try { anchorLaunch = gateAnchorLaunch(v); } catch (e) { fail(e.code, e.detail); }
  let srv;
  try { srv = createRemoteApproveServer({
    anchorLaunch,
    dir,
    host,
    port,
    allowedHosts: v['allowed-hosts'] ? v['allowed-hosts'].split(',').map((s) => s.trim()).filter(Boolean) : null,
    allowedSignersPath: v['allowed-signers'] ? resolve(v['allowed-signers']) : null,
    krlPath: v.krl ? resolve(v.krl) : null,
    revokedFingerprintsPath: v['revoked-fingerprints'] ? resolve(v['revoked-fingerprints']) : null,
    tlsCert: v['tls-cert'] ? resolve(v['tls-cert']) : null,
    tlsKey: v['tls-key'] ? resolve(v['tls-key']) : null,
    tlsCa: v['tls-ca'] ? resolve(v['tls-ca']) : null,
    trustProxyHttps: Boolean(v['trust-proxy-https']),
    trustedProxies: v['trusted-proxies'] ? v['trusted-proxies'].split(',').map((s) => s.trim()).filter(Boolean) : undefined,
    tokenFile: v['token-file'] ? resolve(v['token-file']) : null,
    slackSigningSecret,
    maxBodyBytes,
  }); } catch (e) { if (typeof e?.code === 'string' && /^(MCP_|REMOTE_SIGNERS_MISMATCH|REMOTE_REVOCATION_UNPINNED)/.test(e.code) && !e.code.startsWith('MCP_PIN_')) fail(e.code, e.detail || 'check ' + dir); if (typeof e?.code === 'string' && /^(ANCHOR_|WITNESS_|GIT_|MCP_PIN_)/.test(e.code)) fail(e.code, e.detail || 'check the external anchor in broker/guard-broker.json'); throw e; }

  let info;
  try { info = await srv.start(); } catch (e) { if (typeof e?.code === 'string' && /^(ANCHOR_|MCP_HMAC_|MCP_PIN_)/.test(e.code)) fail(e.code, e.detail || 'check the external anchor in broker/guard-broker.json'); throw e; }
  if (v.json) {
    say(JSON.stringify({
      ok: true,
      url: info.url,
      host: info.host,
      port: info.port,
      tls: info.tls,
      mtls: info.mtls,
      executable: info.executable,
      ...(v['token-file'] ? { token_file: resolve(v['token-file']) } : {}),
    }));
  } else {
    say('ORIMUSU Broker Remote Approval server listening on ' + info.url + (info.mtls ? ' (mTLS)' : info.tls ? ' (HTTPS)' : ''));
    say(info.executable ? 'Approvals signed with the owner key let the MCP gate and HTTP run the card.' : 'Approvals are only recorded; set remote_approval in mcp-gate/gate.json and pin again for cards to run.');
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
