import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { request as httpRequest } from 'node:http';
import { spawnSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createHttpSurfaceServer, isLoopbackBindHost } from '../../src/http/http-surface.mjs';
import { fixtureExecutor, pinHttp } from '../helpers/http-pin.mjs';
import { OrimusuBrokerClient, BrokerAuthError } from '../../sdk/js/index.mjs';
import { GATE_FORMAT, gatePaths } from '../../src/mcp/generic-gate.mjs';

const ROOT = join(fileURLToPath(import.meta.url), '..', '..', '..');
const TMP_BASE = process.env.TMPDIR || join(ROOT, '.tmp-run');
mkdirSync(TMP_BASE, { recursive: true });

function setupWorkspace() {
  const ws = mkdtempSync(join(TMP_BASE, 'http-sec-'));
  const P = gatePaths(ws);
  mkdirSync(P.g, { recursive: true, mode: 0o700 });
  const keyPath = join(ws, 'owner_ed25519');
  const kg = spawnSync('/usr/bin/ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', keyPath, '-q'], { stdio: 'pipe' });
  assert.equal(kg.status, 0, 'ssh-keygen failed');
  const pub = spawnSync('cat', [keyPath + '.pub'], { encoding: 'utf8' }).stdout.trim();
  writeFileSync(P.signers, 'owner ' + pub + '\n', { mode: 0o600 });
  const cfg = {
    format: GATE_FORMAT,
    principal: 'owner',
    owner_signers: P.signers,
    owner_key: keyPath,
    card_ttl_s: 300,
    upstreams: {},
    classes: {
      'pay/ping': 'ALLOW',
      'pay/refund': 'APPROVE',
      'pay/forbidden': 'DENY',
      '*': 'DENY',
    },
  };
  writeFileSync(P.config, JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 });
  pinHttp(ws, fixtureExecutor(ws, "export async function execute() { return { result: { ok: true }, readback: { status: 'MATCH' } }; }\n"));
  return { ws, P, keyPath };
}

function rawHttp({ port, method = 'GET', path = '/v1/health', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { hostname: '127.0.0.1', port, method, path, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

test('non-loopback bind hosts are rejected fail-closed before listening', () => {
  assert.equal(isLoopbackBindHost('127.0.0.1'), true);
  for (const bad of ['0.0.0.0', '::', '::1', 'localhost', '192.168.1.10', '10.0.0.1', 'evil.com', '']) {
    assert.equal(isLoopbackBindHost(bad), false, 'expected false for ' + bad);
  }
  const { ws } = setupWorkspace();
  try {
    for (const bad of ['0.0.0.0', '::', '::1', 'localhost', '192.168.1.1']) {
      assert.throws(
        () => createHttpSurfaceServer({ dir: ws, host: bad, port: 0 }),
        (e) => e && e.code === 'HTTP_NON_LOOPBACK_BIND',
        'must reject host ' + bad,
      );
    }
    // Also verify CLI rejects non-loopback bind fail-closed
    const cli = spawnSync(process.execPath, [join(ROOT, 'bin', 'guard.mjs'), 'http-serve', '--dir', ws, '--host', '0.0.0.0'], {
      encoding: 'utf8',
    });
    assert.notEqual(cli.status, 0);
    assert.match(cli.stderr, /HTTP_NON_LOOPBACK_BIND/);
  } finally {
    rmSync(ws, { recursive: true, force: true });
  }
});

test('SDK client rejects non-loopback baseUrl', () => {
  assert.throws(() => new OrimusuBrokerClient({ baseUrl: 'http://evil.com:8080', token: 'a'.repeat(64) }), TypeError);
  assert.throws(() => new OrimusuBrokerClient({ baseUrl: 'http://localhost:8080', token: 'a'.repeat(64) }), TypeError);
  assert.throws(() => new OrimusuBrokerClient({ baseUrl: 'https://127.0.0.1:8080', token: 'a'.repeat(64) }), TypeError);
});

test('HTTP security invariants: auth 401, Host 403, Origin 403, Content-Type 415, body limit 413, prototype pollution 400, no agent self-approve/grant', async () => {
  const { ws } = setupWorkspace();
  const srv = createHttpSurfaceServer({
    dir: ws,
    host: '127.0.0.1',
    port: 0,
    maxBodyBytes: 1024,
    executorModule: join(ws, 'fixture-executor.mjs'),
  });
  const info = await srv.start();
  const token = srv.getToken();
  assert.match(token, /^[0-9a-f]{64}$/, 'per-start token must be 256-bit hex');

  try {
    // 1. Missing / wrong / malformed Bearer token -> 401, zero token leakage
    for (const auth of [undefined, '', 'Basic dXNlcjpwYXNz', 'Bearer short', 'Bearer ' + '0'.repeat(64)]) {
      const headers = auth !== undefined ? { Authorization: auth } : {};
      const r = await rawHttp({ port: info.port, path: '/v1/health', headers });
      assert.equal(r.status, 401, 'expected 401 for auth=' + String(auth));
      assert.equal(r.json?.code, 'HTTP_UNAUTHORIZED');
      assert.ok(!r.text.includes(token), 'response must never leak bearer token');
      assert.equal(r.headers['access-control-allow-origin'], undefined);
      assert.equal(r.headers['cache-control'], 'no-store');
      assert.equal(r.headers['x-content-type-options'], 'nosniff');
    }

    // Also via SDK with wrong token
    const badClient = new OrimusuBrokerClient({ baseUrl: info.url, token: 'f'.repeat(64) });
    await assert.rejects(() => badClient.health(), (e) => e instanceof BrokerAuthError && e.status === 401);

    // 2. Strict Host header validation -> 403
    for (const badHost of ['evil.com', '127.0.0.1.evil.com', 'localhost:' + info.port, '127.0.0.1:99999']) {
      const r = await rawHttp({
        port: info.port,
        path: '/v1/health',
        headers: { Host: badHost, Authorization: 'Bearer ' + token },
      });
      assert.equal(r.status, 403, 'expected 403 for Host=' + badHost);
      assert.equal(r.json?.code, 'HTTP_HOST_FORBIDDEN');
    }

    // 3. Browser cross-origin Origin / Sec-Fetch-Site -> 403, no CORS
    for (const origin of ['http://evil.com', 'https://attacker.invalid', 'http://127.0.0.1:' + info.port, 'null']) {
      const r = await rawHttp({
        port: info.port,
        path: '/v1/health',
        headers: { Origin: origin, Authorization: 'Bearer ' + token },
      });
      assert.equal(r.status, 403, 'expected 403 for Origin=' + origin);
      assert.equal(r.json?.code, 'HTTP_ORIGIN_FORBIDDEN');
      assert.equal(r.headers['access-control-allow-origin'], undefined);
    }
    const rFetchSite = await rawHttp({
      port: info.port,
      path: '/v1/health',
      headers: { 'Sec-Fetch-Site': 'cross-site', Authorization: 'Bearer ' + token },
    });
    assert.equal(rFetchSite.status, 403);
    assert.equal(rFetchSite.json?.code, 'HTTP_ORIGIN_FORBIDDEN');

    // 4. Wrong Content-Type on POST -> 415
    for (const ct of [undefined, 'text/plain', 'application/x-www-form-urlencoded']) {
      const headers = { Authorization: 'Bearer ' + token, ...(ct ? { 'Content-Type': ct } : {}) };
      const r = await rawHttp({
        port: info.port,
        method: 'POST',
        path: '/v1/actions/propose',
        headers,
        body: JSON.stringify({ server: 'pay', tool: 'ping', args: {} }),
      });
      assert.equal(r.status, 415, 'expected 415 for Content-Type=' + String(ct));
      assert.equal(r.json?.code, 'HTTP_UNSUPPORTED_MEDIA_TYPE');
    }

    // 5. Oversized request body -> 413
    const bigBody = JSON.stringify({ server: 'pay', tool: 'ping', args: { pad: 'x'.repeat(2048) } });
    const rBig = await rawHttp({
      port: info.port,
      method: 'POST',
      path: '/v1/actions/propose',
      headers: {
        Authorization: 'Bearer ' + token,
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(bigBody),
      },
      body: bigBody,
    });
    assert.equal(rBig.status, 413);
    assert.equal(rBig.json?.code, 'HTTP_PAYLOAD_TOO_LARGE');

    // 6. Malformed JSON & non-object JSON -> 400
    for (const badJson of ['{bad json', '[]', '"hello"', '123']) {
      const r = await rawHttp({
        port: info.port,
        method: 'POST',
        path: '/v1/actions/propose',
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: badJson,
      });
      assert.equal(r.status, 400, 'expected 400 for body=' + badJson);
      assert.equal(r.json?.code, 'HTTP_BAD_JSON');
    }

    // 7. Prototype pollution keys (top-level and nested) -> fail-closed 400
    for (const evil of [
      '{"__proto__":{"polluted":true},"server":"pay","tool":"ping","args":{}}',
      '{"server":"pay","tool":"ping","args":{"__proto__":{"polluted":true}}}',
      '{"server":"pay","tool":"ping","args":{"nested":{"constructor":{"prototype":{"polluted":true}}}}}',
      '{"server":"pay","tool":"ping","args":{"prototype":{"x":1}}}',
    ]) {
      const r = await rawHttp({
        port: info.port,
        method: 'POST',
        path: '/v1/actions/propose',
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: evil,
      });
      assert.equal(r.status, 400, 'expected 400 for poisoned JSON');
      assert.equal(r.json?.code, 'HTTP_PROTOTYPE_POLLUTION');
    }
    assert.equal(({}).polluted, undefined, 'Object.prototype must not be polluted');

    // 8. Agent cannot self-approve, deny, or issue grants via HTTP API
    const rPostGrant = await rawHttp({
      port: info.port,
      method: 'POST',
      path: '/v1/grants',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(rPostGrant.status, 405);

    const fakeId = 'a'.repeat(32);
    for (const p of ['/v1/approvals/' + fakeId + '/approve', '/v1/approvals/' + fakeId + '/deny']) {
      const r = await rawHttp({
        port: info.port,
        method: 'POST',
        path: p,
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(r.status, 404);
    }
  } finally {
    await srv.stop();
    rmSync(ws, { recursive: true, force: true });
  }
});

test('I-7: JS SDK rejects baseUrl with userinfo (username and/or password)', () => {
  for (const u of ['http://user:pass@127.0.0.1:8080', 'http://user@127.0.0.1:8080', 'http://:pass@127.0.0.1:8080']) {
    assert.throws(() => new OrimusuBrokerClient({ baseUrl: u, token: 'a'.repeat(64) }), TypeError, 'must reject ' + u);
  }
  assert.ok(new OrimusuBrokerClient({ baseUrl: 'http://127.0.0.1:8080', token: 'a'.repeat(64) }));
});

test('I-7: Python SDK rejects base_url with userinfo and ignores HTTP_PROXY/http_proxy/ALL_PROXY', async () => {
  const { ws } = setupWorkspace();
  const srv = createHttpSurfaceServer({ dir: ws, host: '127.0.0.1', port: 0 });
  const info = await srv.start();
  try {
    const code = [
      'import os, sys',
      'sys.path.insert(0, os.environ["REPO_ROOT"])',
      'from sdk.python.orimusu_broker import OrimusuBrokerClient',
      'for u in ["http://user:pass@127.0.0.1:8080", "http://user@127.0.0.1:8080", "http://:pass@127.0.0.1:8080"]:',
      '    try:',
      '        OrimusuBrokerClient(u, "a" * 64)',
      '        raise AssertionError("userinfo accepted: " + u)',
      '    except ValueError:',
      '        pass',
      'c = OrimusuBrokerClient(os.environ["BASE_URL"], os.environ["TOKEN"])',
      'h = c.health()',
      'assert h["ok"] is True and h["bind"] == "127.0.0.1", h',
      'print("PY_I7_OK")',
    ].join('\n');
    const dead = 'http://127.0.0.1:9';
    const r = await new Promise((resolve, reject) => {
      const child = spawn('python3', ['-B', '-c', code], {
        env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1', REPO_ROOT: ROOT, BASE_URL: info.url, TOKEN: srv.getToken(),
          HTTP_PROXY: dead, http_proxy: dead, ALL_PROXY: dead, all_proxy: dead, NO_PROXY: '', no_proxy: '' },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let out = '', err = '';
      child.stdout.on('data', (d) => (out += d));
      child.stderr.on('data', (d) => (err += d));
      child.on('error', reject);
      child.on('close', (c) => resolve({ c, out, err }));
    });
    assert.equal(r.c, 0, 'python I-7 check failed: ' + r.err);
    assert.match(r.out, /PY_I7_OK/);
  } finally {
    await srv.stop();
    rmSync(ws, { recursive: true, force: true });
  }
});
