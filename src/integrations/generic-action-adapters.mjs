// ORIMUSU Broker v0.9 Wave 2: Generic Production Action Contracts
// Provides zero-dependency, fail-closed execution boundaries for:
// 1. GenericHttpActionAdapter (standard HTTP/REST & Webhook):
//    - Fail-closed SSRF guard (loopback, RFC1918, link-local/metadata, IPv6 ULA/link-local, IPv4-mapped IPv6)
//    - DNS lookup resolution check + IP pinning (prevents DNS rebinding)
//    - Explicit redirect blocking (3xx rejected fail-closed)
//    - Host / method / path-prefix allowlists, hard timeout, response byte cap, automatic Idempotency-Key
//    - Standard TxCoordinator-compatible execute() + independent readBack()
// 2. GenericLocalToolAdapter (local / internal CLI tools):
//    - Strict execFile (shell: false), explicit absolute-path binary allowlist, argv[] validation
//    - Strict environment variable allowlist (prevents secret env leakage)
//    - Hard timeout (SIGKILL), stdout/stderr byte cap, deterministic readBack()
import { spawn } from 'node:child_process';
import { lookup as dnsLookupDefault } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { isAbsolute } from 'node:path';

function makeAdapterError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

function parseIpv4Octets(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return null;
  return nums;
}

function parseIpv6Groups(ip) {
  let lower = ip.toLowerCase();
  // Convert trailing embedded IPv4 dotted-quad into two 16-bit hex groups
  if (lower.includes('.')) {
    const lastColon = lower.lastIndexOf(':');
    if (lastColon === -1) return null;
    const v4Part = lower.slice(lastColon + 1);
    const oct = parseIpv4Octets(v4Part);
    if (!oct) return null;
    const hi = ((oct[0] << 8) | oct[1]).toString(16);
    const lo = ((oct[2] << 8) | oct[3]).toString(16);
    lower = lower.slice(0, lastColon + 1) + hi + ':' + lo;
  }

  const dblParts = lower.split('::');
  if (dblParts.length > 2) return null;

  let rawGroups;
  if (dblParts.length === 2) {
    const left = dblParts[0] ? dblParts[0].split(':') : [];
    const right = dblParts[1] ? dblParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    rawGroups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    rawGroups = lower.split(':');
    if (rawGroups.length !== 8) return null;
  }

  if (rawGroups.length !== 8) return null;
  const groups = new Array(8);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(rawGroups[i])) return null;
    groups[i] = parseInt(rawGroups[i], 16);
  }
  return groups;
}

function groupsToIpv4(hi, lo) {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/**
 * Determine whether an IPv4 or IPv6 address is blocked by SSRF policy.
 * Default is strictly Fail-Closed for all private, loopback, link-local, metadata, and reserved ranges.
 * Setting allowLoopbackForTest: true ONLY exempts 127.0.0.0/8 and ::1 (never RFC1918 or 169.254.0.0/16).
 */
export function isBlockedSsrfIp(ip, { allowLoopbackForTest = false } = {}) {
  if (typeof ip !== 'string' || !ip.trim()) return true;
  const clean = ip.trim().replace(/^\[|\]$/g, '').split('%')[0];
  const ver = isIP(clean);
  if (ver === 0) return true; // Fail closed on unparseable IP

  if (ver === 4) {
    const oct = parseIpv4Octets(clean);
    if (!oct) return true;
    const [a, b, c] = oct;
    if (a === 127) return !allowLoopbackForTest; // Loopback 127.0.0.0/8
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // RFC1918 10.0.0.0/8
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918 172.16.0.0/12
    if (a === 192 && b === 0 && c === 0) return true; // IANA Special-Purpose 192.0.0.0/24 (RFC 6890)
    if (a === 192 && b === 168) return true; // RFC1918 192.168.0.0/16
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking 198.18.0.0/15 (RFC 2544)
    if (a === 169 && b === 254) return true; // Link-local & cloud metadata 169.254.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  // IPv6: normalize to 8 x 16-bit integers so no compressed/expanded/embedded-IPv4 form can bypass checks
  const g = parseIpv6Groups(clean);
  if (!g) return true; // Fail closed on any malformed IPv6
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g;

  // Unspecified ::/128
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 0) {
    return true;
  }
  // Loopback ::1/128
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1) {
    return !allowLoopbackForTest;
  }
  // IPv4-mapped ::ffff:0:0/96
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isBlockedSsrfIp(groupsToIpv4(g6, g7), { allowLoopbackForTest });
  }
  // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return isBlockedSsrfIp(groupsToIpv4(g6, g7), { allowLoopbackForTest });
  }
  // Deprecated IPv4-compatible ::/96 (RFC 4291) — check embedded IPv4 and block private/reserved
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return isBlockedSsrfIp(groupsToIpv4(g6, g7), { allowLoopbackForTest });
  }
  // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return isBlockedSsrfIp(groupsToIpv4(g6, g7), { allowLoopbackForTest });
  }
  // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) {
    return true;
  }
  // Link-local fe80::/10
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // Deprecated site-local fec0::/10
  if ((g0 & 0xffc0) === 0xfec0) return true;
  // Unique local fc00::/7
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // Multicast ff00::/8
  if ((g0 & 0xff00) === 0xff00) return true;
  // Discard-only 100::/64 (RFC 6666)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  // Documentation 2001:db8::/32 (RFC 3849)
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  // Teredo tunneling 2001::/32 (RFC 4380)
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  // 6to4 2002::/16 (RFC 3056) — embeds IPv4 in g1:g2
  if (g0 === 0x2002) {
    return isBlockedSsrfIp(groupsToIpv4(g1, g2), { allowLoopbackForTest });
  }
  return false;
}

/**
 * Resolve and validate target URL against host/method/path allowlists and SSRF policy.
 * Returns pinned IP address and family so the HTTP request cannot suffer DNS rebinding.
 */
export async function validateHttpTarget({
  url,
  method = 'POST',
  allowedHosts = [],
  allowedMethods = ['POST', 'PUT', 'PATCH', 'DELETE'],
  allowedPathPrefixes = ['/'],
  allowHttpForTest = false,
  allowLoopbackForTest = false,
  dnsLookup = dnsLookupDefault,
}) {
  if (!Array.isArray(allowedHosts) || allowedHosts.length === 0) {
    throw makeAdapterError('HTTP_HOST_ALLOWLIST_REQUIRED', 'allowedHosts must be a non-empty allowlist');
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw makeAdapterError('HTTP_INVALID_URL', 'Invalid target URL');
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'https:' && !(allowHttpForTest && proto === 'http:')) {
    throw makeAdapterError('HTTP_SCHEME_BLOCKED', `Disallowed URL scheme: ${proto}`, { scheme: proto });
  }
  if (parsed.username || parsed.password) {
    throw makeAdapterError('HTTP_CREDENTIALS_IN_URL_BLOCKED', 'Userinfo credentials in URL are forbidden');
  }

  const upperMethod = String(method || '').toUpperCase();
  const normMethods = allowedMethods.map((m) => String(m).toUpperCase());
  if (!normMethods.includes(upperMethod)) {
    throw makeAdapterError('HTTP_METHOD_NOT_ALLOWED', `HTTP method not allowed: ${upperMethod}`, { method: upperMethod });
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const normHosts = allowedHosts.map((h) => String(h).toLowerCase().replace(/^\[|\]$/g, ''));
  if (!normHosts.includes(hostname)) {
    throw makeAdapterError('HTTP_HOST_NOT_ALLOWED', `Host not in allowlist: ${hostname}`, { hostname });
  }

  if (parsed.pathname.includes('..') || /[\r\n\0]/.test(parsed.pathname)) {
    throw makeAdapterError('HTTP_PATH_NOT_ALLOWED', 'Path traversal or control characters rejected');
  }
  const pathAllowed = allowedPathPrefixes.some((prefix) => {
    if (typeof prefix !== 'string' || !prefix.startsWith('/')) return false;
    if (prefix === '/') return true;
    if (prefix.endsWith('/')) return parsed.pathname.startsWith(prefix);
    return parsed.pathname === prefix || parsed.pathname.startsWith(prefix + '/');
  });
  if (!pathAllowed) {
    throw makeAdapterError('HTTP_PATH_NOT_ALLOWED', `Path not in allowlist: ${parsed.pathname}`, { pathname: parsed.pathname });
  }

  // Direct IP literal or DNS resolution -> check EVERY resolved address against SSRF rules
  const ipVer = isIP(hostname);
  if (ipVer !== 0) {
    if (isBlockedSsrfIp(hostname, { allowLoopbackForTest })) {
      throw makeAdapterError('SSRF_IP_BLOCKED', `Target IP blocked by SSRF policy: ${hostname}`, { ip: hostname });
    }
    return { parsed, method: upperMethod, pinnedAddress: hostname, pinnedFamily: ipVer };
  }

  let resolved;
  try {
    resolved = await dnsLookup(hostname, { all: true });
  } catch (err) {
    throw makeAdapterError('HTTP_DNS_LOOKUP_FAILED', `DNS resolution failed for ${hostname}`, { reason: err?.code || 'DNS_ERROR' });
  }
  const records = Array.isArray(resolved) ? resolved : [resolved];
  if (records.length === 0) {
    throw makeAdapterError('HTTP_DNS_LOOKUP_FAILED', `DNS returned no records for ${hostname}`);
  }
  for (const rec of records) {
    if (!rec || isBlockedSsrfIp(rec.address, { allowLoopbackForTest })) {
      throw makeAdapterError('SSRF_DNS_IP_BLOCKED', `Resolved IP blocked by SSRF policy: ${rec?.address || 'unknown'}`, {
        hostname,
        ip: rec?.address || null,
      });
    }
  }
  return {
    parsed,
    method: upperMethod,
    pinnedAddress: records[0].address,
    pinnedFamily: records[0].family || isIP(records[0].address),
  };
}

function performPinnedHttpRequest({
  parsed,
  method,
  pinnedAddress,
  pinnedFamily,
  headers = {},
  bodyStr = null,
  timeoutMs = 10_000,
  maxResponseBytes = 1_048_576,
}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const mod = parsed.protocol === 'https:' ? https : http;
    const effectiveTimeoutMs = Math.max(10, Number(timeoutMs) || 10_000);
    let settled = false;
    let activeRes = null;
    let wallTimer = null;
    const done = (fn, val) => {
      if (settled) return;
      settled = true;
      if (wallTimer) {
        clearTimeout(wallTimer);
        wallTimer = null;
      }
      fn(val);
    };

    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method,
        headers,
        lookup: (_host, opts, cb) => {
          if (typeof opts === 'function') {
            opts(null, pinnedAddress, pinnedFamily);
            return;
          }
          if (opts && opts.all) {
            cb(null, [{ address: pinnedAddress, family: pinnedFamily }]);
            return;
          }
          cb(null, pinnedAddress, pinnedFamily);
        },
      },
      (res) => {
        activeRes = res;
        const statusCode = res.statusCode || 0;
        if (statusCode >= 300 && statusCode < 400) {
          res.resume();
          req.destroy();
          done(
            rejectPromise,
            makeAdapterError('HTTP_REDIRECT_BLOCKED', `Redirect response ${statusCode} blocked fail-closed`, {
              statusCode,
            })
          );
          return;
        }
        const chunks = [];
        let totalBytes = 0;
        res.on('data', (chunk) => {
          totalBytes += chunk.length;
          if (totalBytes > maxResponseBytes) {
            res.destroy();
            req.destroy();
            done(
              rejectPromise,
              makeAdapterError('RESPONSE_SIZE_EXCEEDED', `Response exceeded maxResponseBytes (${maxResponseBytes})`, {
                maxResponseBytes,
              })
            );
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          done(resolvePromise, {
            statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
        res.on('error', (err) => {
          done(rejectPromise, makeAdapterError('HTTP_RESPONSE_ERROR', err.message || 'Response stream error', { cause: err.code }));
        });
      }
    );

    const triggerTimeout = () => {
      const err = makeAdapterError('HTTP_TIMEOUT', `HTTP request timed out after ${effectiveTimeoutMs}ms`, {
        timeoutMs: effectiveTimeoutMs,
      });
      if (activeRes) {
        try { activeRes.destroy(err); } catch {}
      }
      try { req.destroy(err); } catch {}
      done(rejectPromise, err);
    };
    wallTimer = setTimeout(triggerTimeout, effectiveTimeoutMs);
    req.setTimeout(effectiveTimeoutMs, triggerTimeout);
    req.on('error', (err) => {
      if (err && err.code && String(err.code).startsWith('HTTP_')) {
        done(rejectPromise, err);
      } else {
        done(rejectPromise, makeAdapterError('HTTP_NETWORK_ERROR', err?.message || 'HTTP network error', { cause: err?.code }));
      }
    });
    if (bodyStr !== null && bodyStr !== undefined) {
      req.write(bodyStr);
    }
    req.end();
  });
}

/**
 * Generic HTTP/REST & Webhook action adapter compatible with TxCoordinator.
 */
export class GenericHttpActionAdapter {
  constructor({
    baseUrl,
    allowedHosts,
    allowedMethods = ['POST', 'PUT', 'PATCH', 'DELETE'],
    allowedPathPrefixes = ['/'],
    allowHttpForTest = false,
    allowLoopbackForTest = false,
    timeoutMs = 10_000,
    maxResponseBytes = 1_048_576,
    staticHeaders = {},
    readBackPathBuilder = null,
    parseReadBack = null,
    dnsLookup = dnsLookupDefault,
  }) {
    if (!baseUrl || typeof baseUrl !== 'string') {
      throw makeAdapterError('INVALID_CONFIG', 'baseUrl is required');
    }
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.allowedHosts = allowedHosts;
    this.allowedMethods = allowedMethods;
    this.allowedPathPrefixes = allowedPathPrefixes;
    this.allowHttpForTest = Boolean(allowHttpForTest);
    this.allowLoopbackForTest = Boolean(allowLoopbackForTest);
    this.timeoutMs = Number(timeoutMs) || 10_000;
    this.maxResponseBytes = Number(maxResponseBytes) || 1_048_576;
    this.staticHeaders = { ...staticHeaders };
    this.readBackPathBuilder = readBackPathBuilder;
    this.parseReadBack = parseReadBack;
    this.dnsLookup = dnsLookup;
  }

  async execute({ idempotency_key, target = '', args = {} }) {
    const method = String(args.method || 'POST').toUpperCase();
    const relPath = String(args.path || target || '/');
    const fullUrl = relPath.startsWith('http://') || relPath.startsWith('https://')
      ? relPath
      : this.baseUrl + (relPath.startsWith('/') ? relPath : '/' + relPath);

    const validated = await validateHttpTarget({
      url: fullUrl,
      method,
      allowedHosts: this.allowedHosts,
      allowedMethods: this.allowedMethods,
      allowedPathPrefixes: this.allowedPathPrefixes,
      allowHttpForTest: this.allowHttpForTest,
      allowLoopbackForTest: this.allowLoopbackForTest,
      dnsLookup: this.dnsLookup,
    });

    const bodyPayload = args.body !== undefined ? args.body : args;
    const bodyStr = typeof bodyPayload === 'string' ? bodyPayload : JSON.stringify(bodyPayload);
    const headers = {
      'content-type': 'application/json',
      'content-length': String(Buffer.byteLength(bodyStr, 'utf8')),
      'idempotency-key': String(idempotency_key),
      ...this.staticHeaders,
    };

    const res = await performPinnedHttpRequest({
      ...validated,
      headers,
      bodyStr,
      timeoutMs: this.timeoutMs,
      maxResponseBytes: this.maxResponseBytes,
    });

    let json = null;
    try { json = JSON.parse(res.body); } catch {}

    if (res.statusCode >= 200 && res.statusCode < 300) {
      return {
        ok: true,
        statusCode: res.statusCode,
        external_tx_id: (json && (json.id || json.external_tx_id)) || `http-${idempotency_key}`,
        body: json ?? res.body,
      };
    }
    if (res.statusCode >= 400 && res.statusCode < 500 && res.statusCode !== 408 && res.statusCode !== 429) {
      return {
        ok: false,
        definite_not_executed: true,
        code: `HTTP_${res.statusCode}`,
        statusCode: res.statusCode,
        reason: 'Upstream client error (definite non-execution)',
      };
    }
    // 5xx / 408 / 429 -> ambiguous outcome -> throw so TxCoordinator holds reservation as UNKNOWN
    throw makeAdapterError(`HTTP_${res.statusCode}`, `Ambiguous upstream HTTP status: ${res.statusCode}`, {
      statusCode: res.statusCode,
    });
  }

  async readBack(idempotency_key) {
    if (typeof this.readBackPathBuilder !== 'function') {
      throw makeAdapterError('READBACK_NOT_CONFIGURED', 'readBackPathBuilder is required for HTTP readBack');
    }
    const relPath = this.readBackPathBuilder({ idempotency_key });
    const fullUrl = relPath.startsWith('http://') || relPath.startsWith('https://')
      ? relPath
      : this.baseUrl + (relPath.startsWith('/') ? relPath : '/' + relPath);

    const validated = await validateHttpTarget({
      url: fullUrl,
      method: 'GET',
      allowedHosts: this.allowedHosts,
      allowedMethods: ['GET'],
      allowedPathPrefixes: this.allowedPathPrefixes,
      allowHttpForTest: this.allowHttpForTest,
      allowLoopbackForTest: this.allowLoopbackForTest,
      dnsLookup: this.dnsLookup,
    });

    const res = await performPinnedHttpRequest({
      ...validated,
      headers: { ...this.staticHeaders },
      bodyStr: null,
      timeoutMs: this.timeoutMs,
      maxResponseBytes: this.maxResponseBytes,
    });

    let json = null;
    try { json = JSON.parse(res.body); } catch {}

    if (typeof this.parseReadBack === 'function') {
      return this.parseReadBack(json, res.statusCode, idempotency_key);
    }
    if (res.statusCode === 404) {
      return { ok: true, executed: false, idempotency_key };
    }
    if (res.statusCode >= 200 && res.statusCode < 300 && json && json.executed === true) {
      return {
        ok: true,
        executed: true,
        idempotency_key,
        external_tx_id: json.external_tx_id || json.id || null,
      };
    }
    return { ok: false, executed: false, idempotency_key };
  }
}

/**
 * Generic Local / Internal Tool Adapter compatible with TxCoordinator.
 * Strictly forbids shell interpolation (execFile + shell: false + explicit absolute binary allowlist + strict env allowlist).
 */
export class GenericLocalToolAdapter {
  constructor({
    allowedBinaries,
    inheritedEnvKeys = null,
    allowedEnvKeys = ['PATH', 'LANG', 'LC_ALL'],
    allowedArgEnvKeys = [],
    allowedExtraEnvKeys = [],
    timeoutMs = 10_000,
    maxOutputBytes = 65_536,
    cwd = undefined,
    readBackBuilder = null,
  }) {
    if (!Array.isArray(allowedBinaries) || allowedBinaries.length === 0) {
      throw makeAdapterError('TOOL_ALLOWLIST_REQUIRED', 'allowedBinaries must be a non-empty array of absolute paths');
    }
    for (const bin of allowedBinaries) {
      if (typeof bin !== 'string' || !isAbsolute(bin) || bin.includes('\0')) {
        throw makeAdapterError('TOOL_BINARY_MUST_BE_ABSOLUTE', `Allowed binary must be an absolute path: ${bin}`);
      }
    }
    this.allowedBinaries = new Set(allowedBinaries);
    // Read-only keys inherited from parent process.env (PATH is inherited read-only, never overridable via args.env by default)
    this.inheritedEnvKeys = new Set(inheritedEnvKeys !== null ? inheritedEnvKeys : allowedEnvKeys);
    // Explicitly opt-in keys that callers may supply/override via args.env (default empty -> Fail-Closed)
    this.allowedArgEnvKeys = new Set([...(allowedArgEnvKeys || []), ...(allowedExtraEnvKeys || [])]);
    this.timeoutMs = Math.max(20, Number(timeoutMs) || 10_000);
    this.maxOutputBytes = Math.max(256, Number(maxOutputBytes) || 65_536);
    this.cwd = cwd;
    this.readBackBuilder = readBackBuilder;
  }

  _buildSafeEnv(extraEnv = {}) {
    const out = {};
    for (const key of this.inheritedEnvKeys) {
      if (Object.hasOwn(process.env, key) && process.env[key] !== undefined) {
        out[key] = String(process.env[key]);
      }
    }
    if (extraEnv && typeof extraEnv === 'object') {
      for (const [k, v] of Object.entries(extraEnv)) {
        if (!this.allowedArgEnvKeys.has(k)) {
          throw makeAdapterError('TOOL_ENV_KEY_BLOCKED', `Environment variable override not allowed: ${k}`, { key: k });
        }
        out[k] = String(v);
      }
    }
    return out;
  }

  _runBinary({ binary, argv = [], env = {} }) {
    if (typeof binary !== 'string' || !this.allowedBinaries.has(binary)) {
      throw makeAdapterError('TOOL_BINARY_NOT_ALLOWED', `Binary not in allowlist: ${binary}`, { binary });
    }
    if (!Array.isArray(argv) || argv.some((a) => typeof a !== 'string' || a.includes('\0'))) {
      throw makeAdapterError('TOOL_ARGV_INVALID', 'argv must be an array of strings without null bytes');
    }
    const safeEnv = this._buildSafeEnv(env);

    return new Promise((resolvePromise, rejectPromise) => {
      const child = spawn(binary, argv, {
        shell: false,
        detached: true,
        cwd: this.cwd,
        env: safeEnv,
        stdio: ['ignore', 'pipe', 'pipe'],
      });

      let settled = false;
      let timedOut = false;
      let outputExceeded = false;
      const stdoutChunks = [];
      const stderrChunks = [];
      let stdoutBytes = 0;
      let stderrBytes = 0;

      const killProcessGroup = () => {
        if (child.pid) {
          try { process.kill(-child.pid, 'SIGKILL'); } catch {}
        }
        try { child.kill('SIGKILL'); } catch {}
      };

      const finish = (fn, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn(val);
      };

      const timer = setTimeout(() => {
        timedOut = true;
        killProcessGroup();
      }, this.timeoutMs);

      child.stdout.on('data', (chunk) => {
        stdoutBytes += chunk.length;
        if (stdoutBytes > this.maxOutputBytes) {
          outputExceeded = true;
          killProcessGroup();
          return;
        }
        stdoutChunks.push(chunk);
      });

      child.stderr.on('data', (chunk) => {
        stderrBytes += chunk.length;
        if (stderrBytes > this.maxOutputBytes) {
          outputExceeded = true;
          killProcessGroup();
          return;
        }
        stderrChunks.push(chunk);
      });

      child.on('error', (err) => {
        killProcessGroup();
        finish(resolvePromise, {
          ok: false,
          exitCode: 1,
          stdout: Buffer.concat(stdoutChunks).toString('utf8'),
          stderr: Buffer.concat(stderrChunks).toString('utf8') || err.message || '',
        });
      });

      child.on('close', (code, signal) => {
        if (timedOut) {
          killProcessGroup();
          finish(
            rejectPromise,
            makeAdapterError('TOOL_EXEC_TIMEOUT', `Local tool timed out after ${this.timeoutMs}ms`, {
              timeoutMs: this.timeoutMs,
            }),
          );
          return;
        }
        if (outputExceeded) {
          killProcessGroup();
          finish(
            rejectPromise,
            makeAdapterError('TOOL_OUTPUT_EXCEEDED', `Local tool output exceeded ${this.maxOutputBytes} bytes`, {
              maxOutputBytes: this.maxOutputBytes,
            }),
          );
          return;
        }
        const stdout = Buffer.concat(stdoutChunks).toString('utf8');
        const stderr = Buffer.concat(stderrChunks).toString('utf8');
        if (code === 0 && !signal) {
          finish(resolvePromise, { ok: true, exitCode: 0, stdout, stderr });
          return;
        }
        finish(resolvePromise, {
          ok: false,
          exitCode: typeof code === 'number' ? code : 1,
          stdout,
          stderr,
        });
      });
    });
  }

  async execute({ idempotency_key, args = {} }) {
    const res = await this._runBinary({
      binary: args.binary,
      argv: args.argv || [],
      env: args.env || {},
    });
    if (!res.ok) {
      return {
        ok: false,
        definite_not_executed: res.exitCode === 2,
        code: `TOOL_EXIT_${res.exitCode}`,
        stdout: res.stdout,
        stderr: res.stderr,
      };
    }
    let parsed = null;
    try { parsed = JSON.parse(res.stdout); } catch {}
    return {
      ok: true,
      external_tx_id: (parsed && parsed.external_tx_id) || `tool-${idempotency_key}`,
      stdout: res.stdout,
      stderr: res.stderr,
      parsed,
    };
  }

  async readBack(idempotency_key) {
    if (typeof this.readBackBuilder !== 'function') {
      throw makeAdapterError('READBACK_NOT_CONFIGURED', 'readBackBuilder is required for local tool readBack');
    }
    const spec = this.readBackBuilder({ idempotency_key });
    const res = await this._runBinary({
      binary: spec.binary,
      argv: spec.argv || [],
      env: spec.env || {},
    });
    if (!res.ok) {
      return { ok: false, executed: false, idempotency_key };
    }
    let parsed = null;
    try { parsed = JSON.parse(res.stdout); } catch {}
    if (!parsed || typeof parsed.executed !== 'boolean') {
      return { ok: false, executed: false, idempotency_key };
    }
    return {
      ok: true,
      executed: parsed.executed,
      idempotency_key,
      external_tx_id: parsed.external_tx_id || null,
    };
  }
}
