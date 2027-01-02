// Grant v2 verification and persistent budget/usage ledger for the generic MCP gate (Phase 5A).
// Reuses src/grant.mjs (owner-signed Grant v2 verification only; never issues grants).
// Hard rule: a Grant v2 NEVER overrides an explicit DENY or persisted OWNER_DENIED.
import { randomIdHex } from '../id-random.mjs';
import { randomBytes } from 'node:crypto';
import { readdirSync, readFileSync, openSync, writeSync, fsyncSync, closeSync, existsSync, constants as FS } from 'node:fs';
import { dirname, join } from 'node:path';
import { parseGrantStatement, grantCovers, grantChain, GRANT_V2_NS, GRANT_LIMITS } from '../grant.mjs';
import { readGateFile, sshVerify } from './gate-core.mjs';
import { getPathValue } from './arg-policy.mjs';
import { safeMkdirSync } from '../safe-mkdir.mjs';
import { gateRestoreCutoff } from './gate-hmac-journal.mjs';

/** grants issued at or before a restore from backup are not honoured */
function restoreCutoff(P) {
  if (!P.hmacJournal) return 0;
  try { return gateRestoreCutoff(P); } catch { return Infinity; }
}

const GRANT_FILE_RE = /^[0-9a-f]{16,64}\.grant$/;

function readUsage(file) {
  if (!existsSync(file)) return { ok: true, rows: [] };
  let text;
  try {
    text = readGateFile(file, { max: 4 * 1024 * 1024 }).toString('utf8');
  } catch {
    return { ok: false, rows: [] };
  }
  const rows = [];
  for (const line of text.split('\n').filter(Boolean)) {
    try {
      const r = JSON.parse(line);
      if (!r || typeof r.at_ms !== 'number' || !Number.isFinite(r.at_ms) || typeof r.amount !== 'number' || !Number.isSafeInteger(r.amount) || r.amount < 1) {
        return { ok: false, rows: [] };
      }
      rows.push(r);
    } catch {
      return { ok: false, rows: [] };
    }
  }
  return { ok: true, rows: activeUsage(rows) };
}

/** the uses still charged: a release row cancels the earlier use it names */
export function activeUsage(rows) {
  const open = new Map(), out = [];
  for (const r of rows) {
    if (r.released === true) {
      const u = open.get(r.use_id);
      if (u) { open.delete(r.use_id); out.splice(out.indexOf(u), 1); }
      continue;
    }
    if (typeof r.use_id === 'string') open.set(r.use_id, r);
    out.push(r);
  }
  return out;
}

function appendUsage(file, rec) {
  const fd = openSync(file, FS.O_WRONLY | FS.O_APPEND | FS.O_CREAT | FS.O_NOFOLLOW, 0o600);
  try {
    const b = Buffer.from(JSON.stringify(rec) + '\n', 'utf8');
    let n = 0;
    while (n < b.length) n += writeSync(fd, b, n, b.length - n);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  const dfd = openSync(dirname(file), 'r');
  try { fsyncSync(dfd); } finally { closeSync(dfd); }
}

/** a signed Grant v2 stored under its own id, or null */
export function signedGrant(P, cfg, id) {
  const p = join(P.grants, id + '.grant');
  try {
    const bytes = readGateFile(p, { max: 8192 });
    const sigText = readGateFile(p + '.sig', { max: 16384 }).toString('utf8');
    const r = parseGrantStatement(bytes.toString('utf8'));
    if (!r.ok || r.g.v !== 2 || r.g.grant_id !== id) return null;
    return sshVerify({ signersBytes: cfg.owner_signers_bytes, principal: cfg.principal, ns: GRANT_V2_NS, bytes, sigText, scratchDir: P.scratch }) ? r.g : null;
  } catch { return null; }
}

function spendable(P, g, amount, nowMs, cutoffOf) {
    if (nowMs < g.issued_ms - GRANT_LIMITS.skew_ms || nowMs >= g.expires_ms || !(g.issued_ms > cutoffOf())) {
      return { code: 'GRANT_EXPIRED' };
    }
    if (amount > g.budget.max_per_op) {
      return { code: 'GRANT_MAX_PER_OP_EXCEEDED' };
    }

    safeMkdirSync(P.grantUsage, { mode: 0o700 });
    const usageFile = join(P.grantUsage, g.grant_id + '.jsonl');
    const u = readUsage(usageFile);
    if (!u.ok) {
      return { code: 'GRANT_USAGE_LEDGER_CORRUPT' };
    }

    const usedCount = u.rows.length;
    if (usedCount + 1 > g.max_uses) {
      return { code: 'GRANT_USES_EXCEEDED' };
    }

    const totalSpent = u.rows.reduce((acc, r) => acc + r.amount, 0);
    if (totalSpent + amount > g.budget.max_total) {
      return { code: 'GRANT_BUDGET_EXCEEDED' };
    }

    if (g.budget.per_window) {
      const winStart = nowMs - g.budget.per_window.window_s * 1000;
      const winSpent = u.rows.filter((r) => r.at_ms >= winStart).reduce((acc, r) => acc + r.amount, 0);
      if (winSpent + amount > g.budget.per_window.max_amount) {
        return { code: 'GRANT_WINDOW_EXCEEDED' };
      }
    }


    return { usedCount, totalSpent };
}

/**
 * Attempt to authorize and consume a signed Grant v2 for an MCP gate call.
 * Returns:
 *   { matched: true, grant_id, amount, remaining_total, remaining_uses }
 *   | { matched: false, fallback_reason: string|null, grant_id?: string }
 */
export function tryConsumeGateGrant({ P, cfg, server, tool, toolPolicy, args, args_sha256, risk = 'normal', nowMs = Date.now(), defer = false }) {
  if (cfg?.mode === 'shadow') return { matched: false, fallback_reason: null };
  const gcfg = toolPolicy?.grant;
  if (!gcfg || !existsSync(P.grants)) return { matched: false, fallback_reason: null };

  const targetRes = getPathValue(args, gcfg.target_path);
  if (!targetRes.found || typeof targetRes.value !== 'string' || !targetRes.value.length) {
    return { matched: false, fallback_reason: 'GRANT_TARGET_MISSING' };
  }
  const targetVal = targetRes.value;

  let amount = 1;
  if (gcfg.amount_path) {
    const amtRes = getPathValue(args, gcfg.amount_path);
    if (!amtRes.found || typeof amtRes.value !== 'number' || !Number.isSafeInteger(amtRes.value) || amtRes.value < 1) {
      return { matched: false, fallback_reason: 'GRANT_AMOUNT_INVALID' };
    }
    amount = amtRes.value;
  }

  let files = [];
  try {
    files = readdirSync(P.grants).filter((n) => GRANT_FILE_RE.test(n)).sort();
  } catch {
    return { matched: false, fallback_reason: null };
  }

  let fallbackReason = null;
  let fallbackGrantId = null;
  let cutoff = null;

  for (const name of files) {
    const gPath = join(P.grants, name);
    const sigPath = gPath + '.sig';
    if (!existsSync(sigPath)) continue;

    let bytes, sigText;
    try {
      bytes = readGateFile(gPath, { max: 8192 });
      sigText = readGateFile(sigPath, { max: 16384 }).toString('utf8');
    } catch {
      continue;
    }

    const parsed = parseGrantStatement(bytes.toString('utf8'));
    if (!parsed.ok || parsed.g.v !== 2) continue;
    const g = parsed.g;

    if (g.op_kind !== gcfg.op_kind) continue;
    if (!grantCovers(g, gcfg.target_kind, targetVal)) continue;

    // Verify owner SSH signature over exact grant statement bytes using in-memory signers
    if (!sshVerify({
      signersBytes: cfg.owner_signers_bytes,
      principal: cfg.principal,
      ns: GRANT_V2_NS,
      bytes,
      sigText,
      scratchDir: P.scratch,
    })) {
      fallbackReason = fallbackReason || 'GRANT_SIGNATURE_INVALID';
      fallbackGrantId = fallbackGrantId || g.grant_id;
      continue;
    }

    if (gcfg.unit && g.budget.unit !== gcfg.unit) {
      fallbackReason = 'GRANT_UNIT_MISMATCH';
      fallbackGrantId = g.grant_id;
      continue;
    }
    if (gcfg.metric && g.budget.metric !== gcfg.metric) {
      fallbackReason = 'GRANT_METRIC_MISMATCH';
      fallbackGrantId = g.grant_id;
      continue;
    }
    if (risk === 'HIGH' && g.allow_high_risk !== true) {
      fallbackReason = 'GRANT_HIGH_RISK_NOT_ALLOWED';
      fallbackGrantId = g.grant_id;
      continue;
    }
    let chain = [g];
    if (g.parent_grant_id !== undefined) {
      const c = grantChain(g, (id) => signedGrant(P, cfg, id));
      if (c.code) {
        fallbackReason = c.code;
        fallbackGrantId = g.grant_id;
        continue;
      }
      chain = c.chain;
    }
    let own = null, refused = null;
    for (const x of chain) {
      own = spendable(P, x, amount, nowMs, () => (cutoff ??= restoreCutoff(P)));
      if (own.code) { refused = own.code; break; }
    }
    if (refused) {
      fallbackReason = refused;
      fallbackGrantId = g.grant_id;
      continue;
    }
    const { usedCount, totalSpent } = own;

    // Consume budget; with defer the caller commits it once the key is taken
    const use = {
      at: new Date(nowMs).toISOString(),
      at_ms: nowMs,
      server,
      tool,
      target: targetVal,
      amount,
      args_sha256,
      use_id: randomIdHex(12),
    };
    const written = [];
    const release = () => { for (const f of written.splice(0)) { try { appendUsage(f, { at: new Date().toISOString(), at_ms: Date.now(), amount, use_id: use.use_id, released: true }); } catch {} } };
    const commit = () => {
      try { for (const x of chain) { const f = join(P.grantUsage, x.grant_id + '.jsonl'); appendUsage(f, x === g ? use : { ...use, via: g.grant_id }); written.push(f); } }
      catch (e) { release(); throw e; }
    };
    if (!defer) commit();

    return {
      matched: true,
      ...(defer ? { commit, release } : {}),
      grant_id: g.grant_id,
      amount,
      remaining_total: g.budget.max_total - (totalSpent + amount),
      remaining_uses: g.max_uses - (usedCount + 1),
    };
  }

  return { matched: false, fallback_reason: fallbackReason, ...(fallbackGrantId ? { grant_id: fallbackGrantId } : {}) };
}
