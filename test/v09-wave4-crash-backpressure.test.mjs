import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  extractPublicWitnessKeyring,
  initSignedWitnessKeyring,
  initWitnessKeyring,
  verifyRotatedWitnessChain,
  verifySignedWitnessChainOffline,
} from '../src/security/witness-anchor.mjs';

function makeTmpDir(prefix) {
  const base = process.env.TMPDIR || tmpdir();
  return mkdtempSync(join(base, prefix));
}

function runChildScript(scriptPath, args = []) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString(); });
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.on('close', (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

describe('v0.9 Wave 4 Scope 4: Real OS Multi-Process Lock Contention & Key Rotation', () => {
  it('3. Multi-process concurrent stale-lock contention recovery: 0 double acquisitions', async () => {
    const dir = makeTmpDir('w4-stalelock-');
    try {
      const lockPath = join(dir, 'shared.lock');
      const counterPath = join(dir, 'counter.txt');
      writeFileSync(counterPath, '0');
      // Plant a stale lock owned by a guaranteed-dead PID
      writeFileSync(lockPath, JSON.stringify({ pid: 999999, host: 'dead-host', created_at: new Date(0).toISOString() }));

      const racerScript = join(dir, 'racer.mjs');
      writeFileSync(
        racerScript,
        [
          "import { readFileSync, writeFileSync } from 'node:fs';",
          `import { withProcessLock, sleepSyncMs } from ${JSON.stringify(join(process.cwd(), 'src/security/process-lock.mjs'))};`,
          "const [lockPath, counterPath] = process.argv.slice(2);",
          "for (let i = 0; i < 5; i++) {",
          "  withProcessLock(lockPath, () => {",
          "    const n = Number(readFileSync(counterPath, 'utf8').trim());",
          "    sleepSyncMs(5);",
          "    writeFileSync(counterPath, String(n + 1));",
          "  }, { timeoutMs: 15000 });",
          "}",
        ].join('\n'),
      );

      const workers = Array.from({ length: 6 }, () => runChildScript(racerScript, [lockPath, counterPath]));
      const results = await Promise.all(workers);
      for (const r of results) {
        assert.equal(r.code, 0, `racer failed: ${r.stderr}`);
      }
      // 6 processes x 5 increments = exactly 30 (proves 0 double lock acquisitions)
      assert.equal(Number(readFileSync(counterPath, 'utf8').trim()), 30);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('4. Concurrent multi-process key rotation alongside audit appends preserves chain integrity', async () => {
    const dir = makeTmpDir('w4-rot-race-');
    try {
      const hmacKr = join(dir, 'hmac-kr.json');
      const hmacLog = join(dir, 'hmac-log.jsonl');
      initWitnessKeyring(hmacKr);

      const edKr = join(dir, 'ed-kr.json');
      const edLog = join(dir, 'ed-log.jsonl');
      initSignedWitnessKeyring(edKr);

      const appenderScript = join(dir, 'appender.mjs');
      writeFileSync(
        appenderScript,
        [
          `import { appendRotatedWitnessEntry, appendSignedWitnessEntry } from ${JSON.stringify(join(process.cwd(), 'src/security/witness-anchor.mjs'))};`,
          "const [hmacLog, hmacKr, edLog, edKr, workerId] = process.argv.slice(2);",
          "for (let i = 0; i < 6; i++) {",
          "  appendRotatedWitnessEntry(hmacLog, hmacKr, { worker: workerId, i });",
          "  appendSignedWitnessEntry(edLog, edKr, { worker: workerId, i });",
          "}",
        ].join('\n'),
      );

      const rotatorScript = join(dir, 'rotator.mjs');
      writeFileSync(
        rotatorScript,
        [
          `import { rotateWitnessKey, rotateSignedWitnessKey } from ${JSON.stringify(join(process.cwd(), 'src/security/witness-anchor.mjs'))};`,
          `import { sleepSyncMs } from ${JSON.stringify(join(process.cwd(), 'src/security/process-lock.mjs'))};`,
          "const [hmacKr, edKr] = process.argv.slice(2);",
          "for (let i = 0; i < 3; i++) {",
          "  sleepSyncMs(15);",
          "  rotateWitnessKey(hmacKr, { reason: 'concurrent_rot_' + i });",
          "  rotateSignedWitnessKey(edKr, { reason: 'concurrent_rot_' + i });",
          "}",
        ].join('\n'),
      );

      const procs = [
        runChildScript(appenderScript, [hmacLog, hmacKr, edLog, edKr, 'w1']),
        runChildScript(appenderScript, [hmacLog, hmacKr, edLog, edKr, 'w2']),
        runChildScript(appenderScript, [hmacLog, hmacKr, edLog, edKr, 'w3']),
        runChildScript(rotatorScript, [hmacKr, edKr]),
      ];
      const results = await Promise.all(procs);
      for (const r of results) {
        assert.equal(r.code, 0, `concurrent rotation/append child failed: ${r.stderr}`);
      }

      const hmacChk = verifyRotatedWitnessChain(hmacLog, hmacKr);
      assert.equal(hmacChk.ok, true, `HMAC chain verification failed: ${hmacChk.reason}`);
      assert.equal(hmacChk.count, 18);
      assert.equal(hmacChk.keyring_epochs, 4);

      const pubKr = extractPublicWitnessKeyring(edKr);
      const edRotLines = readFileSync(edKr + '.rotations.jsonl', 'utf8').split('\n').filter(Boolean);
      const edLogLines = readFileSync(edLog, 'utf8').split('\n').filter(Boolean);
      const edChk = verifySignedWitnessChainOffline(edLogLines, pubKr, edRotLines);
      assert.equal(edChk.ok, true, `Ed25519 chain verification failed: ${edChk.reason}`);
      assert.equal(edChk.count, 18);
      assert.equal(edChk.keyring_epochs, 4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

});
