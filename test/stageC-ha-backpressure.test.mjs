import test from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { rmSync } from 'node:fs';
import { join } from 'node:path';
import { createInFlightLimit, MAX_IN_FLIGHT } from '../src/security/backpressure.mjs';
import { sockDir } from './helpers/sock-dir.mjs';
import { brokerDir, startBroker } from './rig.mjs';

test('C-3.1 the in-flight limit counts slots', () => {
  const l = createInFlightLimit();
  for (let i = 1; i < MAX_IN_FLIGHT; i++) assert.equal(l.take(), true);
  assert.deepEqual([l.take(), l.take()], [true, false]);
  l.release();
  assert.equal(l.take(), true);
});

test('C-3.1 the Broker socket refuses operations beyond the in-flight limit and keeps other traffic flowing', async () => {
  const base = sockDir('bo-', 12);
  const d = brokerDir(base, { port: 9 });
  const sock = join(base, 'b.sock');
  const b = await startBroker(base, d, sock, join(base, 'b.ready'));
  const c = connect(sock);
  try {
    const got = []; let buf = ''; const waiters = [];
    c.setEncoding('utf8');
    c.on('data', (x) => { buf += x; let i; while ((i = buf.indexOf('\n')) >= 0) { got.push(JSON.parse(buf.slice(0, i))); buf = buf.slice(i + 1); } for (const w of [...waiters]) w(); });
    const until = (n) => new Promise((res, rej) => { const t = setTimeout(() => rej(Error('timeout at ' + got.length)), 15000);
      const w = () => { if (got.length >= n) { clearTimeout(t); waiters.splice(waiters.indexOf(w), 1); res(); } }; waiters.push(w); w(); });
    c.write(JSON.stringify({ id: 0, op: 'health' }) + '\n');
    await until(1);
    assert.equal(got[0].ok, true);
    const n = MAX_IN_FLIGHT + 6;
    let batch = '';
    for (let i = 1; i <= n; i++) batch += JSON.stringify({ id: i, op: 'actuate_prepare' }) + '\n';
    batch += JSON.stringify({ id: n + 1, op: 'health' }) + '\n';
    c.write(batch);
    await until(n + 2);
    const burst = got.slice(1, n + 1);
    assert.deepEqual(burst.map((x) => x.id), Array.from({ length: n }, (_, i) => i + 1), 'answers stay in order');
    assert.deepEqual(burst.slice(0, MAX_IN_FLIGHT).map((x) => x.error), Array(MAX_IN_FLIGHT).fill('ACTUATORS_NOT_CONFIGURED'));
    assert.deepEqual(burst.slice(MAX_IN_FLIGHT).map((x) => x.error), Array(6).fill('BROKER_OVERLOADED'));
    assert.equal(got[n + 1].ok, true, 'health is not limited');
    c.write(JSON.stringify({ id: 'after', op: 'actuate_prepare' }) + '\n');
    await until(n + 3);
    assert.equal(got[n + 2].error, 'ACTUATORS_NOT_CONFIGURED', 'slots were released');
    // long-lived clients that poll one request at a time never fill the limit
    const clients = Array.from({ length: MAX_IN_FLIGHT + 16 }, () => connect(sock));
    try {
      await Promise.all(clients.map(async (s) => {
        s.setEncoding('utf8');
        let rb = '', next;
        s.on('data', (x) => { rb += x; const i = rb.indexOf('\n'); if (i >= 0) { const m = JSON.parse(rb.slice(0, i)); rb = rb.slice(i + 1); next(m); } });
        for (let k = 0; k < 3; k++) {
          const m = await new Promise((res) => { next = res; s.write(JSON.stringify({ id: k, op: 'actuate_status' }) + '\n'); });
          assert.equal(m.error, 'ACTUATORS_NOT_CONFIGURED');
        }
      }));
      c.write(JSON.stringify({ id: 'idle', op: 'actuate_prepare' }) + '\n');
      await until(n + 4);
      assert.equal(got[n + 3].error, 'ACTUATORS_NOT_CONFIGURED', 'idle connections hold no slot');
    } finally { for (const s of clients) s.destroy(); }
  } finally { c.destroy(); b.child.kill('SIGKILL'); await b.exited; rmSync(base, { recursive: true, force: true }); }
});
