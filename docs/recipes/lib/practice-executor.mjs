// Practice executor for "guard http-serve --executor" (loopback HTTP API).
// SIMULATED payments ledger on the local disk. No payment provider, no network, no credentials.
// execute() records the refund; readback() independently re-reads the ledger and reports MATCH / MISMATCH.
import { appendFileSync, readFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const LEDGER = process.env.ORIMUSU_PRACTICE_LEDGER || join(dirname(fileURLToPath(import.meta.url)), 'http-ledger.jsonl');
mkdirSync(dirname(LEDGER), { recursive: true, mode: 0o700 });
const readLedger = () => (existsSync(LEDGER) ? readFileSync(LEDGER, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []);

export async function execute({ server, tool, args }) {
  const rec = { id: 'rf_practice_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), server, tool, ...args, simulated: true };
  appendFileSync(LEDGER, JSON.stringify(rec) + '\n');
  return { result: rec };
}

export async function readback({ args, execResult }) {
  const hit = readLedger().find((r) => r.id === execResult.id && r.customer_id === args.customer_id && r.amount === args.amount && r.currency === args.currency);
  return hit ? { status: 'MATCH', observed: hit } : { status: 'MISMATCH' };
}
