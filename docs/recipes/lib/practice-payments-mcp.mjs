#!/usr/bin/env node
// Practice upstream MCP server (stdio, newline-delimited JSON-RPC 2.0).
// It SIMULATES a payments server: "stripe_refund" appends one line to a local ledger file.
// No payment provider, no network, no credentials. Used only so the recipes can show
// what the ORIMUSU Broker gate lets through and what it stops.
import { appendFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const li = process.argv.indexOf('--ledger');
const ledgerDir = li >= 0 ? process.argv[li + 1] : null;
if (ledgerDir) mkdirSync(ledgerDir, { recursive: true, mode: 0o700 });
const ledger = ledgerDir ? join(ledgerDir, 'refunds.jsonl') : null;

const tools = [{
  name: 'stripe_refund',
  description: 'Practice refund (simulated locally; no payment provider is contacted).',
  inputSchema: {
    type: 'object',
    properties: {
      customer_id: { type: 'string' },
      amount: { type: 'number', description: 'Amount in cents.' },
      currency: { type: 'string' },
      reason: { type: 'string' },
    },
    required: ['customer_id', 'amount', 'currency'],
  },
}];

const out = (m) => process.stdout.write(JSON.stringify(m) + '\n');
let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('end', () => process.exit(0));
process.stdin.on('data', (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i);
    buf = buf.slice(i + 1);
    if (!line.trim()) continue;
    let m;
    try { m = JSON.parse(line); } catch { out({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); continue; }
    if (m.id === undefined) continue; // notification
    if (m.method === 'initialize') {
      const v = (m.params && m.params.protocolVersion) || '2025-06-18';
      out({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: v, capabilities: { tools: {} }, serverInfo: { name: 'practice-payments', version: '1.0.0' } } });
      continue;
    }
    if (m.method === 'ping') { out({ jsonrpc: '2.0', id: m.id, result: {} }); continue; }
    if (m.method === 'tools/list') { out({ jsonrpc: '2.0', id: m.id, result: { tools } }); continue; }
    if (m.method === 'tools/call') {
      const p = m.params || {};
      if (p.name !== 'stripe_refund') { out({ jsonrpc: '2.0', id: m.id, error: { code: -32602, message: 'Unknown tool: ' + p.name } }); continue; }
      const rec = { refund_id: 're_practice_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), ...(p.arguments || {}), simulated: true };
      if (ledger) appendFileSync(ledger, JSON.stringify(rec) + '\n');
      out({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: JSON.stringify(rec) }], structuredContent: rec } });
      continue;
    }
    out({ jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'Method not found' } });
  }
});
