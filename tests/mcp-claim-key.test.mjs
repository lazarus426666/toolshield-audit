import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

function req(path, options = {}) { return new Request(`https://app.toolshield-audit.workers.dev${path}`, options); }
function kvEnv() { return { AUDIT_KV: { store: new Map(), async get(k){ return this.store.get(k) ?? null; }, async put(k,v){ this.store.set(k,v); } } }; }
function mcpCall(id, name, args) {
  return req('/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }) });
}

test('tools/list in all mode includes claim_pro_key with required session_id', async () => {
  const res = await handleRequest(req('/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) }));
  assert.equal(res.status, 200);
  const data = await res.json();
  const tool = data.result.tools.find((entry) => entry.name === 'claim_pro_key');
  assert.ok(tool);
  assert.deepEqual(tool.inputSchema.required, ['session_id']);
});

test('claim_pro_key malformed session_id returns HTTP 400 and -32602', async () => {
  const res = await handleRequest(mcpCall(2, 'claim_pro_key', { session_id: 'nope' }), kvEnv());
  assert.equal(res.status, 400);
  const data = await res.json();
  assert.equal(data.error.code, -32602);
});

test('claim_pro_key paid session returns api_key and writes pro_key entry', async () => {
  const env = kvEnv();
  const sessionId = 'cs_test_12345678901234567890';
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    assert.equal(String(url), `https://api.stripe.com/v1/checkout/sessions/${sessionId}`);
    return new Response(JSON.stringify({ status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
  };
  try {
    const res = await handleRequest(mcpCall(3, 'claim_pro_key', { session_id: sessionId }), env);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.result.ok, true);
    assert.match(data.result.api_key, /^ts_live_/);
    const kvEntries = [...env.AUDIT_KV.store.entries()];
    const proKeyEntry = kvEntries.find(([k]) => k.startsWith('pro_key:'));
    assert.ok(proKeyEntry);
    const rec = JSON.parse(proKeyEntry[1]);
    assert.equal(rec.session_id, sessionId);
    assert.equal(rec.credits_remaining, 5);
  } finally { globalThis.fetch = originalFetch; }
});

test('claim_pro_key is idempotent and fetches Stripe once', async () => {
  const env = kvEnv();
  const sessionId = 'cs_test_abcdefghijABCDEFGHIJ';
  const originalFetch = globalThis.fetch;
  let fetchCount = 0;
  globalThis.fetch = async () => {
    fetchCount += 1;
    return new Response(JSON.stringify({ status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
  };
  try {
    const first = await handleRequest(mcpCall(4, 'claim_pro_key', { session_id: sessionId }), env);
    const firstData = await first.json();
    const second = await handleRequest(mcpCall(5, 'claim_pro_key', { session_id: sessionId }), env);
    const secondData = await second.json();
    assert.equal(firstData.result.api_key, secondData.result.api_key);
    assert.equal(fetchCount, 1);
  } finally { globalThis.fetch = originalFetch; }
});

test('claim_pro_key unpaid session returns HTTP 402, -32001, and writes no pro_key', async () => {
  const env = kvEnv();
  const sessionId = 'cs_test_ZYXWVUTSRQPONMLKJIHG';
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({ status: 'complete', payment_status: 'unpaid', amount_total: 900 }), { headers: { 'content-type': 'application/json' } });
  try {
    const res = await handleRequest(mcpCall(6, 'claim_pro_key', { session_id: sessionId }), env);
    assert.equal(res.status, 402);
    const data = await res.json();
    assert.equal(data.error.code, -32001);
    assert.equal([...env.AUDIT_KV.store.keys()].filter((k) => k.startsWith('pro_key:')).length, 0);
  } finally { globalThis.fetch = originalFetch; }
});
