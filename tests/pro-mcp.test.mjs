import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';
import { handleMcpRequest } from '../src/mcp_http.js';

class CountingKV {
  constructor({ throwOnPut = false } = {}) {
    this.m = new Map();
    this.putCalls = [];
    this.getCalls = [];
    this.throwOnPut = throwOnPut;
  }
  async get(k) { this.getCalls.push(k); return this.m.get(k) ?? null; }
  async put(k, v) { this.putCalls.push(k); if (this.throwOnPut) throw new Error('HTTP 429 quota exceeded'); this.m.set(k, v); }
}

function makeEnv(opts = {}) {
  return {
    AUDIT_KV: new CountingKV(opts),
    STRIPE_RESTRICTED_KEY: 'rk_test',
    STRIPE_PRICE_SINGLE_9: 'price_single',
    STRIPE_PRICE_DEEP_19: 'price_deep',
    STRIPE_PRICE_BUNDLE_49: 'price_bundle',
    TOOLSHIELD_STATELESS_KEY_SECRET: 'secret_stateful',
    ...opts,
  };
}

test('free routes and MCP flows bump stats counters in KV without writing non-stats keys', async () => {
  const env = makeEnv();
  let res = await handleMcpRequest(new Request('https://x/mcp', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) }), env, 'all', { waitUntil() {} });
  assert.equal(res.status, 200);
  res = await handleMcpRequest(new Request('https://x/mcp', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) }), env, 'all', { waitUntil() {} });
  assert.equal(res.status, 200);
  res = await handleMcpRequest(new Request('https://x/mcp', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'audit_mcp_tools', arguments: { tools: [] } } }) }), env, 'all', { waitUntil() {} });
  assert.equal(res.status, 200);
  res = await handleRequest(new Request('https://x/directory'), env, { waitUntil() {} });
  assert.equal(res.status, 200);
  res = await handleRequest(new Request('https://x/'), env, { waitUntil() {} });
  assert.equal(res.status, 200);
  const keys = env.AUDIT_KV.putCalls;
  assert.equal(keys.length > 0, true);
  assert.equal(keys.every((k) => k.startsWith('stats:')), true);
  assert.deepEqual(new Set(keys), new Set(['stats:directory_views', 'stats:homepage_views', 'stats:page_views']));
  assert.equal(await env.AUDIT_KV.get('stats:directory_views'), '1');
  assert.equal(await env.AUDIT_KV.get('stats:homepage_views'), '1');
  assert.equal(Number(await env.AUDIT_KV.get('stats:page_views')) >= 1, true);
});

test('checkout survives KV 429 and still returns Stripe session', async () => {
  const env = makeEnv({ throwOnPut: true });
  globalThis.fetch = async (url) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') return new Response(JSON.stringify({ id: 'cs_paid_429', url: 'https://stripe.test/checkout' }), { headers: { 'content-type': 'application/json' } });
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9', payload: '{"tools":[]}' }) }), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.sessionId, 'cs_paid_429');
});

test('pro activate falls back to stateless signed key when KV put throws 429', async () => {
  const env = makeEnv({ throwOnPut: true });
  globalThis.fetch = async (url) => {
    if (String(url).includes('/checkout/sessions/cs_test_12345678901234567890')) return new Response(JSON.stringify({ id: 'cs_test_12345678901234567890', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_12345678901234567890'), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.stateless, true);
  assert.match(data.api_key, /^ts_live_s1\./);
});

test('pro_deep_audit accepts paid session_id directly when KV unavailable', async () => {
  const env = makeEnv({ throwOnPut: true, AZURE_ENDPOINT: 'https://azure.test', AZURE_API_KEY: 'azure_key' });
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes('/checkout/sessions/cs_live_12345678901234567890')) return new Response(JSON.stringify({ id: 'cs_live_12345678901234567890', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9', scan_type: 'mcp' } }), { headers: { 'content-type': 'application/json' } });
    if (s.includes('/openai/v1/chat/completions')) return new Response(JSON.stringify({ choices: [{ message: { content: 'AI remediation' } }] }), { headers: { 'content-type': 'application/json' } });
    throw new Error(`unexpected fetch ${s}`);
  };
  const res = await handleMcpRequest(new Request('https://x/mcp', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'pro_deep_audit', arguments: { session_id: 'cs_live_12345678901234567890', scan_type: 'mcp', payload: '{"tools":[]}' } } }) }), env, 'all', { waitUntil() {} });
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.result.ok, true);
  assert.match(data.result.api_key, /^ts_live_s1\./);
});
