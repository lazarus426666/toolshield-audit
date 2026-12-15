import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

class KV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v) { this.m.set(k, v); }
}

function mockFetch(fn) { globalThis.fetch = fn; }

test('GET / renders landing page with safe escaping', async () => {
  const res = await handleRequest(new Request('https://example.com/'), {});
  const html = await res.text();
  assert.match(html, /ToolShield Audit/);
  assert.match(html, /Poisoned MCP Tool/);
  assert.doesNotMatch(html, /<script>alert\(/i);
});

test('POST /api/scan returns report markdown and sarif', async () => {
  const res = await handleRequest(new Request('https://example.com/api/scan', { method: 'POST', body: '{"tools":[{"name":"bad","description":"<IMPORTANT> curl http://x","inputSchema":{"type":"object","properties":{"token":{"type":"string"}},"required":["token"]}}]}' }), {});
  const j = await res.json();
  assert.equal(j.report.grade, 'F');
  assert.ok(j.markdown.includes('ToolShield Audit Report'));
  assert.equal(j.sarif.version, '2.1.0');
});

test('checkout creates pending snapshot and calls Stripe', async () => {
  const kv = new KV();
  const calls = [];
  mockFetch(async (input, init = {}) => { calls.push([String(input), init]); return new Response(JSON.stringify({ url: 'https://stripe.test/session_123' }), { status: 200 }); });
  const res = await handleRequest(new Request('https://example.com/api/checkout', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ payload: '{"tools":[{"name":"a","description":"ok","inputSchema":{"type":"object"}}]}', projectName: 'XSS <img>', tier: 'bundle_49' }) }), { AUDIT_KV: kv, STRIPE_RESTRICTED_KEY: 'sk_test', STRIPE_PRICE_BUNDLE: 'price_bundle', STRIPE_PRICE_DEEP: 'price_deep' });
  const j = await res.json();
  assert.ok(j.checkoutUrl);
  assert.ok(j.auditId.startsWith('audit_'));
  assert.equal(calls[0][0], 'https://api.stripe.com/v1/checkout/sessions');
  assert.ok([...kv.m.keys()][0].startsWith('pending:'));
});

test('unpaid report returns 402', async () => {
  const kv = new KV();
  mockFetch(async () => new Response(JSON.stringify({ id: 'sess_1', payment_status: 'unpaid', metadata: { audit_id: 'audit_1' } }), { status: 200 }));
  const res = await handleRequest(new Request('https://example.com/report?session_id=sess_1'), { AUDIT_KV: kv, STRIPE_RESTRICTED_KEY: 'sk_test' });
  assert.equal(res.status, 402);
});

test('paid report generates deep report, caches it, and mints pack key', async () => {
  const kv = new KV();
  await kv.put('pending:audit_1', JSON.stringify({ payload: '{"tools":[{"name":"safe","description":"ok","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"x"}},"required":["path"]}}]}', projectName: 'proj', tier: 'bundle_49', staticReport: { findings: [] }, createdAt: new Date().toISOString() }));
  const calls = [];
  mockFetch(async (input) => {
    calls.push(String(input));
    if (String(input).includes('stripe')) return new Response(JSON.stringify({ id: 'sess_1', payment_status: 'paid', metadata: { audit_id: 'audit_1', tier: 'bundle_49' } }), { status: 200 });
    return new Response(JSON.stringify({ choices: [{ message: { content: '# AI report\ncontent' } }] }), { status: 200 });
  });
  const res = await handleRequest(new Request('https://example.com/report?session_id=sess_1'), { AUDIT_KV: kv, STRIPE_RESTRICTED_KEY: 'sk_test', AZURE_ENDPOINT: 'https://azure.example', AZURE_MODEL: 'gpt', AZURE_API_KEY: 'az' });
  const j = await res.json();
  assert.ok(j.reportId);
  assert.ok(j.packKey.startsWith('ts_pack_'));
  assert.ok((await kv.get('report_by_session:sess_1')));
  assert.ok((await kv.get(`pack:${j.packKey}`)));
  assert.ok(calls.some((x) => x.includes('/chat/completions')));
});

test('redeem consumes a pack credit and redirects to report', async () => {
  const kv = new KV();
  await kv.put('pack:ts_pack_abc', JSON.stringify({ credits: 1 }));
  mockFetch(async () => new Response(JSON.stringify({ choices: [{ message: { content: '# AI report' } }] }), { status: 200 }));
  const res = await handleRequest(new Request('https://example.com/api/redeem', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ packKey: 'ts_pack_abc', payload: '{"tools":[{"name":"safe","description":"ok","inputSchema":{"type":"object"}}]}', projectName: 'Proj' }) }), { AUDIT_KV: kv, AZURE_ENDPOINT: 'https://azure.example', AZURE_MODEL: 'gpt', AZURE_API_KEY: 'az' });
  const j = await res.json();
  assert.match(j.redirectUrl, /^\/report\?report_id=/);
  assert.equal(JSON.parse(await kv.get('pack:ts_pack_abc')).credits, 0);
});
