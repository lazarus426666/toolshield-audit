import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';
import { renderDirectoryPage, getDirectoryApiPayload } from '../src/directory.js';

class KV { constructor(){ this.m=new Map(); } async get(k){ return this.m.get(k) ?? null; } async put(k,v){ this.m.set(k,v); } }
const env = () => ({ AUDIT_KV: new KV(), STRIPE_RESTRICTED_KEY: 'rk_test', STRIPE_PRICE_SINGLE_9: 'price_single_9' });

test('/api/checkout supports single_9 tier metadata', async () => {
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      calls.push(String(init.body));
      return new Response(JSON.stringify({ id: 'cs_single9', url: 'https://stripe.test/single9' }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9', payload: '{"tools":[]}' }) }), env());
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.ok, true);
  assert.equal(data.request.tier, 'single_9');
  assert.equal(data.checkoutUrl, 'https://stripe.test/single9');
  assert.match(calls[0], /metadata%5Btier%5D=single_9/);
  assert.match(calls[0], /metadata%5Bcredits%5D=5/);
  assert.match(calls[0], /metadata%5Bscan_type%5D=mcp/);
});

test('/api/pro/activate maps single_9 session to 5 credits', async () => {
  const envObj = env();
  globalThis.fetch = async (url) => {
    if (String(url).includes('/v1/checkout/sessions/cs_paid_single9')) {
      return new Response(JSON.stringify({ id: 'cs_paid_single9', payment_status: 'paid', metadata: { tier: 'single_9', credits: '5' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_paid_single9'), envObj);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.tier, 'single_9');
  assert.equal(data.credits_total, 5);
  assert.equal(data.credits_remaining, 5);
});

test('/directory JSON-LD includes Dataset and ItemList', async () => {
  const html = renderDirectoryPage('https://example.com');
  assert.match(html, /"@type":"Dataset"/);
  assert.match(html, /"@type":"ItemList"/);
  assert.match(html, /application\/ld\+json/);
});

test('/api/directory payload exposes audits and summary', () => {
  const payload = getDirectoryApiPayload('https://example.com');
  assert.equal(payload.ok, true);
  assert.ok(Array.isArray(payload.audits));
  assert.ok(payload.summary.reposAudited > 0);
});
