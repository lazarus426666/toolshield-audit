import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

class KV { constructor(){ this.m = new Map(); } async get(k){ return this.m.get(k) ?? null; } async put(k,v){ this.m.set(k,v); } async delete(k){ this.m.delete(k); } }
const makeEnv = () => ({ AUDIT_KV: new KV(), STRIPE_RESTRICTED_KEY: 'rk_test', FUNNEL_ADMIN_KEY: 'admin_test_key' });
const list = (sessions) => new Response(JSON.stringify({ data: sessions }), { headers: { 'content-type': 'application/json' } });

test('reconcile activates a fully-discounted (promo) complete+paid $0 session', async () => {
  const env = makeEnv();
  const session = { id: 'cs_test_discount100a1', status: 'complete', payment_status: 'paid', amount_total: 0, currency: 'usd', total_details: { amount_discount: 900 }, metadata: { tier: 'single_9' } };
  globalThis.fetch = async (url) => {
    const href = String(url);
    if (href.startsWith('https://api.stripe.com/v1/checkout/sessions?')) return list([session]);
    if (href.includes('/v1/checkout/sessions/cs_test_discount100a1')) return new Response(JSON.stringify(session), { headers: { 'content-type': 'application/json' } });
    throw new Error(`Unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/reconcile?key=admin_test_key', { method: 'POST' }), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.scanned, 1);
  assert.equal(data.paid, 1);
  assert.equal(data.newly_activated, 1);
  assert.ok(await env.AUDIT_KV.get('pro_session:cs_test_discount100a1'));
  assert.equal(await env.AUDIT_KV.get('stats:funnel:reconcile_activate'), '1');
});

test('a $0 complete+paid session with NO discount applied is still NOT treated as paid', async () => {
  const env = makeEnv();
  const session = { id: 'cs_test_zerodiscountx1', status: 'complete', payment_status: 'paid', amount_total: 0, metadata: { tier: 'single_9' } };
  globalThis.fetch = async (url) => {
    const href = String(url);
    if (href.startsWith('https://api.stripe.com/v1/checkout/sessions?')) return list([session]);
    throw new Error(`Unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/reconcile?key=admin_test_key', { method: 'POST' }), env);
  const data = await res.json();
  assert.equal(data.paid, 0);
  assert.equal(await env.AUDIT_KV.get('pro_session:cs_test_zerodiscountx1'), null);
});
