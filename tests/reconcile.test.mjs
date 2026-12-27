import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { handleRequest } from '../src/worker.js';

class KV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.get(k) ?? null; }
  async put(k, v) { this.m.set(k, v); }
  async delete(k) { this.m.delete(k); }
}

function makeEnv() {
  return {
    AUDIT_KV: new KV(),
    STRIPE_RESTRICTED_KEY: 'rk_test',
    FUNNEL_ADMIN_KEY: 'admin_test_key',
  };
}

function stripeListResponse(sessions) {
  return new Response(JSON.stringify({ data: sessions }), { headers: { 'content-type': 'application/json' } });
}

test('reconcile paid session activates exactly once and second run is idempotent', async () => {
  const env = makeEnv();
  let listCalls = 0;
  let sessionCalls = 0;
  globalThis.fetch = async (url) => {
    const href = String(url);
    if (href.startsWith('https://api.stripe.com/v1/checkout/sessions?')) {
      listCalls += 1;
      return stripeListResponse([{ id: 'cs_test_reconcilepaid1234', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9' } }]);
    }
    if (href.includes('/v1/checkout/sessions/cs_test_reconcilepaid1234')) {
      sessionCalls += 1;
      return new Response(JSON.stringify({ id: 'cs_test_reconcilepaid1234', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  const first = await handleRequest(new Request('https://x/api/reconcile?key=admin_test_key', { method: 'POST' }), env);
  const firstJson = await first.json();
  const second = await handleRequest(new Request('https://x/api/reconcile?key=admin_test_key', { method: 'POST' }), env);
  const secondJson = await second.json();
  assert.equal(first.status, 200);
  assert.equal(firstJson.scanned, 1);
  assert.equal(firstJson.paid, 1);
  assert.equal(firstJson.newly_activated, 1);
  assert.deepEqual(firstJson.errors, []);
  assert.equal(second.status, 200);
  assert.equal(secondJson.newly_activated, 0);
  assert.equal(await env.AUDIT_KV.get('stats:funnel:reconcile_activate'), '1');
  assert.ok(await env.AUDIT_KV.get('reconciled:cs_test_reconcilepaid1234'));
  assert.ok(await env.AUDIT_KV.get('pro_session:cs_test_reconcilepaid1234'));
  assert.equal(listCalls, 2);
  assert.equal(sessionCalls, 1);
});

test('reconcile does not activate $0 e2e or unpaid sessions', async () => {
  const env = makeEnv();
  globalThis.fetch = async (url) => {
    const href = String(url);
    if (href.startsWith('https://api.stripe.com/v1/checkout/sessions?')) {
      return stripeListResponse([
        { id: 'cs_test_e2ezero1234', status: 'complete', payment_status: 'paid', amount_total: 0, currency: 'usd', metadata: { tier: 'single_9' } },
        { id: 'cs_test_unpaidrecon1234', status: 'complete', payment_status: 'unpaid', amount_total: 900, metadata: { tier: 'single_9' } },
      ]);
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/reconcile', { method: 'GET', headers: { 'x-funnel-key': 'admin_test_key' } }), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.scanned, 2);
  assert.equal(data.paid, 0);
  assert.equal(data.newly_activated, 0);
  assert.equal(await env.AUDIT_KV.get('stats:funnel:reconcile_activate'), null);
  assert.equal(await env.AUDIT_KV.get('pro_session:cs_test_e2ezero1234'), null);
  assert.equal(await env.AUDIT_KV.get('pro_session:cs_test_unpaidrecon1234'), null);
});

test('scheduled handler triggers reconcile via ctx.waitUntil', async () => {
  const env = makeEnv();
  let waited = null;
  globalThis.fetch = async (url) => {
    const href = String(url);
    const session = { id: 'cs_test_cronpaid1234', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9' } };
    if (href.startsWith('https://api.stripe.com/v1/checkout/sessions?')) return stripeListResponse([session]);
    if (href.endsWith(`/sessions/${session.id}`)) return Response.json(session);
    throw new Error(`Unexpected fetch ${url}`);
  };
  for (let run = 0; run < 2; run++) {
    await worker.scheduled({}, env, { waitUntil(promise) { waited = promise; } });
    assert.ok(waited);
    await waited;
  }
  assert.ok(await env.AUDIT_KV.get('pro_session:cs_test_cronpaid1234'));
  assert.equal(await env.AUDIT_KV.get('stats:funnel_payment_verified'), '1');
});

test('/api/reconcile requires admin key and succeeds with correct key', async () => {
  const env = makeEnv();
  globalThis.fetch = async (url) => {
    const href = String(url);
    if (href.startsWith('https://api.stripe.com/v1/checkout/sessions?')) return stripeListResponse([]);
    throw new Error(`Unexpected fetch ${url}`);
  };
  const unauthorized = await handleRequest(new Request('https://x/api/reconcile', { method: 'POST' }), env);
  assert.equal(unauthorized.status, 401);
  assert.equal((await unauthorized.json()).error, 'unauthorized');
  const authorized = await handleRequest(new Request('https://x/api/reconcile?key=admin_test_key', { method: 'GET' }), env);
  assert.equal(authorized.status, 200);
  assert.equal(authorized.headers.get('cache-control'), 'no-store');
  assert.equal((await authorized.json()).ok, true);
});
