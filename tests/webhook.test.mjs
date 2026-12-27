import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { handleRequest } from '../src/worker.js';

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
    STRIPE_WEBHOOK_SECRET: 'whsec_test_secret',
  };
}

function sign(body, secret, timestamp = Math.floor(Date.now() / 1000)) {
  const payload = `${timestamp}.${body}`;
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return `t=${timestamp},v1=${sig}`;
}

test('webhook valid signature + paid session activates pro', async () => {
  const env = makeEnv();
  globalThis.fetch = async (url) => {
    const href = String(url);
    if (href.includes('/v1/checkout/sessions/cs_test_webhookpaid1234')) {
      return {
        async json() {
          return {
            id: 'cs_test_webhookpaid1234',
            status: 'complete',
            payment_status: 'paid',
            amount_total: 900,
            currency: 'usd',
            metadata: { tier: 'single_9', credits: '5', audit_id: 'audit_123' },
          };
        },
      };
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  const body = JSON.stringify({
    type: 'checkout.session.completed',
    data: { object: { id: 'cs_test_webhookpaid1234', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9', credits: '5', audit_id: 'audit_123' } } }
  });
  const res = await handleRequest(new Request('https://x/api/webhook', { method: 'POST', headers: { 'stripe-signature': sign(body, env.STRIPE_WEBHOOK_SECRET), 'content-type': 'application/json' }, body }), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.activated, true);
  const linked = JSON.parse(await env.AUDIT_KV.get('pro_session:cs_test_webhookpaid1234'));
  assert.match(linked.key, /^ts_live_[a-f0-9]{32}$/);
  assert.equal(await env.AUDIT_KV.get('stats:funnel:webhook_activate'), '1');
});

test('webhook bad signature returns 401 and does not activate', async () => {
  const env = makeEnv();
  const body = JSON.stringify({ type: 'checkout.session.completed', data: { object: { id: 'cs_test_webhookbadsig1', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9' } } } });
  const res = await handleRequest(new Request('https://x/api/webhook', { method: 'POST', headers: { 'stripe-signature': 't=123,v1=badsignature', 'content-type': 'application/json' }, body }), env);
  assert.equal(res.status, 401);
  assert.equal(await env.AUDIT_KV.get('pro_session:cs_test_webhookbadsig1'), null);
  assert.equal(await env.AUDIT_KV.get('stats:funnel:webhook_activate'), null);
});

test('webhook valid signature but unpaid session does not activate', async () => {
  const env = makeEnv();
  const body = JSON.stringify({ type: 'checkout.session.completed', data: { object: { id: 'cs_test_webhookunpaid1', status: 'complete', payment_status: 'unpaid', amount_total: 900, metadata: { tier: 'single_9' } } } });
  const res = await handleRequest(new Request('https://x/api/webhook', { method: 'POST', headers: { 'stripe-signature': sign(body, env.STRIPE_WEBHOOK_SECRET), 'content-type': 'application/json' }, body }), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.activated, false);
  assert.equal(await env.AUDIT_KV.get('pro_session:cs_test_webhookunpaid1'), null);
});

test('webhook missing STRIPE_WEBHOOK_SECRET fails closed', async () => {
  const env = makeEnv();
  delete env.STRIPE_WEBHOOK_SECRET;
  const body = JSON.stringify({ type: 'checkout.session.completed', data: { object: { id: 'cs_test_webhooknosecret1', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9' } } } });
  const res = await handleRequest(new Request('https://x/api/webhook', { method: 'POST', headers: { 'stripe-signature': sign(body, 'whsec_test_secret'), 'content-type': 'application/json' }, body }), env);
  assert.equal(res.status, 400);
  assert.equal(await env.AUDIT_KV.get('pro_session:cs_test_webhooknosecret1'), null);
});

const paidSession = {
  id: 'cs_test_asyncpayment1234', status: 'complete', payment_status: 'paid',
  amount_total: 900, currency: 'usd', metadata: { tier: 'single_9' },
};

function sendWebhook(env, session, type = 'checkout.session.async_payment_succeeded') {
  const body = JSON.stringify({ type, data: { object: session } });
  return handleRequest(new Request('https://x/api/webhook', {
    method: 'POST', headers: { 'stripe-signature': sign(body, env.STRIPE_WEBHOOK_SECRET) }, body,
  }), env);
}

test('signed async payment webhook issues entitlement; replay and activation do not recount it', async (t) => {
  const env = makeEnv();
  t.mock.method(globalThis, 'fetch', async () => Response.json(paidSession));
  const first = await sendWebhook(env, paidSession);
  assert.equal(first.status, 200);
  assert.equal((await first.json()).activated, true);
  assert.ok(await env.AUDIT_KV.get(`pro_session:${paidSession.id}`));
  assert.equal((await sendWebhook(env, paidSession, 'checkout.session.completed')).status, 200);
  assert.equal((await handleRequest(new Request(`https://x/api/pro/activate?session_id=${paidSession.id}`), env)).status, 200);
  assert.equal(await env.AUDIT_KV.get('stats:funnel_payment_verified'), '1');
});

test('webhook returns 5xx if entitlement cannot be persisted, then counts a successful retry once', async (t) => {
  const env = makeEnv();
  t.mock.method(globalThis, 'fetch', async () => Response.json(paidSession));
  const put = env.AUDIT_KV.put.bind(env.AUDIT_KV);
  let fail = true;
  env.AUDIT_KV.put = async (key, value) => {
    if (fail && key.startsWith('pro_key:')) throw new Error('temporary KV failure');
    return put(key, value);
  };
  const first = await sendWebhook(env, paidSession, 'checkout.session.completed');
  assert.equal(first.status, 500);
  assert.equal(await env.AUDIT_KV.get('stats:funnel_payment_verified'), null);
  fail = false;
  assert.equal((await sendWebhook(env, paidSession, 'checkout.session.completed')).status, 200);
  assert.equal(await env.AUDIT_KV.get('stats:funnel_payment_verified'), '1');
});

test('webhook retries transient Stripe lookups but acknowledges ineligible sessions', async (t) => {
  const env = makeEnv();
  let reply = () => Response.json({ error: { message: 'temporary failure' } }, { status: 503 });
  t.mock.method(globalThis, 'fetch', async () => reply());
  assert.equal((await sendWebhook(env, paidSession, 'checkout.session.completed')).status, 500);
  const ineligible = { ...paidSession, amount_total: 200 };
  reply = () => Response.json(ineligible);
  const res = await sendWebhook(env, ineligible);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).activated, false);
  assert.equal(await env.AUDIT_KV.get('stats:funnel_payment_verified'), null);
});

for (const synthetic of [false, true]) {
  test(`first browser activation counts a verified payment only if non-synthetic (${synthetic})`, async (t) => {
    const env = makeEnv();
    const session = { ...paidSession, metadata: { ...paidSession.metadata, ...(synthetic && { synthetic: 'true' }) } };
    t.mock.method(globalThis, 'fetch', async () => Response.json(session));
    const activate = () => handleRequest(new Request(`https://x/api/pro/activate?session_id=${session.id}`), env);
    assert.equal((await activate()).status, 200);
    assert.equal((await sendWebhook(env, session)).status, 200);
    assert.equal((await activate()).status, 200);
    assert.equal(await env.AUDIT_KV.get('stats:funnel_payment_verified'), synthetic ? null : '1');
    assert.equal(Boolean(await env.AUDIT_KV.get(`funnel_verified:${session.id}`)), !synthetic);
  });
}
