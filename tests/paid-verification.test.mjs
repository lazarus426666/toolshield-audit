import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildPaidRecordFromSession,
  ensurePaidApiKey,
  handleRequest,
  isPaidSession,
} from '../src/worker.js';

class KV {
  constructor() { this.m = new Map(); }
  async get(key) { return this.m.get(key) ?? null; }
  async put(key, value) { this.m.set(key, value); }
}

function makeEnv() {
  return { AUDIT_KV: new KV(), STRIPE_RESTRICTED_KEY: 'rk_test' };
}

function mockStripeSession(session) {
  const originalFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async (url) => {
    calls += 1;
    assert.equal(String(url), `https://api.stripe.com/v1/checkout/sessions/${session.id}`);
    return new Response(JSON.stringify(session), { headers: { 'content-type': 'application/json' } });
  };
  return {
    calls: () => calls,
    restore: () => { globalThis.fetch = originalFetch; },
  };
}

function paidSession(overrides = {}) {
  return {
    id: 'cs_test_abcdefghijklmnopqrst',
    status: 'complete',
    payment_status: 'paid',
    amount_total: 900,
    currency: 'usd',
    metadata: { tier: 'single_9', target: 'owner/repo', scan_type: 'mcp', project_name: 'Paid Test', audit_id: 'audit_paid_test' },
    ...overrides,
  };
}

test('(a) buildPaidRecordFromSession accepts a fully-discounted $0 complete paid session', async () => {
  const session = paidSession({ amount_total: 0, total_details: { amount_discount: 900 } });
  const mock = mockStripeSession(session);
  try {
    assert.equal(isPaidSession(session), true);
    const record = await buildPaidRecordFromSession(session.id, makeEnv());
    assert.equal(record.tier, 'single_9');
    assert.equal(record.credits_total, 5);
    assert.equal(record.credits_remaining, 5);
    assert.equal(record.session_id, session.id);
  } finally { mock.restore(); }
});

test('(b) buildPaidRecordFromSession accepts a complete paid 900-cent session', async () => {
  const session = paidSession();
  const mock = mockStripeSession(session);
  try {
    assert.equal(isPaidSession(session), true);
    const record = await buildPaidRecordFromSession(session.id, makeEnv());
    assert.equal(record.tier, 'single_9');
    assert.equal(record.credits_total, 5);
    assert.equal(record.credits_remaining, 5);
    assert.equal(record.session_id, session.id);
    assert.equal(record.key, '');
    assert.equal(record.scans_completed, 0);
    assert.deepEqual(Object.keys(record).sort(), ['key', 'tier', 'credits_total', 'credits_remaining', 'session_id', 'created_at', 'scans_completed', 'target', 'scan_type', 'project_name', 'audit_id', 'synthetic'].sort());
  } finally { mock.restore(); }
});

test('(c) buildPaidRecordFromSession rejects an open session', async () => {
  const session = paidSession({ status: 'open' });
  const mock = mockStripeSession(session);
  try {
    assert.equal(await buildPaidRecordFromSession(session.id, makeEnv()), null);
  } finally { mock.restore(); }
});

test('(d) buildPaidRecordFromSession rejects a non-USD session', async () => {
  const session = paidSession({ currency: 'eur' });
  const mock = mockStripeSession(session);
  try {
    assert.equal(await buildPaidRecordFromSession(session.id, makeEnv()), null);
    const res = await handleRequest(new Request(`https://x/api/pro/activate?session_id=${session.id}`), makeEnv());
    assert.equal(res.status, 402);
  } finally { mock.restore(); }
});

test('(e) buildPaidRecordFromSession rejects an unpaid session', async () => {
  const session = paidSession({ payment_status: 'unpaid' });
  const mock = mockStripeSession(session);
  try {
    assert.equal(await buildPaidRecordFromSession(session.id, makeEnv()), null);
  } finally { mock.restore(); }
});

test('(f) ensurePaidApiKey increments pro_activations exactly once for a session', async () => {
  const env = makeEnv();
  const session = paidSession();
  const mock = mockStripeSession(session);
  try {
    const first = await ensurePaidApiKey(session.id, env);
    const second = await ensurePaidApiKey(session.id, env);
    assert.ok(first?.api_key);
    assert.equal(first.api_key, second.api_key);
    assert.equal(mock.calls(), 1);
    assert.equal(await env.AUDIT_KV.get('stats:pro_activations'), '1');
    const statsRes = await handleRequest(new Request('https://x/api/stats'), env);
    const stats = await statsRes.json();
    assert.equal(stats.pro_activations, 1);
    assert.equal(JSON.stringify(stats).includes(session.id), false);
  } finally { mock.restore(); }
});

test('(g) /api/pro/activate returns HTTP 402 for a $0 session', async () => {
  const env = makeEnv();
  const session = paidSession({ amount_total: 0 });
  const mock = mockStripeSession(session);
  try {
    const res = await handleRequest(new Request(`https://x/api/pro/activate?session_id=${session.id}`), env);
    assert.equal(res.status, 402);
    assert.deepEqual(await res.json(), { ok: false, error: 'Payment not completed — this was not a paid purchase.' });
    assert.equal([...env.AUDIT_KV.m.keys()].filter((key) => key.startsWith('pro_key:')).length, 0);
  } finally { mock.restore(); }
});
