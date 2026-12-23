import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

const originalFetch = globalThis.fetch;
process.on('unhandledRejection', () => {});

class KV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.get(k) ?? null; }
  async put(k, v) { this.m.set(k, v); }
}

class SpyKV extends KV {
  constructor(options = {}) {
    super();
    this.failRestorePuts = options.failRestorePuts || 0;
    this.restoreAttempts = 0;
  }

  async put(k, v, opts) {
    if (typeof k === 'string' && k.startsWith('pro_key:')) {
      const existing = await super.get(k);
      let parsed = null;
      let prior = null;
      try { parsed = JSON.parse(v); } catch {}
      try { prior = existing ? JSON.parse(existing) : null; } catch {}
      const isRestore = parsed && prior
        && Number(parsed.credits_remaining) === Number(prior.credits_remaining) + 1
        && Number(parsed.scans_completed) === Number(prior.scans_completed) - 1;
      if (isRestore) {
        this.restoreAttempts += 1;
        if (this.restoreAttempts <= this.failRestorePuts) throw new Error('restore failed');
      }
    }
    return super.put(k, v, opts);
  }
}

function makeEnv(kv = new KV()) {
  return {
    AUDIT_KV: kv,
    STRIPE_RESTRICTED_KEY: 'rk_test',
    STRIPE_PRICE_SINGLE_9: 'price_single',
    AZURE_ENDPOINT: 'https://azure.test',
    AZURE_API_KEY: 'azure_key',
    AZURE_MODEL: 'gpt-5.4-mini',
    CREDIT_RESTORE_RETRY_DELAY_MS: 1,
  };
}

function makeCtx() {
  const waits = [];
  return {
    waits,
    waitUntil(promise) { waits.push(promise); },
  };
}

async function seedProRecord(env, key, record) {
  await env.AUDIT_KV.put(`pro_key:${key}`, JSON.stringify(record));
}

function makeAuditRequest(apiKey) {
  return new Request('https://x/api/pro/audit', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      mode: 'mcp',
      target: 'owner/repo',
      payload: {
        tools: [{ name: 'demo', description: 'demo', inputSchema: { type: 'object' } }],
      },
    }),
  });
}

test('no post-debit failure keeps the debit and emits no restore telemetry', async () => {
  const kv = new SpyKV();
  const env = makeEnv(kv);
  const ctx = makeCtx();
  const apiKey = 'ts_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  await seedProRecord(env, apiKey, {
    key: apiKey,
    tier: 'single_9',
    credits_total: 5,
    credits_remaining: 3,
    scans_completed: 0,
    created_at: '2026-01-01T00:00:00.000Z',
  });

  try {
    globalThis.fetch = async () => { throw new Error('azure explode'); };
    const response = await handleRequest(makeAuditRequest(apiKey), env, ctx);
    const json = await response.json();

    assert.equal(response.status, 200);
    assert.equal(json.ok, true);
    assert.equal(typeof json.remediation_markdown, 'string');

    const finalRecord = JSON.parse(await env.AUDIT_KV.get(`pro_key:${apiKey}`));
    assert.equal(finalRecord.credits_remaining, 2);
    assert.equal(finalRecord.scans_completed, 1);
    assert.equal(await env.AUDIT_KV.get('stats:funnel:credit_restore_failed'), null);
    assert.equal(ctx.waits.length, 0);
    assert.equal(kv.restoreAttempts, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('post-debit failure with successful restore refunds the credit and emits no telemetry', async () => {
  const kv = new SpyKV({ failRestorePuts: 0 });
  const env = makeEnv(kv);
  env.__TEST_POST_DEBIT_HOOK = async () => { throw new Error('boom after debit'); };
  const ctx = makeCtx();
  const apiKey = 'ts_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  await seedProRecord(env, apiKey, {
    key: apiKey,
    tier: 'single_9',
    credits_total: 5,
    credits_remaining: 3,
    scans_completed: 0,
    created_at: '2026-01-01T00:00:00.000Z',
  });

  const response = await handleRequest(makeAuditRequest(apiKey), env, ctx);
  const json = await response.json();

  assert.equal(response.status, 200);
  assert.equal(json.ok, true);
  assert.equal(json.credits_restored, true);
  assert.equal(json.credits_remaining, 3);
  assert.equal(kv.restoreAttempts, 1);

  await Promise.all(ctx.waits);
  assert.equal(await env.AUDIT_KV.get('stats:funnel:credit_restore_failed'), null);

  const finalRecord = JSON.parse(await env.AUDIT_KV.get(`pro_key:${apiKey}`));
  assert.equal(finalRecord.credits_remaining, 3);
  assert.equal(finalRecord.scans_completed, 0);
});

test('post-debit failure with exhausted restore retries raises telemetry and reports the debited balance', async () => {
  const kv = new SpyKV({ failRestorePuts: 3 });
  const env = makeEnv(kv);
  env.__TEST_POST_DEBIT_HOOK = async () => { throw new Error('boom after debit'); };
  const ctx = makeCtx();
  const apiKey = 'ts_live_cccccccccccccccccccccccccccccccc';
  await seedProRecord(env, apiKey, {
    key: apiKey,
    tier: 'single_9',
    credits_total: 5,
    credits_remaining: 3,
    scans_completed: 0,
    created_at: '2026-01-01T00:00:00.000Z',
  });

  const response = await handleRequest(makeAuditRequest(apiKey), env, ctx);
  const json = await response.json();

  assert.equal(response.status, 200);
  assert.equal(json.ok, true);
  assert.equal(json.credits_restored, false);
  assert.equal(json.credits_remaining, 2);
  assert.equal(kv.restoreAttempts, 3);

  await Promise.all(ctx.waits);
  assert.equal(Number(await env.AUDIT_KV.get('stats:funnel:credit_restore_failed') || '0') >= 1, true);

  const finalRecord = JSON.parse(await env.AUDIT_KV.get(`pro_key:${apiKey}`));
  assert.equal(finalRecord.credits_remaining, 2);
  assert.equal(finalRecord.scans_completed, 1);
});
