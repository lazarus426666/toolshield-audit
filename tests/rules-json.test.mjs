import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';
import { VERSION } from '../src/version.js';

class KV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.get(k) ?? null; }
  async put(k, v) { this.m.set(k, v); }
}

function makeEnv() {
  return {
    AUDIT_KV: new KV(),
    STRIPE_RESTRICTED_KEY: 'rk_test',
    STRIPE_PRICE_SINGLE_9: 'price_single',
    STRIPE_PRICE_DEEP_19: 'price_deep',
    STRIPE_PRICE_BUNDLE_49: 'price_bundle',
  };
}

test('/rules.json returns versioned non-empty rule index', async () => {
  const res = await handleRequest(new Request('https://x/rules.json'), makeEnv());
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') || '', /^application\/json/i);
  const data = await res.json();
  assert.equal(data.version, VERSION);
  assert.ok(Array.isArray(data.rules));
  assert.ok(data.rules.length > 0);
  for (const rule of data.rules) {
    assert.equal(typeof rule.id, 'string');
    assert.ok(rule.id.length > 0);
    assert.equal(typeof rule.title, 'string');
    assert.ok(rule.title.length > 0);
    assert.equal(typeof rule.severity, 'string');
    assert.ok(rule.severity.length > 0);
  }
});

test('/llms.txt links to rules.json', async () => {
  const res = await handleRequest(new Request('https://x/llms.txt'), makeEnv());
  assert.equal(res.status, 200);
  assert.match(await res.text(), /\/rules\.json/);
});
