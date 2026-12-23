import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';
import { renderHomePage } from '../src/ui.js';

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

test('/api/checkout uses cancelled checkout return URL for cancel_url', async () => {
  const env = makeEnv();
  let body = '';
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      body = String(init.body || '');
      return new Response(JSON.stringify({ id: 'cs_test_123', url: 'https://stripe.test/checkout' }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9' }) }), env);
  assert.equal(res.status, 200);
  assert.match(body, /cancel_url=https%3A%2F%2Fapp\.toolshield-audit\.workers\.dev%2F%3Fcheckout%3Dcancelled%23pro/);
});

test('rendered home HTML includes pending checkout storage and resume banner', async () => {
  const html = renderHomePage('https://x');
  assert.match(html, /Your audit is still waiting/);
  assert.match(html, /Same one-time price/);
  assert.match(html, /Resume my audit/);
  assert.match(html, /ts_pending_checkout/);
  assert.match(html, /Already paid\? Paste your checkout session id to recover your key/);
  assert.match(html, /Started checkout but didn't finish\? We'll show a one-click resume banner automatically\./);
});

test('resume banner dismiss logic clears pending checkout storage', async () => {
  const html = renderHomePage('https://x');
  assert.match(html, /removeItem\('ts_pending_checkout'\)/);
});


test('homepage output includes resume banner wiring and single checkout handler', async () => {
  const html = renderHomePage('https://x');
  assert.match(html, /ts_pending_checkout/);
  assert.match(html, /ts-resume-banner/);
  assert.match(html, /localStorage\.setItem\('ts_pending_checkout'/);
  assert.equal((html.match(/document\.querySelectorAll\('\.checkout-btn'\)\.forEach/g) || []).length, 1);
});
