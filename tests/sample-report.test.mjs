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
    AZURE_ENDPOINT: 'https://azure.test',
    AZURE_API_KEY: 'azure_key',
    AZURE_MODEL: 'gpt-5.4-mini',
  };
}

test('/sample-report returns a complete redacted sample HTML page', async () => {
  const res = await handleRequest(new Request('https://x/sample-report'), makeEnv());
  const body = await res.text();
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'text/html; charset=utf-8');
  assert.match(body, /<h1[^>]*>Sample Pro Report \(redacted\)<\/h1>/i);
  assert.match(body, /example-bank\.test/);
  assert.ok((body.match(/severity-badge/g) || []).length >= 3);
  assert.match(body, /href="\/#pro"/);
  assert.doesNotMatch(body, /undefined/);
});

test('handleRequest serves /sample-report page and not homepage fallback', async () => {
  const res = await handleRequest(new Request('https://x/sample-report'), makeEnv(), null);
  const body = await res.text();
  const homeBody = renderHomePage('https://x');
  assert.equal(res.status, 200);
  assert.match(body, /<h1[^>]*>Sample Pro Report \(redacted\)<\/h1>/i);
  assert.match(body, /example-bank\.test/);
  assert.notEqual(body, homeBody);
  assert.doesNotMatch(body, /<h1>ToolShield Audit<\/h1>/i);
});

test('renderHomePage includes sample report teaser link in pricing section', () => {
  const body = renderHomePage('https://x');
  assert.match(body, /href="\/sample-report"/);
  assert.match(body, /Sample Pro report/i);
});
