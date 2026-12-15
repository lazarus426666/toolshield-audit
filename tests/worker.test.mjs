import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

class KV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.get(k) ?? null; }
  async put(k, v) { this.m.set(k, v); }
}

function makeEnv() {
  return {
    AUDIT_KV: new KV(),
    STRIPE_RESTRICTED_KEY: 'rk_test',
    STRIPE_PRICE_DEEP: 'price_deep',
    STRIPE_PRICE_BUNDLE: 'price_bundle',
    AZURE_ENDPOINT: 'https://azure.test',
    AZURE_API_KEY: 'azure_key',
    AZURE_MODEL: 'gpt-5.4-mini',
  };
}

test('free /api/scan works', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/api/scan', { method: 'POST', body: JSON.stringify({ payload: '{"tools":[]}' }) }), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.ok, true);
  assert.ok(data.report);
  assert.ok(data.markdown);
  assert.ok(data.sarif);
});

test('/api/checkout creates Stripe session and saves payload in KV', async () => {
  const env = makeEnv();
  let stripeBody;
  globalThis.fetch = async (url, init = {}) => {
    stripeBody = init.body;
    return new Response(JSON.stringify({ id: 'cs_test_123', url: 'https://stripe.test/checkout' }), { headers: { 'content-type': 'application/json' } });
  };
  const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ payload: '{"tools":[]}', tier: 'deep_19', projectName: 'Demo' }) }), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.sessionId, 'cs_test_123');
  assert.match(String(stripeBody), /metadata%5Btier%5D=deep_19|metadata\[tier\]=deep_19/);
  assert.ok(await env.AUDIT_KV.get(`audit:${data.auditId}`));
});

test('/report?session_id=... verifies paid Stripe session, calls Azure with max_completion_tokens, caches result in KV, and issues bundle credits', async () => {
  const env = makeEnv();
  const sessionId = 'cs_test_paid';
  const auditId = 'audit_paid';
  await env.AUDIT_KV.put(`audit:${auditId}`, JSON.stringify({ payload: '{"tools":[]}', projectName: 'Team', tier: 'bundle_49' }));
  let azureReqBody = null;
  globalThis.fetch = async (url, init = {}) => {
    const s = String(url);
    if (s.includes('/checkout/sessions/') && !s.endsWith('/checkout/sessions')) {
      return new Response(JSON.stringify({ payment_status: 'paid', metadata: { audit_id: auditId, tier: 'bundle_49', project_name: 'Team' } }), { headers: { 'content-type': 'application/json' } });
    }
    if (s.includes('/openai/v1/chat/completions')) {
      azureReqBody = JSON.parse(init.body);
      return new Response(JSON.stringify({ choices: [{ message: { content: 'AI remediation' } }] }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${s}`);
  };
  const res = await handleRequest(new Request(`https://x/report?session_id=${sessionId}`), env);
  const html = await res.text();
  assert.equal(res.status, 200);
  assert.match(html, /Deep Remediation Report/);
  assert.equal(azureReqBody.max_completion_tokens, 2400);
  assert.equal(azureReqBody.temperature, undefined);
  const reportBySession = JSON.parse(await env.AUDIT_KV.get(`report_by_session:${sessionId}`));
  assert.ok(reportBySession.reportId);
  const cached = JSON.parse(await env.AUDIT_KV.get(`report:${reportBySession.reportId}`));
  assert.equal(cached.tier, 'bundle_49');
  assert.equal(cached.packKey, `pack:${sessionId}`);
  const pack = JSON.parse(await env.AUDIT_KV.get(`pack:${sessionId}`));
  assert.equal(pack.remaining, 4);
  assert.ok(/credit/i.test(html));
});

test('robots and sitemap are present', async () => {
  const env = makeEnv();
  let res = await handleRequest(new Request('https://x/robots.txt'), env);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /Sitemap: https:\/\/x\/sitemap.xml/);
  res = await handleRequest(new Request('https://x/sitemap.xml'), env);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /https:\/\/app\.toolshield-audit\.workers\.dev\//);
});
