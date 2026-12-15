import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { handleRequest } from '../src/worker.js';

class KV { constructor() { this.m = new Map(); } async get(k) { return this.m.get(k) ?? null; } async put(k, v) { this.m.set(k, v); } }
const env = { AUDIT_KV: new KV(), STRIPE_RESTRICTED_KEY: 'rk', STRIPE_PRICE_DEEP: 'price_deep', STRIPE_PRICE_BUNDLE: 'price_bundle' };

globalThis.fetch = async (url, init = {}) => {
  if (String(url).includes('/checkout/sessions/')) return new Response(JSON.stringify({ payment_status: 'paid', metadata: { audit_id: 'audit_x', tier: 'deep_19' } }), { headers: { 'content-type': 'application/json' } });
  return new Response(JSON.stringify({ url: 'https://stripe.test/session' }), { headers: { 'content-type': 'application/json' } });
};

test('worker file and UI branding', async () => {
  // worker.js must export the CF Workers default fetch handler
  const workerText = await readFile(new URL('../src/worker.js', import.meta.url), 'utf8');
  assert.match(workerText, /export default \{ async fetch\(/);
  assert.ok(!workerText.includes('alert('));
  // ui.js carries the rich dark-mode landing page — verify branding strings there
  const uiText = await readFile(new URL('../src/ui.js', import.meta.url), 'utf8');
  assert.match(uiText, /ToolShield Audit — MCP Security & Interop Scanner/);
  assert.match(uiText, /Run Free 25-Rule Scan/);
  assert.match(uiText, /Deep AI Remediation Audit — \$19/);
  assert.match(uiText, /Team 5-Pack — \$49/);
  // GET / must actually render the rich ui.js landing page (contains the title)
  const res = await handleRequest(new Request('https://x/'), env);
  const html = await res.text();
  assert.match(html, /ToolShield Audit — MCP Security/);
});

test('health, scan, checkout, redeem routes', async () => {
  let res = await handleRequest(new Request('https://x/api/health'), env);
  assert.equal((await res.json()).version, '1.1.0');
  res = await handleRequest(new Request('https://x/api/scan', { method: 'POST', body: JSON.stringify({ payload: '{}' }) }), env);
  assert.equal((await res.json()).ok, true);
  res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ payload: '{}', tier: 'deep_19', projectName: 'ToolShield Audit' }) }), env);
  const checkout = await res.json();
  assert.equal(checkout.request.tier, 'deep_19');
  assert.equal(checkout.request.projectName, 'ToolShield Audit');
  env.AUDIT_KV.m.set('pack:abc', JSON.stringify({ credits: 1 }));
  res = await handleRequest(new Request('https://x/api/redeem', { method: 'POST', body: JSON.stringify({ packKey: 'abc', payload: '{}' }) }), env);
  assert.equal((await res.json()).remainingCredits, 0);
});
