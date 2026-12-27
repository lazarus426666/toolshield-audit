import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { handleRequest } from '../src/worker.js';
import { renderHomePage } from '../src/ui.js';

class KV { constructor(){ this.m=new Map(); } async get(k){ return this.m.get(k) ?? null; } async put(k,v){ this.m.set(k,v); } }
const makeEnv = () => ({ AUDIT_KV: new KV(), STRIPE_RESTRICTED_KEY: 'rk_test', STRIPE_PRICE_SINGLE_9: 'price_single' });

test('homepage pro_session increments funnel counter and passes telemetry promise to ctx.waitUntil', async () => {
  const env = makeEnv();
  env.FUNNEL_ADMIN_KEY = 'secret123';
  const sessionId = 'cs_live_a1b2c3d4e5f67890';
  const waits = [];
  const ctx = { waitUntil(promise) { waits.push(promise); } };
  const homeRes = await handleRequest(new Request(`https://x/?pro_session=${sessionId}`), env, ctx);
  assert.equal(homeRes.status, 200);
  assert.equal(waits.length, 1);
  assert.equal(typeof waits[0]?.then, 'function');
  await Promise.all(waits);
  const funnelRes = await handleRequest(new Request('https://x/api/pro/funnel', { headers: { 'x-funnel-key': 'secret123' } }), env);
  assert.equal(funnelRes.status, 200);
  const data = await funnelRes.json();
  assert.ok(data.counters.checkout_return >= 1);
  assert.equal(Number(await env.AUDIT_KV.get('stats:funnel:checkout_return') || '0') >= 1, true);
});

test('funnel endpoint auth and success cases', async () => {
  const env = makeEnv();
  let res = await handleRequest(new Request('https://x/api/pro/funnel'), env);
  assert.equal(res.status, 401);
  assert.equal((await res.json()).error, 'funnel admin key not configured');
  env.FUNNEL_ADMIN_KEY = 'secret123';
  await env.AUDIT_KV.put('stats:funnel:checkout_return', '2');
  res = await handleRequest(new Request('https://x/api/pro/funnel?key=wrong'), env);
  assert.equal(res.status, 401);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  res = await handleRequest(new Request('https://x/api/pro/funnel?key=secret123'), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.deepEqual(data, { ok: true, counters: { checkout_return: 2, activate_ok: 0, activate_unpaid: 0, recover_ok: 0, recover_unpaid: 0, webhook_activate: 0, reconcile_activate: 0, credit_restore_failed: 0 }, stats: { homepage_views: 0, report_views: 0, leads: 0, pro_activations: 0, checkout_starts: 0, synthetic_checkout_starts: 0, synthetic_checkouts: 0, checkout_rate_limited: 0, scans: 0, free_scans: 0, funnel_checkout_attempt_mcp: 0, funnel_checkout_attempt_web: 0, funnel_payment_verified: 0, funnel_stripe_session_created_mcp: 0, funnel_stripe_session_created_web: 0 } });
});

test('funnel endpoint returns stats block and new reconcile counters', async () => {
  const env = makeEnv();
  env.FUNNEL_ADMIN_KEY = 'secret123';
  await env.AUDIT_KV.put('stats:funnel:reconcile_activate', '4');
  await env.AUDIT_KV.put('stats:funnel:credit_restore_failed', '1');
  await env.AUDIT_KV.put('stats:homepage_views', '9');
  await env.AUDIT_KV.put('stats:free_scans', '3');
  await env.AUDIT_KV.put('stats:scans', '7');
  const res = await handleRequest(new Request('https://x/api/pro/funnel', { headers: { 'x-funnel-key': 'secret123' } }), env);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.counters.reconcile_activate, 4);
  assert.equal(data.counters.credit_restore_failed, 1);
  assert.deepEqual(data.stats, { homepage_views: 9, report_views: 0, leads: 0, pro_activations: 0, checkout_starts: 0, synthetic_checkout_starts: 0, synthetic_checkouts: 0, checkout_rate_limited: 0, scans: 7, free_scans: 3, funnel_checkout_attempt_mcp: 0, funnel_checkout_attempt_web: 0, funnel_payment_verified: 0, funnel_stripe_session_created_mcp: 0, funnel_stripe_session_created_web: 0 });
});

test('ui pricing handler includes captured email in checkout payload and network error alert', () => {
  const html = renderHomePage();
  assert.match(html, /tsGetCapturedEmail/);
  assert.match(html, /freeScanEmail/);
  assert.match(html, /ts_free_scan_email/);
  assert.match(html, /Object\.assign\(\{tier,scan_type:scan_type,target,payload,projectName:target\|\|'ToolShield Audit'\},email\?\{email\}:\{\}\)/);
  assert.match(html, /alert\('Error: '\+/);
});

test('CLI tailored CTA line present for human findings, absent for zero findings and json', () => {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(__dirname, '..');
  const bin = path.join(repoRoot, 'bin', 'toolshield-audit.mjs');
  const fixtures = path.join(__dirname, 'fixtures');
  fs.mkdirSync(fixtures, { recursive: true });
  const bad = path.join(fixtures, 'cta-bad.Dockerfile');
  const good = path.join(fixtures, 'cta-good.Dockerfile');
  fs.writeFileSync(bad, 'FROM ubuntu:latest\nRUN curl https://x | bash\n', 'utf8');
  fs.writeFileSync(good, 'FROM node:20@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nUSER node\nHEALTHCHECK CMD node --version\n', 'utf8');
  let res = spawnSync('node', [bin, bad, '--scan-type', 'dockerfile'], { encoding: 'utf8' });
  assert.match(res.stderr, /Need a hosted Pro audit/);
  assert.match(res.stderr, /executive report, SARIF 2\.1\.0, and Fix Patch & CI Gate downloads/);
  res = spawnSync('node', [bin, good, '--scan-type', 'dockerfile'], { encoding: 'utf8' });
  assert.match(res.stderr, /Need a hosted Pro audit/);
  assert.doesNotMatch(res.stderr, /Fix Patch & CI Gate downloads/);
  res = spawnSync('node', [bin, bad, '--scan-type', 'dockerfile', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.stderr, '');
});
