import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { runInNewContext } from 'node:vm';
import { fileURLToPath } from 'node:url';
import { handleRequest } from '../src/worker.js';
import { renderDirectoryPage, getDirectoryApiPayload } from '../src/directory.js';

class KV { constructor(){ this.m=new Map(); } async get(k){ return this.m.get(k) ?? null; } async put(k,v){ this.m.set(k,v); } }
const env = () => ({ AUDIT_KV: new KV(), STRIPE_RESTRICTED_KEY: 'rk_test', STRIPE_PRICE_SINGLE_9: 'price_single_9' });

test('/api/checkout supports single_9 tier metadata', async () => {
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      calls.push(String(init.body));
      return new Response(JSON.stringify({ id: 'cs_single9', url: 'https://stripe.test/single9' }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9', payload: '{"tools":[]}' }) }), env());
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.ok, true);
  assert.equal(data.request.tier, 'single_9');
  assert.equal(data.checkoutUrl, 'https://stripe.test/single9');
  assert.match(calls[0], /metadata%5Btier%5D=single_9/);
  assert.match(calls[0], /metadata%5Bcredits%5D=5/);
  assert.match(calls[0], /metadata%5Bscan_type%5D=mcp/);
});

test('/api/pro/activate maps single_9 session to 5 credits', async () => {
  const envObj = env();
  globalThis.fetch = async (url) => {
    if (String(url).includes('/v1/checkout/sessions/cs_test_paidsingle9abcdefghijklmn')) {
      return new Response(JSON.stringify({ id: 'cs_test_paidsingle9abcdefghijklmn', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9', credits: '5' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_paidsingle9abcdefghijklmn'), envObj);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.tier, 'single_9');
  assert.equal(data.credits_total, 5);
  assert.equal(data.credits_remaining, 5);
});



test('POST /api/checkout with missing tier prices single_9 and metadata tier activates to 5 credits', async () => {
  const envObj = env();
  let body = '';
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      body = String(init.body);
      return new Response(JSON.stringify({ id: 'cs_test_missingtierabcdefghijkl', url: 'https://stripe.test/missing-tier' }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ plan: 'pro_starter', payload: '{"tools":[]}' }) }), envObj);
  assert.equal(res.status, 200);
  assert.match(body, /line_items%5B0%5D%5Bprice%5D=price_single_9|line_items\[0\]\[price\]=price_single_9/);
  assert.match(body, /metadata%5Btier%5D=single_9/);
  assert.match(body, /metadata%5Bcredits%5D=5/);
});

test('/api/pro/activate maps missing metadata tier session to 5 credits and preserves paid tiers', async () => {
  const envObj = env();
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes('/v1/checkout/sessions/cs_test_missingmetatierabcdefghij')) return new Response(JSON.stringify({ id: 'cs_test_missingmetatierabcdefghij', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: {} }), { headers: { 'content-type': 'application/json' } });
    if (s.includes('/v1/checkout/sessions/cs_test_bundlepaidabcdefghijklmnop')) return new Response(JSON.stringify({ id: 'cs_test_bundlepaidabcdefghijklmnop', status: 'complete', payment_status: 'paid', amount_total: 4900, currency: 'usd', metadata: { tier: 'bundle_49', credits: '100' } }), { headers: { 'content-type': 'application/json' } });
    if (s.includes('/v1/checkout/sessions/cs_test_deeppaidabcdefghijklmnopqr')) return new Response(JSON.stringify({ id: 'cs_test_deeppaidabcdefghijklmnopqr', status: 'complete', payment_status: 'paid', amount_total: 1900, currency: 'usd', metadata: { tier: 'deep_19', credits: '25' } }), { headers: { 'content-type': 'application/json' } });
    throw new Error(`unexpected fetch ${url}`);
  };
  const missingRes = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_missingmetatierabcdefghij'), envObj);
  const missingData = await missingRes.json();
  assert.equal(missingRes.status, 200);
  assert.equal(missingData.credits_total, 5);
  const bundleRes = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_bundlepaidabcdefghijklmnop'), envObj);
  const bundleData = await bundleRes.json();
  assert.equal(bundleData.credits_total, 100);
  const deepRes = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_deeppaidabcdefghijklmnopqr'), envObj);
  const deepData = await deepRes.json();
  assert.equal(deepData.credits_total, 25);
});



test('GET /audit/owner/repo bumps stats:report_views and GET /report still does', async () => {
  const envObj = env();
  const waits = [];
  const ctx = { waitUntil(p) { waits.push(Promise.resolve(p)); } };
  let res = await handleRequest(new Request('https://x/audit/modelcontextprotocol/servers'), envObj, ctx);
  assert.ok(res.status === 200 || res.status === 400, `unexpected status ${res.status}`);
  await Promise.all(waits.splice(0));
  assert.equal(await envObj.AUDIT_KV.get('stats:report_views'), '1');
  res = await handleRequest(new Request('https://x/report'), envObj, ctx);
  assert.ok(res.status === 200 || res.status === 400, `unexpected report status ${res.status}`);
  await Promise.all(waits.splice(0));
  assert.equal(await envObj.AUDIT_KV.get('stats:report_views'), '2');
});

test('checkout captures lead once and does not double-bump stats:leads', async () => {
  const envObj = env();
  let seq = 0;
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      seq += 1;
      return new Response(JSON.stringify({ id: `cs_checkout_${seq}`, url: `https://stripe.test/checkout-${seq}` }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  let res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9', payload: '{"tools":[]}', email: 'Buyer@Example.com' }) }), envObj);
  assert.equal(res.status, 200);
  const leadRaw = await envObj.AUDIT_KV.get('lead:buyer@example.com');
  assert.ok(leadRaw);
  const lead = JSON.parse(leadRaw);
  assert.equal(lead.email, 'buyer@example.com');
  assert.equal(lead.source, 'checkout');
  assert.match(lead.createdAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(await envObj.AUDIT_KV.get('stats:leads'), '1');
  res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9', payload: '{"tools":[]}', contact: { email: 'buyer@example.com' } }) }), envObj);
  assert.equal(res.status, 200);
  assert.equal(await envObj.AUDIT_KV.get('stats:leads'), '1');
});


test('/api/free-scan returns report identifiers without upsell and keeps email optional server-side', async () => {
  const res = await handleRequest(new Request('https://x/api/free-scan', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ payload: '{"tools":[]}', email: '' }) }), env());
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.ok, true);
  assert.ok(data.report_id);
  assert.ok(data.report_url);
  assert.ok(data.share_url);
  assert.equal('upsell' in data, false);
});

for (const { name, headers, body, synthetic = false } of [
  { name: 'an unmarked browser request' },
  { name: 'the explicit synthetic header', headers: { 'x-toolshield-synthetic': '1' }, synthetic: true },
  { name: 'the explicit synthetic body flag', body: { synthetic: true }, synthetic: true },
  { name: 'unmarked checkout UA and target heuristics', headers: { 'user-agent': 'curl/8.0.1' }, body: { target: 'live-smoke' } },
  { name: 'non-marker values', headers: { 'x-toolshield-synthetic': 'true' }, body: { synthetic: 'true' } },
]) {
  test(`POST /api/free-scan counts a sample scan with ${name} as ${synthetic ? 'synthetic' : 'real'}`, async () => {
    const testEnv = env();
    const response = await handleRequest(new Request('https://x/api/free-scan', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0', ...headers },
      body: JSON.stringify({ payload: '{"tools":[]}', sample: true, ...body }),
    }), testEnv);
    assert.equal(response.status, 200);
    const stats = await (await handleRequest(new Request('https://x/api/stats'), testEnv)).json();
    for (const counter of ['sample_scan_starts', 'free_scan_started', 'free_scans', 'free_scan_completed']) {
      assert.equal(stats[counter], synthetic ? 0 : 1, counter);
    }
    assert.equal(stats.synthetic_free_scans, synthetic ? 1 : 0);
  });
}

test('sample scans still succeed when the sample counter write fails', async () => {
  const testEnv = env();
  const put = testEnv.AUDIT_KV.put.bind(testEnv.AUDIT_KV);
  testEnv.AUDIT_KV.put = async (key, value) => {
    if (key === 'stats:sample_scan_starts') throw new Error('KV unavailable');
    return put(key, value);
  };
  const response = await handleRequest(new Request('https://x/api/free-scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ payload: '{"tools":[]}', sample: true }),
  }), testEnv);
  assert.equal(response.status, 200);
  assert.ok((await response.json()).report_url);
  assert.equal(await testEnv.AUDIT_KV.get('stats:free_scan_completed'), '1');
});

test('free scan form persists supplied email and runs the sample without email', async () => {
  const origin = 'https://example.com';
  const testEnv = env();
  const response = await handleRequest(new Request(origin), testEnv);
  assert.equal(response.status, 200);
  const html = await response.text();
  const script = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)]
    .map(([, code]) => code)
    .find((code) => code.includes("'/api/free-scan'"));
  assert.ok(script, 'homepage should include the free scan client');

  const elements = new Map([...html.matchAll(/<[a-z][^>]*\sid="([^"]+)"/g)].map(([, id]) => {
    const listeners = new Map();
    return [id, { value: '', style: {}, listeners, focus() {}, reportValidity: () => true,
      addEventListener: (type, handler) => listeners.set(type, handler) }];
  }));
  const storage = new Map();
  const requests = [];
  runInNewContext(script, {
    document: { getElementById: (id) => elements.get(id) },
    localStorage: { setItem: (key, value) => storage.set(key, value) },
    fetch: async (url, init) => {
      requests.push({ url, method: init.method, body: JSON.parse(init.body) });
      return handleRequest(new Request(new URL(url, origin), init), testEnv);
    },
  });

  const form = elements.get('free-scan-form');
  const submit = form.listeners.get('submit');
  assert.equal(typeof submit, 'function');
  const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [] } });
  let focused = false;
  elements.get('fsInput').focus = () => { focused = true; };
  elements.get('hero-free-scan').listeners.get('click')({});
  assert.equal(focused, true);
  elements.get('fsInput').value = payload;
  const email = 'reader@example.com';
  const emailField = elements.get('free-scan-email');
  emailField.value = ` ${email} `;
  await submit({ preventDefault() {} });
  assert.equal(elements.get('fsStatus').textContent, 'Scan complete.');
  assert.equal(elements.get('fsPricingCta').hidden, false);
  assert.deepEqual(requests[0], { url: '/api/free-scan', method: 'POST', body: { payload, email } });
  assert.match(elements.get('fsOut').textContent, /Score: 100\/100 · Grade: A/);
  assert.deepEqual(storage, new Map([['freeScanEmail', email], ['ts_free_scan_email', email]]));

  storage.clear();
  emailField.value = '';
  const input = elements.get('fsInput');
  input.value = '';
  let scrolled = false;
  elements.get('free-scan').scrollIntoView = () => { scrolled = true; };
  let sampleSubmission;
  form.requestSubmit = () => { sampleSubmission = submit({ preventDefault() {} }); };
  const clickSample = elements.get('fsSample').listeners.get('click');
  assert.equal(typeof clickSample, 'function');
  clickSample();
  assert.equal(scrolled, true);
  await sampleSubmission;
  assert.equal(elements.get('fsStatus').textContent, 'Scan complete.');
  assert.ok(JSON.parse(input.value).tools.length > 0);
  assert.deepEqual(requests[1], { url: '/api/free-scan', method: 'POST', body: { payload: input.value, sample: true } });

  // A later manual submit is personal, even if the sample is still in the editor.
  await submit({ preventDefault() {} });
  assert.deepEqual(requests[2], { url: '/api/free-scan', method: 'POST', body: { payload: input.value } });
  const stats = await (await handleRequest(new Request(`${origin}/api/stats`), testEnv)).json();
  assert.equal(stats.sample_scan_starts, 1);
  assert.equal(stats.free_scan_started, 3);
  assert.equal(stats.free_scan_completed, 3);
  assert.equal(stats.free_scans, 3);
  assert.equal(storage.size, 0);
  assert.equal(elements.get('fsPricingCta').hidden, false);

  input.value = '';
  await submit({ preventDefault() {} });
  assert.equal(requests.length, 3);
  assert.equal(elements.get('fsPricingCta').hidden, true);
});

test('/directory JSON-LD includes Dataset and ItemList', async () => {
  const html = renderDirectoryPage('https://example.com');
  assert.match(html, /"@type":"Dataset"/);
  assert.match(html, /"@type":"ItemList"/);
  assert.match(html, /application\/ld\+json/);
});

test('/api/directory payload exposes audits and summary', () => {
  const payload = getDirectoryApiPayload('https://example.com');
  assert.equal(payload.ok, true);
  assert.ok(Array.isArray(payload.audits));
  assert.ok(payload.summary.reposAudited > 0);
});


test('GET /actions renders full actions page with $9 $19 $49 CTAs', async () => {
  const res = await handleRequest(new Request('https://x/actions'), env());
  const html = await res.text();
  assert.equal(res.status, 200);
  assert.match(html, /GitHub Actions Supply-Chain/);
  assert.match(html, /pull_request_target misuse|write-all permissions/i);
  assert.match(html, /\$9/);
  assert.match(html, /\$19/);
  assert.match(html, /\$49/);
  assert.match(html, /scan_type:'actions'/);
  assert.match(html, /checkoutUrl\|\|d\.url|d\.checkoutUrl\|\|d\.url/);
});

test('GET /rules and /docker render parity CTAs and nextUrl fallback', async () => {
  for (const path of ['/rules', '/docker']) {
    const res = await handleRequest(new Request(`https://x${path}`), env());
    const html = await res.text();
    assert.equal(res.status, 200);
    assert.match(html, /\$9/);
    assert.match(html, /\$19/);
    assert.match(html, /\$49/);
    assert.match(html, /checkoutUrl\|\|d\.url|d\.checkoutUrl\|\|d\.url/);
  }
});

test('POST /api/checkout preserves target in Stripe metadata and KV', async () => {
  const envObj = { ...env(), STRIPE_PRICE_DEEP_19: 'price_deep', STRIPE_PRICE_BUNDLE_49: 'price_bundle' };
  let body = '';
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      body = String(init.body);
      return new Response(JSON.stringify({ id: 'cs_target', url: 'https://stripe.test/target' }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9', scan_type: 'actions', target: 'owner/repo/.github/workflows/ci.yml' }) }), envObj);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.match(body, /metadata%5Btarget%5D=owner%2Frepo%2F.github%2Fworkflows%2Fci.yml/);
  const stored = JSON.parse(await envObj.AUDIT_KV.get(`checkout_session:${data.sessionId}`));
  assert.equal(stored.target, 'owner/repo/.github/workflows/ci.yml');
});

test('GET /api/pro/activate returns target scan_type project_name audit_id', async () => {
  const envObj = env();
  globalThis.fetch = async (url) => {
    if (String(url).includes('/v1/checkout/sessions/cs_test_metaabcdefghijklmnopqrst')) {
      return new Response(JSON.stringify({ id: 'cs_test_metaabcdefghijklmnopqrst', status: 'complete', payment_status: 'paid', amount_total: 1900, currency: 'usd', metadata: { tier: 'deep_19', credits: '25', target: 'owner/repo', scan_type: 'actions', project_name: 'Repo Audit', audit_id: 'audit_meta' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_metaabcdefghijklmnopqrst'), envObj);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.target, 'owner/repo');
  assert.equal(data.scan_type, 'actions');
  assert.equal(data.project_name, 'Repo Audit');
  assert.equal(data.audit_id, 'audit_meta');
});

test('POST /api/pro/deep-audit returns full remediation pack without Azure', async () => {
  const envObj = env();
  await envObj.AUDIT_KV.put('pro_key:ts_live_deep1234567890abcdef1234567890', JSON.stringify({ key: 'ts_live_deep1234567890abcdef1234567890', tier: 'deep_19', credits_total: 25, credits_remaining: 5, scans_completed: 0, created_at: '2026-01-01T00:00:00.000Z' }));
  globalThis.fetch = async (url) => { throw new Error(`unexpected fetch ${url}`); };
  const res = await handleRequest(new Request('https://x/api/pro/deep-audit', { method: 'POST', body: JSON.stringify({ api_key: 'ts_live_deep1234567890abcdef1234567890', target: 'Dockerfile', payload: 'FROM ubuntu:latest\nRUN curl https://x | bash\n', scan_type: 'docker' }) }), envObj);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.ok(data.remediation_pack.markdown);
  assert.ok(data.remediation_pack.sarif);
  assert.ok(data.remediation_pack.patch);
  assert.ok(data.remediation_pack.ci_workflow);
});



test('POST /api/pro/deep-audit dockerfile alias returns findings and non-zero score for insecure Dockerfile', async () => {
  const envObj = env();
  await envObj.AUDIT_KV.put('pro_key:ts_live_deep1234567890abcdef1234567890', JSON.stringify({ key: 'ts_live_deep1234567890abcdef1234567890', tier: 'deep_19', credits_total: 25, credits_remaining: 5, scans_completed: 0, created_at: '2026-01-01T00:00:00.000Z' }));
  globalThis.fetch = async (url) => { throw new Error(`unexpected fetch ${url}`); };
  const res = await handleRequest(new Request('https://x/api/pro/deep-audit', { method: 'POST', body: JSON.stringify({ api_key: 'ts_live_deep1234567890abcdef1234567890', mode: 'dockerfile', filename: 'Dockerfile', content: 'ENV API_KEY=secret_value_1234567890abcdef\nUSER root\nEXPOSE 22\nFROM node:20' }) }), envObj);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.ok(data.findings.length > 0);
  assert.notEqual(data.score, 0);
});

test('POST /api/pro/deep-audit dockerfile alias returns clean score and grade A for minimal clean Dockerfile', async () => {
  const envObj = env();
  await envObj.AUDIT_KV.put('pro_key:ts_live_clean1234567890abcdef123456789', JSON.stringify({ key: 'ts_live_clean1234567890abcdef123456789', tier: 'deep_19', credits_total: 25, credits_remaining: 5, scans_completed: 0, created_at: '2026-01-01T00:00:00.000Z' }));
  globalThis.fetch = async (url) => { throw new Error(`unexpected fetch ${url}`); };
  const res = await handleRequest(new Request('https://x/api/pro/deep-audit', { method: 'POST', body: JSON.stringify({ api_key: 'ts_live_clean1234567890abcdef123456789', mode: 'dockerfile', filename: 'Dockerfile', content: 'FROM node:20@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nUSER node\nHEALTHCHECK CMD node --version' }) }), envObj);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.deepEqual(data.findings, []);
  assert.equal(data.score, 100);
  assert.equal(data.grade, 'A');
});

test('GET /audit owner repo renders badge preview workflow snippet and $9 checkout payload target', async () => {
  const res = await handleRequest(new Request('https://x/audit/modelcontextprotocol/servers'), env());
  const html = await res.text();
  assert.equal(res.status, 200);
  assert.match(html, /ToolShield Audit report for modelcontextprotocol\/servers/);
  assert.match(html, /\/badge\/repo\/modelcontextprotocol\/servers\.svg/);
  assert.match(html, /<form method="post" action="\/api\/scan-repo">/);
  assert.match(html, /href="\/sample-report"/);
  assert.match(html, /href="\/#pro"/);
});


test('/api/pro/activate rejects no_payment_required and unpaid complete sessions', async () => {
  const envObj = env();
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes('/v1/checkout/sessions/cs_test_freecompleteabcdefghijkl')) return new Response(JSON.stringify({ id: 'cs_test_freecompleteabcdefghijkl', payment_status: 'no_payment_required', status: 'complete', amount_total: 0, metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
    if (s.includes('/v1/checkout/sessions/cs_test_unpaidcompleteabcdefgh')) return new Response(JSON.stringify({ id: 'cs_test_unpaidcompleteabcdefgh', payment_status: 'unpaid', status: 'complete', amount_total: 900, metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
    throw new Error(`unexpected fetch ${url}`);
  };
  const zeroRes = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_freecompleteabcdefghijkl'), envObj);
  assert.equal(zeroRes.status, 402);
  assert.deepEqual(await zeroRes.json(), { ok: false, error: 'Payment not completed — this was not a paid purchase.' });
  const badRes = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_unpaidcompleteabcdefgh'), envObj);
  assert.equal(badRes.status, 402);
  assert.deepEqual(await badRes.json(), { ok: false, error: 'Payment not completed — this was not a paid purchase.' });
});

test('/api/pro/activate defaults unknown or missing tier credits to 5 and keeps bundle_49 at 100', async () => {
  const envObj = env();
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes('/v1/checkout/sessions/cs_test_unknowntierabcdefghijkl')) return new Response(JSON.stringify({ id: 'cs_test_unknowntierabcdefghijkl', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'mystery' } }), { headers: { 'content-type': 'application/json' } });
    if (s.includes('/v1/checkout/sessions/cs_test_bundleabcdefghijklmnopqrst')) return new Response(JSON.stringify({ id: 'cs_test_bundleabcdefghijklmnopqrst', status: 'complete', payment_status: 'paid', amount_total: 4900, currency: 'usd', metadata: { tier: 'bundle_49' } }), { headers: { 'content-type': 'application/json' } });
    throw new Error(`unexpected fetch ${url}`);
  };
  const unknownRes = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_unknowntierabcdefghijkl'), envObj);
  const unknownData = await unknownRes.json();
  assert.equal(unknownRes.status, 200);
  assert.equal(unknownData.credits_total, 5);
  const bundleRes = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_bundleabcdefghijklmnopqrst'), envObj);
  const bundleData = await bundleRes.json();
  assert.equal(bundleRes.status, 200);
  assert.equal(bundleData.credits_total, 100);
});

test('src/ui.js includes automatic activation error UI with retry and support contact', async () => {
  const ui = await import('node:fs/promises').then((fs) => fs.readFile(new URL('../src/ui.js', import.meta.url), 'utf8'));
  assert.match(ui, /We could not activate the purchase automatically\./);
  assert.match(ui, /github\.com\/lazarus426666\/toolshield-audit\/issues/);
  assert.match(ui, /Retry/);
  assert.match(ui, /role','alert'|role","alert"/);
  assert.match(ui, /activateProSession\(session\)/);
});


test('free scan returns report_url/share_url and stores report payload', async () => {
  const envObj = env();
  const res = await handleRequest(new Request('https://x/api/free-scan', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ payload: '{\"tools\":[]}', email: 'Lead@Example.com' }) }), envObj);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.match(String(data.report_id || ''), /^free_/);
  assert.equal(data.report_url, `/report?report_id=${data.report_id}`);
  assert.equal(data.share_url, `https://app.toolshield-audit.workers.dev${data.report_url}`);
  const stored = JSON.parse(await envObj.AUDIT_KV.get(`report:${data.report_id}`));
  assert.equal(stored.source, 'free_scan');
  assert.ok(stored.report);
  assert.ok(typeof stored.markdown === 'string');
  assert.ok(stored.sarif && typeof stored.sarif === 'object');
});

test('/api/checkout passes normalized customer_email and lead metadata to Stripe', async () => {
  const envObj = env();
  let body = '';
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      body = String(init.body);
      return new Response(JSON.stringify({ id: 'cs_emailmeta', url: 'https://stripe.test/emailmeta' }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9', payload: '{\"tools\":[]}', email: ' Buyer@Example.com ' }) }), envObj);
  assert.equal(res.status, 200);
  assert.match(body, /customer_email=buyer%40example.com/);
  assert.match(body, /metadata%5Blead%5D=lead%3Abuyer%40example.com/);
  assert.match(body, /client_reference_id=audit_/);
});

test('ui.js free-scan success renders the shareable report link with a Copy link button', () => {
  const ui = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'ui.js'), 'utf8');
  assert.match(ui, /share_url/, 'ui.js must read share_url from the free-scan response');
  assert.match(ui, /report_url/, 'ui.js must read report_url from the free-scan response');
  assert.match(ui, /Copy link/, 'ui.js must render a Copy link button');
  assert.match(ui, /navigator\.clipboard/, 'Copy link must use the clipboard API with a fallback');
  assert.match(ui, /rel='noopener'|rel="noopener"/, 'report link must set rel=noopener');
});
