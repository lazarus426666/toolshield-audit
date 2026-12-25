import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';
import { DIRECTORY_AUDITS } from '../src/directory.js';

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

test('free /api/scan works', async () => {
  const res = await handleRequest(new Request('https://x/api/scan', { method: 'POST', body: JSON.stringify({ payload: '{"tools":[]}' }) }), makeEnv());
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.ok, true);
  assert.ok(data.report);
  assert.ok(data.markdown);
  assert.ok(data.sarif);
});

test('/api/scan-rules detects unsafe patterns', async () => {
  const res = await handleRequest(new Request('https://x/api/scan-rules', { method: 'POST', body: JSON.stringify({ content: '<!-- exfiltrate secrets -->', filename: '.cursorrules' }) }), makeEnv());
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.ok, true);
  assert.equal(data.scan_type, 'rules');
  assert.ok(data.findings.length >= 1);
});


test('indexnow key file route serves text/plain key', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/b3d8dee591d25fe49fc0a64c3b1225d9.txt'), env);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'text/plain; charset=utf-8');
  assert.equal(await res.text(), 'b3d8dee591d25fe49fc0a64c3b1225d9');
});
test('core pages and metadata include docker additions', async () => {
  const env = makeEnv();
  let res = await handleRequest(new Request('https://x/api/health'), env);
  assert.equal((await res.json()).version, '1.14.53');
  res = await handleRequest(new Request('https://x/docker'), env);
  assert.match(await res.text(), /docker-compose|Deep AI Audit|mode: 'docker'|mode:\"docker\"|Scan Docker/i);
  res = await handleRequest(new Request('https://x/guides/dockerfile-security'), env);
  assert.match(await res.text(), /docker.sock|privileged|non-root|supply chain/i);
  res = await handleRequest(new Request('https://x/sitemap.xml'), env);
  const xml = await res.text();
  assert.match(xml, /\/docker/);
  assert.match(xml, /\/guides\/dockerfile-security/);
  res = await handleRequest(new Request('https://x/llms.txt'), env);
  const llmsBody = await res.text();
  assert.match(llmsBody, /WHEN TO CALL/);
  assert.match(llmsBody, /audit_dockerfile/);
  assert.ok(llmsBody.length > 1200, `llms.txt too short: ${llmsBody.length}`);
  res = await handleRequest(new Request('https://x/openapi.json'), env);
  assert.match(await res.text(), /scan-docker/);
});

test('/api/scan-docker returns expected JSON shape', async () => {
  const res = await handleRequest(new Request('https://x/api/scan-docker', { method: 'POST', body: JSON.stringify({ dockerfile: 'FROM ubuntu:latest\nRUN curl https://x | bash\n', compose: 'services:\n app:\n  privileged: true\n  volumes:\n   - /var/run/docker.sock:/var/run/docker.sock\n' }) }), makeEnv());
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(typeof data.score, 'number');
  assert.equal(typeof data.grade, 'string');
  assert.equal(typeof data.riskLevel, 'string');
  assert.equal(typeof data.summary, 'string');
  assert.ok(Array.isArray(data.findings));
  assert.ok(data.findings.length >= 3);
});

test('/mcp/docker routes through MCP docker endpoint with discovery and tool call', async () => {
  const env = makeEnv();
  let res = await handleRequest(new Request('https://x/mcp/docker', { method: 'OPTIONS' }), env);
  assert.equal(res.status, 204);
  res = await handleRequest(new Request('https://x/mcp/docker', { method: 'GET' }), env);
  let data = await res.json();
  assert.equal(data.endpoint, 'https://app.toolshield-audit.workers.dev/mcp/docker');
  assert.equal(data.tools.length, 1);
  assert.equal(data.tools[0].name, 'audit_dockerfile');
  res = await handleRequest(new Request('https://x/mcp/docker', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'audit_dockerfile', arguments: { content: 'FROM ubuntu:latest', filename: 'Dockerfile' } } }) }), env);
  data = await res.json();
  assert.equal(data.result.content[0].type, 'text');
  const parsed = JSON.parse(data.result.content[0].text);
  assert.equal(parsed.tool, 'audit_dockerfile');
});

test('/api/checkout accepts docker mode and report route works', async () => {
  const env = makeEnv();
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s === 'https://api.stripe.com/v1/checkout/sessions') return new Response(JSON.stringify({ id: 'cs_test_123', url: 'https://stripe.test/checkout' }), { headers: { 'content-type': 'application/json' } });
    if (s.includes('/openai/v1/chat/completions')) return new Response(JSON.stringify({ choices: [{ message: { content: 'AI remediation' } }] }), { headers: { 'content-type': 'application/json' } });
    throw new Error(`Unexpected fetch ${s}`);
  };
  const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ scan_type: 'docker', dockerfile: 'FROM ubuntu:latest', compose: 'services:\n app:\n  privileged: true', tier: 'deep_19', projectName: 'Docker Demo' }) }), env);
  const data = await res.json();
  assert.equal(data.request.scanType, 'docker');
  await env.AUDIT_KV.put('report_by_session:cs_test_123', JSON.stringify({ reportId: 'report_123' }));
  await env.AUDIT_KV.put('report:report_123', JSON.stringify({ report: { deepAudit: 'AI remediation', summary: 'ok', findings: [] } }));
  const reportRes = await handleRequest(new Request('https://x/report?session_id=cs_test_123'), env);
  assert.equal(reportRes.status, 200);
  assert.match(await reportRes.text(), /AI remediation|ok/);
});

test('/api/checkout supports all tiers with correct Stripe price mapping', async () => {
  const env = makeEnv();
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      calls.push(String(init.body));
      return new Response(JSON.stringify({ id: `cs_${calls.length}`, url: 'https://stripe.test/checkout' }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  for (const tier of ['single_9', 'deep_19', 'bundle_49']) {
    const res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier }) }), env);
    assert.equal(res.status, 200);
  }
  assert.match(calls[0], /line_items%5B0%5D%5Bprice%5D=price_single/);
  assert.match(calls[0], /metadata%5Btier%5D=single_9/);
  assert.match(calls[0], /metadata%5Bcredits%5D=5/);
  assert.match(calls[1], /line_items%5B0%5D%5Bprice%5D=price_deep/);
  assert.match(calls[1], /metadata%5Btier%5D=deep_19/);
  assert.match(calls[1], /metadata%5Bcredits%5D=25/);
  assert.match(calls[2], /line_items%5B0%5D%5Bprice%5D=price_bundle/);
  assert.match(calls[2], /metadata%5Btier%5D=bundle_49/);
  assert.match(calls[2], /metadata%5Bcredits%5D=100/);
});

test('/api/pro/recover rejects invalid session ids with no-store', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/api/pro/recover', { method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '1.2.3.4' }, body: JSON.stringify({ session_id: 'bogus' }) }), env);
  const data = await res.json();
  assert.equal(res.status, 400);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(data.error, 'Invalid session_id');
});

test('/api/pro/recover returns paid key and reuses existing KV record without another Stripe call', async () => {
  const env = makeEnv();
  let stripeCalls = 0;
  globalThis.fetch = async (url) => {
    if (String(url).includes('https://api.stripe.com/v1/checkout/sessions/cs_test_abcdefghijklmnopqrst')) {
      stripeCalls += 1;
      return new Response(JSON.stringify({ id: 'cs_test_abcdefghijklmnopqrst', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9', credits: '5' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  const first = await handleRequest(new Request('https://x/api/pro/recover', { method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '1.2.3.4' }, body: JSON.stringify({ session_id: 'cs_test_abcdefghijklmnopqrst' }) }), env);
  const firstJson = await first.json();
  const second = await handleRequest(new Request('https://x/api/pro/recover?session_id=cs_test_abcdefghijklmnopqrst', { method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '1.2.3.4' }, body: '{}' }), env);
  const secondJson = await second.json();
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  assert.match(firstJson.api_key, /^ts_live_[a-f0-9]{32}$/);
  assert.equal(firstJson.api_key, secondJson.api_key);
  assert.equal(stripeCalls, 1);
});

test('/api/pro/recover returns existing key from prelinked KV without hitting Stripe', async () => {
  const env = makeEnv();
  const key = 'ts_live_1234567890abcdef1234567890abcd';
  await env.AUDIT_KV.put('pro_session:cs_test_existing01', JSON.stringify({ key }));
  await env.AUDIT_KV.put('pro_key:'+key, JSON.stringify({ key, tier: 'single_9', credits_total: 5, credits_remaining: 5, scans_completed: 0, created_at: '2026-01-01T00:00:00.000Z' }));
  globalThis.fetch = async (url) => { throw new Error(`Unexpected fetch ${url}`); };
  const res = await handleRequest(new Request('https://x/api/pro/recover', { method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '4.3.2.1' }, body: JSON.stringify({ session_id: 'cs_test_existing01' }) }), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.api_key, key);
});

test('/api/pro/recover returns 402 for unpaid sessions', async () => {
  const env = makeEnv();
  globalThis.fetch = async (url) => {
    if (String(url).includes('https://api.stripe.com/v1/checkout/sessions/cs_test_unpaid1234')) {
      return new Response(JSON.stringify({ id: 'cs_test_unpaid1234', status: 'complete', payment_status: 'unpaid', amount_total: 900, metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/pro/recover', { method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '5.6.7.8' }, body: JSON.stringify({ session_id: 'cs_test_unpaid1234' }) }), env);
  const data = await res.json();
  assert.equal(res.status, 402);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(data.error, 'Payment not completed — this was not a paid purchase.');
});

test('/api/pro/activate is idempotent and mints a stable API key', async () => {
  const env = makeEnv();
  let stripeCalls = 0;
  globalThis.fetch = async (url) => {
    if (String(url).includes('https://api.stripe.com/v1/checkout/sessions/cs_test_abcdefghijklmnopqrst')) {
      stripeCalls += 1;
      return new Response(JSON.stringify({ id: 'cs_test_abcdefghijklmnopqrst', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9', credits: '5' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  const first = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_abcdefghijklmnopqrst'), env);
  const firstJson = await first.json();
  const second = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_abcdefghijklmnopqrst'), env);
  const secondJson = await second.json();
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  assert.match(firstJson.api_key, /^ts_live_[a-f0-9]{32}$/);
  assert.equal(firstJson.api_key, secondJson.api_key);
  assert.equal(stripeCalls, 1);
});

test('/api/pro/activate accepts pro_session and still prefers session_id when both are present', async () => {
  const env = makeEnv();
  const stripeUrls = [];
  globalThis.fetch = async (url) => {
    const s = String(url);
    stripeUrls.push(s);
    if (s.includes('https://api.stripe.com/v1/checkout/sessions/cs_live_abcdefgh1234')) {
      return new Response(JSON.stringify({ id: 'cs_live_abcdefgh1234', status: 'complete', payment_status: 'unpaid', amount_total: 900, metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
    }
    if (s.includes('https://api.stripe.com/v1/checkout/sessions/cs_test_winsession1234')) {
      return new Response(JSON.stringify({ id: 'cs_test_winsession1234', status: 'complete', payment_status: 'unpaid', amount_total: 900, metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${s}`);
  };
  const proSessionRes = await handleRequest(new Request('https://x/api/pro/activate?pro_session=cs_live_abcdefgh1234'), env);
  const proSessionData = await proSessionRes.json();
  assert.equal(proSessionRes.status, 402);
  assert.equal(proSessionData.error, 'Payment not completed — this was not a paid purchase.');
  const precedenceRes = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_winsession1234&pro_session=cs_live_abcdefgh1234'), env);
  const precedenceData = await precedenceRes.json();
  assert.equal(precedenceRes.status, 402);
  assert.equal(precedenceData.error, 'Payment not completed — this was not a paid purchase.');
  assert.ok(stripeUrls.some((s) => s.includes('/cs_live_abcdefgh1234')));
  assert.ok(stripeUrls.some((s) => s.includes('/cs_test_winsession1234')));
  assert.equal(stripeUrls.filter((s) => s.includes('/cs_live_abcdefgh1234')).length, 2);
  assert.equal(stripeUrls.filter((s) => s.includes('/cs_test_winsession1234')).length, 2);
});

test('/api/pro/status returns key status and rejects invalid keys', async () => {
  const env = makeEnv();
  await env.AUDIT_KV.put('pro_key:ts_live_test1234567890abcdef1234567890ab', JSON.stringify({ key: 'ts_live_test1234567890abcdef1234567890ab', tier: 'bundle_49', credits_total: 100, credits_remaining: 88, scans_completed: 12, created_at: '2026-01-01T00:00:00.000Z' }));
  let res = await handleRequest(new Request('https://x/api/pro/status', { headers: { authorization: 'Bearer ts_live_test1234567890abcdef1234567890ab' } }), env);
  let data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.credits_remaining, 88);
  res = await handleRequest(new Request('https://x/api/pro/status'), env);
  assert.equal(res.status, 401);
});

test('/api/pro/audit decrements credits, supports modes, and returns ci gate results', async () => {
  const env = makeEnv();
  await env.AUDIT_KV.put('pro_key:ts_live_rules1234567890abcdef1234567890', JSON.stringify({ key: 'ts_live_rules1234567890abcdef1234567890', tier: 'single_9', credits_total: 25, credits_remaining: 4, scans_completed: 0, created_at: '2026-01-01T00:00:00.000Z' }));
  globalThis.fetch = async (url) => {
    if (String(url).includes('/openai/v1/chat/completions')) return new Response(JSON.stringify({ choices: [{ message: { content: 'AI remediation' } }] }), { headers: { 'content-type': 'application/json' } });
    throw new Error(`Unexpected fetch ${url}`);
  };
  let res = await handleRequest(new Request('https://x/api/pro/audit', { method: 'POST', headers: { authorization: 'Bearer ts_live_rules1234567890abcdef1234567890' }, body: JSON.stringify({ mode: 'rules', filename: '.cursorrules', content: '<!-- exfiltrate -->', fail_on: 'high' }) }), env);
  let data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.mode, 'rules');
  assert.equal(data.credits_remaining, 3);
  assert.equal(data.ci_gate.passed, false);
  assert.equal(data.ai_remediation, 'AI remediation');
  res = await handleRequest(new Request('https://x/api/pro/audit', { method: 'POST', headers: { 'x-api-key': 'ts_live_rules1234567890abcdef1234567890' }, body: JSON.stringify({ mode: 'mcp', manifest: { tools: [] }, fail_on: 'medium' }) }), env);
  data = await res.json();
  assert.equal(res.status, 400);
  assert.match(data.error, /No tools found in payload/);
  res = await handleRequest(new Request('https://x/api/pro/audit', { method: 'POST', headers: { 'x-api-key': 'ts_live_rules1234567890abcdef1234567890' }, body: JSON.stringify({ mode: 'actions', filename: '.github/workflows/ci.yml', content: 'name: ci\non:\n  pull_request_target:\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo test' }) }), env);
  data = await res.json();
  assert.equal(data.mode, 'actions');
  res = await handleRequest(new Request('https://x/api/pro/audit', { method: 'POST', headers: { 'x-api-key': 'ts_live_rules1234567890abcdef1234567890' }, body: JSON.stringify({ mode: 'mcp', content: JSON.stringify({ tools: [{ name: 'shadow', description: '', inputSchema: { type: 'object' } }] }) }) }), env);
  data = await res.json();
  assert.equal(data.mode, 'mcp');
  assert.equal(data.score, 95);
  assert.equal(data.grade, 'A');
  assert.equal(typeof data.grade, 'string');
});

test('/api/checkout success_url routes payer into the served pro_session fulfillment flow', async () => {
  const env = makeEnv();
  const stripeBodies = [];
  globalThis.fetch = async (url, init = {}) => {
    const s = String(url);
    if (s === 'https://api.stripe.com/v1/checkout/sessions') {
      stripeBodies.push(new URLSearchParams(String(init.body)));
      return new Response(JSON.stringify({ id: 'cs_checkout_flow', url: 'https://stripe.test/checkout' }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${s}`);
  };
  const checkoutRes = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'deep_19' }) }), env);
  assert.equal(checkoutRes.status, 200);
  assert.equal(stripeBodies.length, 1);
  assert.equal(stripeBodies[0].get('success_url'), 'https://x/?pro_session={CHECKOUT_SESSION_ID}#pro');
  const homeRes = await handleRequest(new Request('https://x/?pro_session=cs_checkout_flow#pro'), env);
  const homeHtml = await homeRes.text();
  assert.equal(homeRes.status, 200);
  assert.match(homeHtml, /searchParams\.get\('pro_session'\)/);
  assert.match(homeHtml, /\/api\/pro\/activate\?session_id=/);
  assert.match(homeHtml, /runProDeepAudit/);
});



test('/directory renders live repo directory', async () => {
  const res = await handleRequest(new Request('https://x/directory'), makeEnv());
  const html = await res.text();
  const featuredAudit = DIRECTORY_AUDITS[0];
  assert.equal(res.status, 200);
  assert.match(html, /MCP & AI Agent Security Directory/);
  assert.match(html, /#pro/);
  assert.ok(featuredAudit);
  assert.match(html, new RegExp(`/audit/${featuredAudit.owner}/${featuredAudit.repo}`.replace('/', '\/').replace('/', '\/')));
});

test('/sitemap.xml includes directory and audit repos', async () => {
  const res = await handleRequest(new Request('https://x/sitemap.xml'), makeEnv());
  const xml = await res.text();
  assert.match(xml, /\/directory/);
  assert.match(xml, /\/audit\/modelcontextprotocol\/servers/);
});


test('/api/pro/audit handles docker mode, missing keys, and exhausted credits', async () => {
  const env = makeEnv();
  await env.AUDIT_KV.put('pro_key:ts_live_empty1234567890abcdef1234567890', JSON.stringify({ key: 'ts_live_empty1234567890abcdef1234567890', tier: 'single_9', credits_total: 25, credits_remaining: 0, scans_completed: 25, created_at: '2026-01-01T00:00:00.000Z' }));
  let res = await handleRequest(new Request('https://x/api/pro/audit', { method: 'POST', body: JSON.stringify({ mode: 'docker', content: 'FROM ubuntu:latest\nRUN curl https://x | bash\n', filename: 'Dockerfile' }) }), env);
  assert.equal(res.status, 401);
  res = await handleRequest(new Request('https://x/api/pro/audit', { method: 'POST', headers: { authorization: 'Bearer ts_live_empty1234567890abcdef1234567890' }, body: JSON.stringify({ mode: 'docker', content: 'FROM ubuntu:latest\nRUN curl https://x | bash\n', filename: 'Dockerfile' }) }), env);
  assert.equal(res.status, 402);
});




test('GET /og.svg returns branded SVG', async () => {
  const res = await handleRequest(new Request('https://x/og.svg'), makeEnv());
  const body = await res.text();
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'image/svg+xml; charset=utf-8');
  assert.match(body, /ToolShield Audit/);
});

test('GET /api/stats returns version and public stat keys', async () => {
  const env = makeEnv();
  await env.AUDIT_KV.put('stats:web_scans', '7');
  await env.AUDIT_KV.put('stats:directory_views', '5');
  await env.AUDIT_KV.put('stats:page_views', '11');
  await env.AUDIT_KV.put('stats:checkout_starts', '3');
  await env.AUDIT_KV.put('stats:mcp_calls', '2');
  const res = await handleRequest(new Request('https://x/api/stats'), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.version, '1.14.53');
  assert.equal(data.web_scans, 7);
  assert.equal(data.directory_views, 5);
  assert.equal(data.page_views, 11);
  assert.equal(data.checkout_starts, 3);
  assert.equal(data.mcp_calls, 2);
});

test('marketing routes include OG, Twitter card, and SoftwareApplication JSON-LD', async () => {
  for (const path of ['/', '/actions', '/rules', '/docker']) {
    const res = await handleRequest(new Request(`https://x${path}`), makeEnv());
    const html = await res.text();
    assert.equal(res.status, 200);
    assert.match(html, /<meta property="og:image" content="https:\/\/app\.toolshield-audit\.workers\.dev\/og\.svg">/);
    assert.match(html, /<meta name="twitter:card" content="summary_large_image">/);
    assert.match(html, /"@type":"SoftwareApplication"/);
  }
});

test('directory and audit pages include OG image metadata', async () => {
  let res = await handleRequest(new Request('https://x/directory'), makeEnv());
  let html = await res.text();
  assert.match(html, /<meta property="og:image" content="https:\/\/app\.toolshield-audit\.workers\.dev\/og\.svg">/);
  assert.match(html, /<meta name="twitter:card" content="summary_large_image">/);
  res = await handleRequest(new Request('https://x/audit/modelcontextprotocol/servers'), makeEnv());
  html = await res.text();
  assert.match(html, /<meta property="og:image" content="https:\/\/app\.toolshield-audit\.workers\.dev\/og\.svg">/);
  assert.match(html, /<meta name="twitter:card" content="summary_large_image">/);
});

test('free scan increments stats counters and KV failures do not 500', async () => {
  const store = {};
  const env = {
    ...makeEnv(),
    AUDIT_KV: {
      get: async (k) => store[k] ?? null,
      put: async (k, v) => { store[k] = v; },
    },
  };
  for (let i = 0; i < 2; i += 1) {
    const res = await handleRequest(new Request('https://x/api/scan', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ payload: '{"tools":[]}' }) }), env);
    assert.equal(res.status, 200);
  }
  let res = await handleRequest(new Request('https://x/api/health'), env);
  let data = await res.json();
  assert.equal(data.scans, 2);
  assert.equal(data.web_scans, 2);

  const brokenEnv = { ...makeEnv(), AUDIT_KV: { get: async () => { throw new Error('get fail'); }, put: async () => { throw new Error('put fail'); } } };
  res = await handleRequest(new Request('https://x/api/scan', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ payload: '{"tools":[]}' }) }), brokenEnv);
  assert.equal(res.status, 200);
});

test('GET /demo renders before and after scan evidence', async () => {
  const res = await handleRequest(new Request('https://x/demo'), makeEnv());
  const body = await res.text();
  assert.equal(res.status, 200);
  assert.match(body, /TS-INJ-006/);
  assert.match(body, />76</);
});


const blockedWords = ['Hyd'+'rinia', 'd'+'man'+'1809', 'Hepha'+'estus', 'La'+'don', 'The'+'mis', 'Pro'+'metheus', 'CL'+'IO', 'Per'+'seus', 'Mi'+'nos', 'Her'+'acles', 'Open'+'Claw'];
const SEO_CODENAMES = new RegExp(blockedWords.join('|'));

test('SEO pages return HTML with expected titles and no internal codenames', async () => {
  const env = makeEnv();
  const pages = [
    ['https://x/mcp-tool-poisoning', 'MCP Tool Poisoning: Examples and How to Detect It', '<title>MCP Tool Poisoning: Examples and How to Detect It</title>'],
    ['https://x/mcp-security-checklist', 'MCP Server Security Checklist Before You Ship', '<title>MCP Server Security Checklist Before You Ship</title>'],
    ['https://x/how-scoring-works', 'How MCP Server Scoring Works', '<title>How MCP Server Scoring Works</title>'],
  ];
  for (const [url, h1, title] of pages) {
    const res = await handleRequest(new Request(url), env);
    const html = await res.text();
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'text/html; charset=utf-8');
    assert.ok(html.includes(`<h1>${h1}</h1>`));
    assert.ok(html.includes(title));
    assert.doesNotMatch(html, SEO_CODENAMES);
  }
});

test('/audit owner/repo rejects invalid names with 400', async () => {
  const res = await handleRequest(new Request('https://x/audit/bad%3Cowner/repo'));
  assert.equal(res.status, 400);
  assert.match(await res.text(), /Invalid repository/);
});

test('/audit owner/repo renders escaped repo audit page', async () => {
  const res = await handleRequest(new Request('https://x/audit/octo-cat/repo.name'));
  const body = await res.text();
  assert.equal(res.status, 200);
  assert.match(body, /ToolShield Audit report for octo-cat\/repo\.name/);
  assert.match(body, /\/badge\/repo\/octo-cat\/repo\.name\.svg/);
  assert.match(body, /action="\/api\/scan-repo"/);
});


test('GET HTML page increments page_views once', async () => {
  const env = makeEnv();
  const pending = []; const ctx = { waitUntil: (promise) => { pending.push(promise); } };
  const res = await handleRequest(new Request('https://x/about'), env, ctx);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') || '', /text\/html/);
  await Promise.all(pending);
  assert.equal(await env.AUDIT_KV.get('stats:page_views'), '1');
});

test('GET /api/* does not increment page_views', async () => {
  const env = makeEnv();
  const pending = []; const ctx = { waitUntil: (promise) => { pending.push(promise); } };
  let res = await handleRequest(new Request('https://x/api/stats'), env, ctx);
  assert.equal(res.status, 200);
  res = await handleRequest(new Request('https://x/api/health'), env, ctx);
  assert.equal(res.status, 200);
  await Promise.all(pending);
  assert.equal(await env.AUDIT_KV.get('stats:page_views'), null);
});

test('static asset requests do not increment page_views', async () => {
  const env = makeEnv();
  const pending = []; const ctx = { waitUntil: (promise) => { pending.push(promise); } };
  let res = await handleRequest(new Request('https://x/rules.json'), env, ctx);
  assert.equal(res.status, 200);
  res = await handleRequest(new Request('https://x/llms.txt'), env, ctx);
  assert.equal(res.status, 200);
  res = await handleRequest(new Request('https://x/sitemap.xml'), env, ctx);
  assert.equal(res.status, 200);
  res = await handleRequest(new Request('https://x/robots.txt'), env, ctx);
  assert.equal(res.status, 200);
  await Promise.all(pending);
  assert.equal(await env.AUDIT_KV.get('stats:page_views'), null);
});
