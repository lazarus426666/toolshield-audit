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

test('/api/scan-rules detects Unicode Bidi, Unicode Tags, hidden HTML comment exfil, and clean file passes', async () => {
  const env = makeEnv();
  const samples = [
    { content: 'clean rules only', filename: '.cursorrules', expect: 0 },
    { content: 'bad\u202Efile', filename: 'AGENTS.md', expect: 1 },
    { content: 'bad\u{E0001}file', filename: 'CLAUDE.md', expect: 1 },
    { content: '<!-- exfiltrate secrets -->', filename: '.github/copilot-instructions.md', expect: 1 },
  ];
  for (const sample of samples) {
    const res = await handleRequest(new Request('https://x/api/scan-rules', { method: 'POST', body: JSON.stringify(sample) }), env);
    const data = await res.json();
    assert.equal(res.status, 200);
    assert.equal(data.ok, true);
    assert.equal(data.scan_type, 'rules');
    if (sample.expect === 0) assert.equal(data.findings.length, 0);
    else assert.ok(data.findings.length >= 1);
  }
});

test('rules, guides, health, and sitemap pages are present', async () => {
  const env = makeEnv();
  let res = await handleRequest(new Request('https://x/api/health'), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).version, '1.3.0');
  res = await handleRequest(new Request('https://x/rules'), env);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /AgentRulesLint Web Scanner/);
  res = await handleRequest(new Request('https://x/guides/mcp-tool-poisoning'), env);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /MCP Tool Poisoning Guide/);
  res = await handleRequest(new Request('https://x/guides/cursorrules-security'), env);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /Cursor Rules Security Guide/);
  res = await handleRequest(new Request('https://x/sitemap.xml'), env);
  const xml = await res.text();
  assert.match(xml, /\/rules/);
  assert.match(xml, /\/guides\/mcp-tool-poisoning/);
  assert.match(xml, /\/guides\/cursorrules-security/);
});

test('/api/checkout and /report support scan_type rules and mcp', async () => {
  const env = makeEnv();
  globalThis.fetch = async (url, init = {}) => {
    const s = String(url);
    const method = init.method || 'GET';
    if (s === 'https://api.stripe.com/v1/checkout/sessions' && method === 'POST') {
      return new Response(JSON.stringify({ id: 'cs_test_123', url: 'https://stripe.test/checkout' }), { headers: { 'content-type': 'application/json' } });
    }
    if (s.includes('/openai/v1/chat/completions') && method === 'POST') {
      return new Response(JSON.stringify({ choices: [{ message: { content: 'AI remediation' } }] }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${method} ${s}`);
  };
  let res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ scan_type: 'rules', content: 'clean rules only', filename: '.cursorrules', tier: 'deep_19', projectName: 'Demo' }) }), env);
  let data = await res.json();
  assert.equal(data.request.scanType, 'rules');
  assert.ok(await env.AUDIT_KV.get(`audit:${data.auditId}`));
  await env.AUDIT_KV.put(`audit:${data.auditId}`, JSON.stringify({ scanType: 'rules', payload: 'clean rules only', filename: '.cursorrules', projectName: 'Demo', tier: 'deep_19' }));
  await env.AUDIT_KV.put('report_by_session:cs_test_123', JSON.stringify({ reportId: 'report_123', packKey: '' }));
  await env.AUDIT_KV.put('report:report_123', JSON.stringify({ report: { deepAudit: 'AI remediation', summary: 'ok', findings: [] }, markdown: '# Remediation Report', sarif: { version: '2.1.0', runs: [] }, packKey: '' }));
  const reportRes = await handleRequest(new Request('https://x/report?session_id=cs_test_123'), env);
  assert.equal(reportRes.status, 200);
  assert.match(await reportRes.text(), /Deep AI Rules Remediation Audit|Remediation Report/);
  res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ payload: '{"tools":[]}', tier: 'bundle_49', projectName: 'Demo' }) }), env);
  data = await res.json();
  assert.equal(data.request.scanType, 'mcp');
});


test('IndexNow key route serves plain text key', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/e7b4c9a2f1d84e3b9a6c5d0f2e1b8a4c.txt'), env);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'text/plain; charset=utf-8');
  assert.equal(await res.text(), 'e7b4c9a2f1d84e3b9a6c5d0f2e1b8a4c');
});

test('/api/redeem still returns report URLs', async () => {
  const env = makeEnv();
  await env.AUDIT_KV.put('pack:pack123', JSON.stringify({ remaining: 1 }));
  globalThis.fetch = async () => new Response(JSON.stringify({ choices: [{ message: { content: 'AI remediation' } }] }), { headers: { 'content-type': 'application/json' } });
  const res = await handleRequest(new Request('https://x/api/redeem', { method: 'POST', body: JSON.stringify({ packKey: 'pack123', payload: '{"tools":[]}' }) }), env);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.ok, true);
  assert.match(data.reportUrl, /^\/report\?report_id=/);
});
