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

test('core pages and metadata include docker additions', async () => {
  const env = makeEnv();
  let res = await handleRequest(new Request('https://x/api/health'), env);
  assert.equal((await res.json()).version, '1.7.0');
  res = await handleRequest(new Request('https://x/docker'), env);
  assert.match(await res.text(), /docker-compose|Deep AI Audit|mode: 'docker'|mode:\"docker\"|Scan Docker/i);
  res = await handleRequest(new Request('https://x/guides/dockerfile-security'), env);
  assert.match(await res.text(), /docker.sock|privileged|non-root|supply chain/i);
  res = await handleRequest(new Request('https://x/sitemap.xml'), env);
  const xml = await res.text();
  assert.match(xml, /\/docker/);
  assert.match(xml, /\/guides\/dockerfile-security/);
  res = await handleRequest(new Request('https://x/llms.txt'), env);
  assert.match(await res.text(), /docker_mcp/);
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

test('/mcp/docker supports GET POST OPTIONS with annotations', async () => {
  const env = makeEnv();
  let res = await handleRequest(new Request('https://x/mcp/docker', { method: 'OPTIONS' }), env);
  assert.equal(res.status, 204);
  res = await handleRequest(new Request('https://x/mcp/docker', { method: 'GET' }), env);
  let data = await res.json();
  assert.deepEqual(data.annotations, { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });
  res = await handleRequest(new Request('https://x/mcp/docker', { method: 'POST', body: JSON.stringify({ dockerfile: 'FROM ubuntu:latest' }) }), env);
  data = await res.json();
  assert.deepEqual(data.result.annotations, { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });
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
