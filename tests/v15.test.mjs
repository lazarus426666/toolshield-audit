import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

class KV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.get(k) ?? null; }
  async put(k, v) { this.m.set(k, v); }
}
const req = (path, options = {}) => new Request(`https://app.toolshield-audit.workers.dev${path}`, options);
const env = () => ({ AUDIT_KV: new KV() });

test('/actions and guide routes return 200', async () => {
  let res = await handleRequest(req('/actions'), env());
  assert.equal(res.status, 200);
  assert.match(await res.text(), /GitHub Actions Supply-Chain/i);
  res = await handleRequest(req('/guides/github-actions-security'), env());
  assert.equal(res.status, 200);
  assert.match(await res.text(), /GitHub Actions Supply-Chain Security Guide/i);
  res = await handleRequest(req('/guides/github-actions-supply-chain'), env());
  assert.equal(res.status, 200);
});

test('/api/scan-actions works', async () => {
  const e = env();
  const res = await handleRequest(req('/api/scan-actions', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ yaml: 'on: pull_request_target\npermissions: write-all\njobs: {}' }) }), e);
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.scan_type, 'actions');
  assert.ok(Array.isArray(data.findings));
});

test('/mcp, /mcp/rules, /mcp/actions all return 200', async () => {
  for (const path of ['/mcp', '/mcp/rules', '/mcp/actions']) {
    const getRes = await handleRequest(req(path), env());
    assert.equal(getRes.status, 200);
    const postRes = await handleRequest(req(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) }), env());
    assert.equal(postRes.status, 200);
    const optRes = await handleRequest(req(path, { method: 'OPTIONS' }), env());
    assert.ok([200, 204].includes(optRes.status));
  }
});

test('/audit/:owner/:repo and badge route work', async () => {
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes('api.github.com/repos/owner/repo')) return new Response(JSON.stringify({ default_branch: 'main' }), { headers: { 'content-type': 'application/json' } });
    if (s.includes('contents/.github/workflows')) return new Response(JSON.stringify([{ type: 'file', download_url: 'https://raw.test/workflow.yml', name: 'workflow.yml', path: '.github/workflows/workflow.yml' }]), { headers: { 'content-type': 'application/json' } });
    if (s === 'https://raw.test/workflow.yml') return new Response('on: pull_request_target\npermissions: write-all\njobs: {}');
    throw new Error(`unexpected fetch ${s}`);
  };
  let res = await handleRequest(req('/audit/owner/repo'), env());
  assert.equal(res.status, 200);
  assert.match(await res.text(), /owner\/repo/);
  res = await handleRequest(req('/badge/repo/owner/repo.svg'), env());
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'image/svg+xml; charset=utf-8');
  assert.equal(res.headers.get('cache-control'), 'public, max-age=300');
});

test('/api/health returns v1.14.2 with actions_scans', async () => {
  const e = env();
  await e.AUDIT_KV.put('stats:actions_scans', '2');
  const res = await handleRequest(req('/api/health'), e);
  const data = await res.json();
  assert.equal(data.version, '1.14.46');
  assert.equal(data.actions_scans, 2);
});

test('/api/checkout accepts tier/plan aliases and payload variants', async () => {
  const e = { AUDIT_KV: new KV(), STRIPE_RESTRICTED_KEY: '' };
  let res = await handleRequest(req('/api/checkout', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ scan_type: 'actions', yaml: 'on: push', filename: '.github/workflows/ci.yml' }) }), e);
  let data = await res.json();
  assert.equal(data.request.scanType, 'actions');
  assert.equal(data.audits_included, 5);
  assert.equal(data.price_usd, 9);
  res = await handleRequest(req('/api/checkout', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ scan_type: 'repo', plan: 'pro_starter', target: 'owner/repo' }) }), e);
  data = await res.json();
  assert.equal(data.request.scanType, 'repo');
  assert.equal(data.request.tier, 'pro_starter');
  assert.equal(data.url, null);
  assert.equal(data.session_id, null);
  res = await handleRequest(req('/api/checkout', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ tools: [{ name: 'demo' }], plan: 'team_pro' }) }), e);
  data = await res.json();
  assert.equal(data.request.scanType, 'mcp');
  assert.equal(data.request.tier, 'team_pro');
});


test('/api/checkout prices unknown or missing tier as single_9 not bundle_49', async () => {
  const calls = [];
  const oldFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      calls.push(String(init.body || ''));
      return new Response(JSON.stringify({ id: 'cs_test_123', url: 'https://checkout.stripe.test/session' }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  try {
    const e = { AUDIT_KV: new KV(), STRIPE_RESTRICTED_KEY: 'rk_test', STRIPE_PRICE_SINGLE_9: 'price_1Un7UARGqcS2hSAME9QWZVWd', STRIPE_PRICE_BUNDLE_49: 'price_1UmqA5RGqcS2hSAMKi6WYZlI' };
    let res = await handleRequest(req('/api/checkout', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ scan_type: 'mcp', plan: 'pro_starter', content: '{}' }) }), e);
    assert.equal(res.status, 200);
    let data = await res.json();
    assert.equal(data.request.tier, 'pro_starter');
    res = await handleRequest(req('/api/checkout', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ scan_type: 'mcp', content: '{}' }) }), e);
    assert.equal(res.status, 200);
    data = await res.json();
    assert.equal(data.request.tier, 'deep_audit');
    assert.equal(calls.length, 2);
    for (const body of calls) {
      const form = new URLSearchParams(body);
      assert.equal(form.get('line_items[0][price]'), 'price_1Un7UARGqcS2hSAME9QWZVWd');
      assert.notEqual(form.get('line_items[0][price]'), 'price_1UmqA5RGqcS2hSAMKi6WYZlI');
    }
  } finally {
    globalThis.fetch = oldFetch;
  }
});

import { handleMcpRequest } from '../src/mcp_http.js';

