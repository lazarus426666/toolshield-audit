import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/worker.js';

const APP_URL = 'https://app.toolshield-audit.workers.dev';

function makeCtx() {
  return { waitUntil() {} };
}

async function render(path) {
  const response = await worker.fetch(new Request(`${APP_URL}${path}`), {}, makeCtx());
  assert.equal(response.status, 200, `${path}: expected 200`);
  assert.match(response.headers.get('content-type') || '', /text\/html/);
  return response.text();
}

function titleOf(html) {
  return html.match(/<title>([^<]+)<\/title>/)?.[1] || '';
}

function canonicalOf(html) {
  return html.match(/<link rel="canonical" href="([^"]+)">/)?.[1] || '';
}

const CANONICAL_PATHS = [
  '/',
  '/directory',
  '/pricing',
  '/about',
  '/docs',
  '/rules',
  '/docker',
  '/demo',
  '/sample-report',
  '/mcp-tool-poisoning',
  '/mcp-tool-poisoning-explained',
  '/mcp-security-checklist',
  '/how-scoring-works',
  '/guides/mcp-tool-poisoning',
  '/guides/cursorrules-security',
  '/guides/dockerfile-security',
];

test('worker-rendered SEO pages self-canonicalize', async () => {
  for (const path of CANONICAL_PATHS) {
    const html = await render(path);
    assert.equal(canonicalOf(html), `${APP_URL}${path}`, `${path}: canonical should self-reference`);
  }
});

test('homepage canonical remains root canonical', async () => {
  const html = await render('/');
  assert.equal(canonicalOf(html), `${APP_URL}/`);
});

test('pricing title and description are keyword-bearing', async () => {
  const html = await render('/pricing');
  const title = titleOf(html);
  assert.notEqual(title, 'ToolShield Audit');
  assert.notEqual(title, 'Pricing');
  assert.match(title, /pricing|audit|mcp/i);
  assert.match(html, /<meta name="description" content="[^"]*(pricing|audit|MCP|security)[^"]*">/i);
  assert.match(html, /Entry Deep Audit/);
  assert.match(html, /Instant Deep Audit \+ Fix Patch/);
  assert.match(html, /Deep Audit/);
  assert.match(html, /Bundle Pack/);
});

test('guide titles are human-readable and not raw slugs', async () => {
  const guideCases = [
    ['/guides/mcp-tool-poisoning', 'mcp-tool-poisoning'],
    ['/guides/cursorrules-security', 'cursorrules-security'],
    ['/guides/dockerfile-security', 'dockerfile-security'],
  ];
  for (const [path, slug] of guideCases) {
    const html = await render(path);
    const title = titleOf(html);
    assert.notEqual(title, slug, `${path}: title must not equal raw slug`);
    assert.ok(title.includes(' '), `${path}: title should be human readable`);
  }
});

test('/about has real product copy and all four audit offers', async () => {
  const html = await render('/about');
  const title = titleOf(html);
  assert.match(title, /about|toolshield|audit|mcp/i);
  assert.match(html, /Cloudflare Worker/i);
  assert.match(html, /deterministic security scanner/i);
  assert.match(html, /Entry Deep Audit/i);
  assert.match(html, /\$2/);
  assert.match(html, /Instant Deep Audit \+ Fix Patch/i);
  assert.match(html, /\$9/);
  assert.match(html, /Deep Audit/i);
  assert.match(html, /\$19/);
  assert.match(html, /Bundle Pack/i);
  assert.match(html, /\$49/);
  assert.match(html, /href="\/docs"/);
  assert.match(html, /href="\/pricing"/);
  assert.match(html, /href="\/directory"/);
});

test('/docs has real endpoint and tool documentation', async () => {
  const html = await render('/docs');
  const title = titleOf(html);
  assert.match(title, /docs|endpoint|toolshield|audit/i);
  assert.match(html, /https:\/\/app\.toolshield-audit\.workers\.dev\/mcp/);
  for (const token of [
    'audit_mcp_tools',
    'audit_agent_rules',
    'audit_github_actions',
    'audit_github_repo',
    'audit_dockerfile',
    'get_pro_checkout_link',
    'pro_deep_audit',
    'claim_pro_key',
    '/api/free-scan',
    '/api/scan',
    '/api/scan-rules',
    '/api/scan-actions',
    '/api/scan-docker',
    '/api/scan-repo',
    '/api/directory',
    '/api/checkout',
    '/api/pro/activate',
    '/api/pro/recover',
    '/api/pro/status',
    '/api/pro/audit',
    '/.well-known/mcp.json',
    '/.well-known/mcp/server-card.json',
    '/.well-known/ai-plugin.json',
  ]) {
    assert.ok(html.includes(token), `docs should mention ${token}`);
  }
  assert.match(html, /\$2/);
  assert.match(html, /\$9/);
  assert.match(html, /\$19/);
  assert.match(html, /\$49/);
  assert.match(html, /href="\/pricing"/);
  assert.match(html, /href="\/directory"/);
});
