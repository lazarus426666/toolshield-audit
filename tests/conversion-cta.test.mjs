import test from 'node:test';
import assert from 'node:assert/strict';
import { renderHomePage } from '../src/ui.js';
import { handleRequest } from '../src/worker.js';

class KV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.get(k) ?? null; }
  async put(k, v) { this.m.set(k, v); }
}

function makeEnv(overrides = {}) {
  return {
    AUDIT_KV: new KV(),
    STRIPE_RESTRICTED_KEY: 'rk_test',
    STRIPE_PRICE_SINGLE_9: 'price_single',
    STRIPE_PRICE_DEEP_19: 'price_deep',
    STRIPE_PRICE_BUNDLE_49: 'price_bundle',
    ...overrides,
  };
}

function heroActions() {
  const html = renderHomePage('https://example.com');
  const hero = html.match(/<section class="panel hero">([\s\S]*?)<\/section>/);
  assert.ok(hero, 'homepage should render a hero section');
  const actions = hero[1].match(/<div class="actions">([\s\S]*?)<\/div>/);
  assert.ok(actions, 'hero should render its CTA group');
  return actions[1];
}

test('hero free scan link appears before both paid CTAs', () => {
  const links = [...heroActions().matchAll(/<a\b[^>]*href="([^"]+)"/g)].map(([, href]) => href);
  assert.deepEqual(links, ['#free-scan', '/pricing', '#pro']);
});

test('hero names the free scan and keeps the demo and paid CTAs secondary', () => {
  const actions = heroActions();
  assert.match(actions, /^\s*<a class="cta" id="hero-free-scan" href="#free-scan">Scan my config for free<\/a>\s*<button class="secondary" type="button" id="fsSample">Demo scan \(sample data\)<\/button>/);
  assert.match(renderHomePage('https://example.com'), /No signup or email required\.<\/p><div class="actions">\s*<a class="cta" id="hero-free-scan"/);
  assert.match(actions, /<a class="secondary" href="\/pricing">Get 1 Pro audit — \$2 one-time<\/a>/);
  assert.match(actions, /<a class="secondary" href="#pro">See the \$9 pack — 5 Pro audits<\/a>/);
});

test('/pricing shows a copy-ready MCP quickstart without replacing the $2 CTA', async () => {
  const response = await handleRequest(new Request('https://example.com/pricing'));
  assert.equal(response.status, 200);
  const html = await response.text();
  const quickstart = html.match(/<section class="panel" aria-labelledby="mcp-setup-heading">([\s\S]*?)<\/section>/);
  assert.ok(quickstart);
  assert.match(quickstart[1], /Use with Claude Code \/ any MCP client/);
  assert.match(quickstart[1], /Free scans, no API key/);
  const url = 'https://app.toolshield-audit.workers.dev/mcp';
  const snippets = [...quickstart[1].matchAll(/<pre class="mono"><code>([\s\S]*?)<\/code><\/pre>/g)];
  assert.equal(snippets.length, 2);
  assert.equal(snippets[0][1], `claude mcp add --transport http toolshield-audit ${url}`);
  assert.deepEqual(JSON.parse(snippets[1][1]), {
    mcpServers: { 'toolshield-audit': { type: 'http', url } },
  });
  assert.match(html, /data-tier="entry_2"[^>]*>Get 1 Pro audit — \$2 one-time, instant access<\/button>/);
  assert.match(html, /<h2>5-, 25-, and 100-audit packs<\/h2>\s*<div class="cards">[\s\S]*?data-tier="single_9"/);
  assert.doesNotMatch(html, /<details\b[^>]*>\s*<summary>[^<]*audit packs/);
  assert.ok(renderHomePage('https://example.com').includes(snippets[0][0]));
});

test('allow_promotion_codes is gated by env.ALLOW_PROMOTION_CODES', async () => {
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === 'https://api.stripe.com/v1/checkout/sessions') {
      calls.push(String(init.body));
      return new Response(JSON.stringify({ id: 'cs_test_gate', url: 'https://stripe.test/checkout' }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  let res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9' }) }), makeEnv());
  assert.equal(res.status, 200);
  assert.doesNotMatch(calls[0], /allow_promotion_codes/);
  res = await handleRequest(new Request('https://x/api/checkout', { method: 'POST', body: JSON.stringify({ tier: 'single_9' }) }), makeEnv({ ALLOW_PROMOTION_CODES: 'true' }));
  assert.equal(res.status, 200);
  assert.match(calls[1], /allow_promotion_codes=true/);
});

test('free scan section renders between the hero preview and the Pro section', () => {
  const html = renderHomePage('https://example.com');
  const preview = html.indexOf('<h2 id="sample-preview-heading">Sample free scan result</h2>');
  const free = html.indexOf('<section id="free-scan"');
  const pro = html.indexOf('<section id="pro"');
  assert.ok(preview >= 0 && preview < free && free < pro);
  const freeScan = html.slice(free, pro);
  assert.match(freeScan, /<form id="free-scan-form"/);
  assert.match(freeScan, /id="fsOut"[\s\S]*?<p id="fsPricingCta" hidden>Need CI-ready SARIF and blocking checks\? <a href="\/pricing">See the \$9 one-time Pro pack \(5 audits\) &rarr;<\/a><\/p>/);
  assert.match(html.slice(pro), /^<section id="pro" class="panel">/);
});

test('home page renders the sample CTA once and keeps the personal scan form', () => {
  const html = renderHomePage('https://example.com');
  assert.equal([...html.matchAll(/id="fsSample"/g)].length, 1);
  assert.match(html, /<section id="free-scan" class="panel"><h2>Free MCP config scan<\/h2><form id="free-scan-form" novalidate><label for="fsInput"/);
  assert.match(html, /<textarea id="fsInput"[^>]*aria-describedby="scan-data-note"[^>]*><\/textarea><p id="scan-data-note">[\s\S]*?<button class="cta" type="submit" id="fsBtn" aria-describedby="scan-data-note">Scan my config<\/button>/);
});

test('unpaid pro_session shows honest unpaid message and not activation copy', async () => {
  globalThis.fetch = async (url) => {
    if (String(url).includes('https://api.stripe.com/v1/checkout/sessions/cs_test_abcdefghijklmnopqrstuvwx')) {
      return new Response(JSON.stringify({ id: 'cs_test_abcdefghijklmnopqrstuvwx', status: 'complete', payment_status: 'unpaid', amount_total: 0, metadata: { tier: 'single_9' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${url}`);
  };
  const res = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_abcdefghijklmnopqrstuvwx'), makeEnv());
  const data = await res.json();
  assert.equal(res.status, 402);
  assert.match(data.error, /Payment not completed — this was not a paid purchase\./);
  const html = renderHomePage('https://example.com');
  assert.match(html, /Payment not completed — this was not a paid purchase\./);
  assert.doesNotMatch(html, /<strong>Pro activated\.<\/strong>/);
});

test('pro key is returned only for paid session', async () => {
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes('cs_test_paidabcdefghijklmnopqrst')) {
      return new Response(JSON.stringify({ id: 'cs_test_paidabcdefghijklmnopqrst', status: 'complete', payment_status: 'paid', amount_total: 900, currency: 'usd', metadata: { tier: 'single_9', credits: '5' } }), { headers: { 'content-type': 'application/json' } });
    }
    if (s.includes('cs_test_abcdefghijklmnopqrstuvwxonly')) {
      return new Response(JSON.stringify({ id: 'cs_test_abcdefghijklmnopqrstuvwxonly', status: 'complete', payment_status: 'unpaid', amount_total: 0, metadata: { tier: 'single_9', credits: '5' } }), { headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected fetch ${s}`);
  };
  const paid = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_paidabcdefghijklmnopqrst'), makeEnv());
  const paidData = await paid.json();
  assert.equal(paid.status, 200);
  assert.ok(paidData.api_key);
  const unpaid = await handleRequest(new Request('https://x/api/pro/activate?session_id=cs_test_abcdefghijklmnopqrstuvwxonly'), makeEnv());
  const unpaidData = await unpaid.json();
  assert.equal(unpaid.status, 402);
  assert.equal(unpaidData.api_key, undefined);
});
