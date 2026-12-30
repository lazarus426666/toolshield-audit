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

test('/pricing renders all tiers, prices, and wired checkout CTA markup', async () => {
  const html = await render('/pricing');
  for (const token of ['entry_2', 'single_9', 'deep_19', 'bundle_49', '$2', '$9', '$19', '$49']) {
    assert.ok(html.includes(token), `pricing should include ${token}`);
  }
  assert.match(html, /<button class="cta checkout-btn" aria-label="Get 1 Pro audit — \$2 one-time, instant access" data-tier="entry_2" data-scan-type="mcp" data-target="">Get 1 Pro audit — \$2 one-time, instant access<\/button>/);
  assert.match(html, /tsCheckoutClick/);
});

test('homepage links to /pricing and /guides/mcp-tool-poisoning', async () => {
  const html = await render('/');
  assert.match(html, /href="\/pricing"/);
  assert.match(html, /href="\/guides\/mcp-tool-poisoning"/);
});

test('homepage shows copy-ready MCP setup without replacing the existing scan CTAs', async () => {
  const html = await render('/');
  const setup = html.match(/<section aria-labelledby="mcp-setup-heading">([\s\S]*?)<\/section>/);
  assert.ok(setup);
  assert.match(setup[1], /<h2 id="mcp-setup-heading">Use with Claude Code \/ any MCP client<\/h2>/);
  assert.ok(setup[1].includes(`<code>claude mcp add --transport http toolshield-audit ${APP_URL}/mcp</code>`));
  assert.match(setup[1], /Free scans, no API key/);
  assert.ok(html.includes(`<p>${APP_URL}/mcp</p>`));
  const hero = html.match(/<section class="panel hero">([\s\S]*?)<\/section>/);
  assert.ok(hero);
  assert.match(hero[1], /href="#free-scan"[^>]*>Scan my config for free<\/a>/);
  assert.match(hero[1], /id="fsSample">Demo scan \(sample data\)<\/button>/);
  assert.match(hero[1], /href="\/pricing">Get 1 Pro audit — \$2 one-time<\/a>/);
  assert.match(hero[1], /href="#pro">See the \$9 pack — 5 Pro audits<\/a>/);
  assert.ok(html.indexOf('<section id="free-scan"') < setup.index);
  assert.match(html, /<button class="cta" type="submit" id="fsBtn" aria-describedby="scan-data-note">Scan my config<\/button>/);
});

test('/docs shows the copy-ready Claude Code quickstart and one-time price', async () => {
  const html = await render('/docs');
  const setup = html.match(/<section aria-labelledby="mcp-setup-heading">([\s\S]*?)<\/section>/);
  assert.ok(setup);
  assert.ok(setup[1].includes('<h2 id="mcp-setup-heading">Quickstart</h2>'));
  assert.ok(setup[1].includes(`<code>claude mcp add --transport http toolshield-audit ${APP_URL}/mcp</code>`));
  assert.ok(setup[1].includes('Free scans, no API key. Pro audit reports are $2 one-time.'));
});
