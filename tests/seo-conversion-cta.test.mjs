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
