import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

test('/pricing includes buyer trust block with factual links', async () => {
  const res = await handleRequest(new Request('https://x/pricing'));
  const html = await res.text();
  assert.equal(res.status, 200);
  const trust = html.match(/<section\b[^>]*>\s*<h2>Before you buy<\/h2>([\s\S]*?)<\/section>/);
  assert.ok(trust, 'pricing should include a dedicated buyer trust section');
  assert.match(trust[1], /static findings, deeper analysis, and suggested fixes/);
  assert.match(trust[1], /Stripe sends you back to ToolShield to activate and copy your Pro API key/);
  assert.match(trust[1], /You get suggested changes and a CI workflow to review and apply yourself/);
  assert.equal([...trust[1].matchAll(/<details><summary>/g)].length, 4);
  for (const href of ['/sample-report', '/docs', '/#pro', '/directory', '/']) {
    assert.ok(trust[1].includes(`href="${href}"`), `trust section should link to ${href}`);
  }
});
