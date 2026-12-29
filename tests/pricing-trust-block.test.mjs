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
  const afterPayment = trust[1].match(/<details><summary>What happens after I pay\?<\/summary><p>([^<]*)<\/p><\/details>/);
  assert.ok(afterPayment, 'trust section should explain what happens after payment');
  assert.match(afterPayment[1], /Stripe sends you back to ToolShield to activate your purchase/);
  assert.match(afterPayment[1], /displays your Pro API key/);
  assert.match(afterPayment[1], /The Deep Audit Runner uses it automatically in this browser/);
  assert.match(afterPayment[1], /Bearer in the Authorization header/);
  assert.match(afterPayment[1], /Your free report is not imported into Pro/);
  assert.match(trust[1], /You get suggested changes and a CI workflow to review and apply yourself/);
  assert.equal([...trust[1].matchAll(/<details><summary>/g)].length, 4);
  for (const href of ['/sample-report', '/docs', '/#pro', '/directory', '/']) {
    assert.ok(trust[1].includes(`href="${href}"`), `trust section should link to ${href}`);
  }
});
