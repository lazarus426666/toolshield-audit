import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

test('/pricing includes buyer trust block with factual links', async () => {
  const res = await handleRequest(new Request('https://x/pricing'));
  const html = await res.text();
  assert.equal(res.status, 200);
  assert.match(html, /<h2>Before you buy<\/h2>/);
  assert.match(html, /Each paid audit returns a deterministic findings report for the submitted MCP endpoint or config, delivered on the page immediately after payment completes\./);
  assert.match(html, /href="\/sample-report"/);
  assert.match(html, /href="\/docs"/);
  assert.match(html, /href="\/"/);
  assert.match(html, /href="\/directory"/);
});
