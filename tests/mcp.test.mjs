import assert from 'node:assert/strict';
import { test } from 'node:test';
import { handleRequest } from '../src/worker.js';

test('homepage uses current hero copy', async () => {
  const res = await handleRequest(new Request('https://example.com/'));
  const html = await res.text();
  assert.match(html, /ToolShield Audit/);
  assert.match(html, /MCP Scanner/);
  assert.match(html, /AI Rules Scanner/);
});
