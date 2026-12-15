import assert from 'node:assert/strict';
import { test } from 'node:test';
import { handleRequest } from '../src/worker.js';

test('homepage uses current v1.2.0 hero copy', async () => {
  const res = await handleRequest(new Request('https://example.com/'));
  const html = await res.text();
  assert.match(html, /ToolShield Audit — MCP Security &amp; Interop Scanner/);
  assert.match(html, /Buy Team 5-Pack — \$49/);
  assert.match(html, /Redeem Team Pack Credit/);
});
