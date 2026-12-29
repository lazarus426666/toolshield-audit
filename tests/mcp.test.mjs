import assert from 'node:assert/strict';
import { test } from 'node:test';
import { handleRequest } from '../src/worker.js';

test('homepage uses current hero copy', async () => {
  const res = await handleRequest(new Request('https://example.com/'));
  const html = await res.text();
  assert.equal(res.status, 200);
  assert.match(html, /<title>ToolShield Audit<\/title>/);
  const hero = html.match(/<section class="panel hero">([\s\S]*?)<\/section>/);
  assert.ok(hero);
  assert.match(hero[1], /<h1>Find risky instructions in your MCP tools<\/h1>/);
  assert.match(hero[1], /prompt injection, overly broad capabilities, and configuration risks/);
  assert.match(hero[1], /<aside class="sample-preview"[\s\S]*?Grade B · 1 high finding[\s\S]*?<\/aside>/);
});
