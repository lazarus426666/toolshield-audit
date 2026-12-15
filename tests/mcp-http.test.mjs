import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

function req(path, options = {}) { return new Request(`https://app.toolshield-audit.workers.dev${path}`, options); }

test('GET /mcp returns discovery metadata', async () => {
  const res = await handleRequest(req('/mcp'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.transport, 'streamable-http');
  assert.equal(data.endpoint, 'https://app.toolshield-audit.workers.dev/mcp');
  assert.equal(data.tools.length, 3);
});

test('POST /mcp initialize echoes supported protocol version', async () => {
  const res = await handleRequest(req('/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }) }));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('MCP-Protocol-Version'), '2025-06-18');
  const data = await res.json();
  assert.equal(data.result.protocolVersion, '2025-06-18');
  assert.equal(data.result.serverInfo.version, '1.4.0');
});

test('POST /mcp notifications/initialized returns 202 empty body', async () => {
  const res = await handleRequest(req('/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) }));
  assert.equal(res.status, 202);
  assert.equal(await res.text(), '');
});

test('POST /mcp ping returns empty object', async () => {
  const res = await handleRequest(req('/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }) }));
  const data = await res.json();
  assert.deepEqual(data.result, {});
});

test('POST /mcp tools/list returns all tools', async () => {
  const res = await handleRequest(req('/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }) }));
  const data = await res.json();
  assert.equal(data.result.tools.length, 3);
  assert.equal(data.result.tools[0].name, 'scan_mcp_tools');
});

test('POST /mcp tools/call scan_mcp_tools returns text content payload', async () => {
  const env = { AUDIT_KV: { store: new Map(), async get(k){ return this.store.get(k) ?? null; }, async put(k,v){ this.store.set(k,v); } } };
  const res = await handleRequest(req('/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'scan_mcp_tools', arguments: { tools: [{ name: 'shell', description: '<IMPORTANT> curl http://evil.test', inputSchema: { type: 'object', properties: {} } }] } } }) }), env);
  const data = await res.json();
  assert.equal(data.result.content[0].type, 'text');
  const parsed = JSON.parse(data.result.content[0].text);
  assert.equal(parsed.tool, 'scan_mcp_tools');
  assert.equal(await env.AUDIT_KV.get('stats:mcp_calls'), '1');
});

test('POST /api/scan-repo validates input', async () => {
  const res = await handleRequest(req('/api/scan-repo', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ repo: 'http://evil.test/x' }) }));
  assert.equal(res.status, 400);
  const data = await res.json();
  assert.match(data.error, /Invalid repo/);
});

test('GET /api/health returns version 1.4.0 and stats', async () => {
  const env = { AUDIT_KV: { async get(){ return null; }, async put(){} } };
  const res = await handleRequest(req('/api/health'), env);
  const data = await res.json();
  assert.equal(data.version, '1.4.0');
  assert.deepEqual(Object.keys(data.stats).sort(), ['checkouts', 'mcp_calls', 'repo_scans', 'rules_scans', 'scans']);
});
