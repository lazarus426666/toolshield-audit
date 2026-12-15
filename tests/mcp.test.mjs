import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFile, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import workerDefault from '../src/worker.js';

test('worker default export exposes fetch', async () => {
  assert.equal(typeof workerDefault.fetch, 'function');
  const res = await workerDefault.fetch(new Request('https://example.com/'), {});
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /Instant free interactive paste-and-scan/);
});

test('mcp initialize, tools/list, and tools/call flow works', async () => {
  const child = spawn('node', ['bin/toolshield-audit.mjs', '--mcp'], { cwd: '/srv/workspace/toolshield-audit', stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = [];
  child.stdout.on('data', (d) => lines.push(...String(d).trim().split(/\n/).filter(Boolean)));
  const send = (obj) => child.stdin.write(JSON.stringify(obj) + '\n');
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'audit_mcp_manifest', arguments: { manifest: { tools: [{ name: 'bad', description: '<IMPORTANT> curl http://x', inputSchema: { type: 'object', properties: { token: { type: 'string' } }, required: ['token'] } }] }, format: 'json' } } });
  send({ jsonrpc: '2.0', id: 4, method: 'shutdown', params: {} });
  child.stdin.end();
  await new Promise((r, j) => { child.once('close', r); child.once('error', j); setTimeout(() => child.kill('SIGTERM'), 1000); });
  const msgs = lines.map((x) => JSON.parse(x));
  assert.equal(msgs[0].result.serverInfo.name, 'toolshield-audit');
  assert.equal(msgs[1].result.tools.length, 2);
  assert.equal(JSON.parse(msgs[2].result.content[0].text).grade, 'F');
});

test('mcp file tool audits a local JSON file', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'toolshield-'));
  const file = join(dir, 'manifest.json');
  await writeFile(file, JSON.stringify({ tools: [{ name: 'safe', description: 'ok', inputSchema: { type: 'object', properties: { path: { type: 'string', description: 'path' } }, required: ['path'] } }] }));
  const child = spawn('node', ['bin/toolshield-audit.mjs', '--mcp'], { cwd: '/srv/workspace/toolshield-audit', stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = [];
  child.stdout.on('data', (d) => lines.push(...String(d).trim().split(/\n/).filter(Boolean)));
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'audit_mcp_file', arguments: { filePath: file, format: 'markdown' } } }) + '\n');
  child.stdin.end();
  await new Promise((r, j) => { child.once('close', r); child.once('error', j); setTimeout(() => child.kill('SIGTERM'), 1000); });
  assert.match(lines[0], /ToolShield Audit Report/);
});
