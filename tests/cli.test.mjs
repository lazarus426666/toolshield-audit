import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const cwd = new URL('../', import.meta.url);

test('cli prints markdown and exits non-zero on medium findings', () => {
  const bad = spawnSync('node', ['bin/toolshield-audit.mjs', 'examples/vulnerable-mcp.json', '--format', 'markdown'], { cwd, encoding: 'utf8' });
  assert.equal(bad.status, 2);
  assert.match(bad.stdout, /ToolShield Audit Report/);
  // Markdown report currently emits NO Pro/CTA line for this fixture (verified: 0 matches for /$9/ and buy.stripe.com);
  // assert the substantive report body instead so the test fails if the report itself regresses.
  assert.ok(bad.stdout.includes('TS-CFG-003'), 'critical finding TS-CFG-003 must appear in report');
  assert.equal((bad.stdout.match(/Pro: CI gating/g) || []).length, 0);
});

test('cli can emit sarif json', () => {
  const ok = spawnSync('node', ['bin/toolshield-audit.mjs', 'examples/hardened-mcp.json', '--format', 'sarif'], { cwd, encoding: 'utf8' });
  assert.equal(ok.status, 0);
  const sarif = JSON.parse(ok.stdout);
  assert.equal(sarif.version, '2.1.0');
  assert.ok(Array.isArray(sarif.runs));
});

test('cli can emit json', () => {
  const ok = spawnSync('node', ['bin/toolshield-audit.mjs', 'examples/hardened-mcp.json', '--format', 'json'], { cwd, encoding: 'utf8' });
  assert.equal(ok.status, 0);
  const report = JSON.parse(ok.stdout);
  assert.equal(typeof report.score, 'number');
  assert.equal(ok.stderr, '');
});

test('local MCP tools/list describes both free scans without a Pro pitch', () => {
  const result = spawnSync(process.execPath, ['bin/toolshield-audit.mjs', '--mcp'], {
    cwd,
    encoding: 'utf8',
    input: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) + '\n',
    timeout: 5000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const { result: { tools } } = JSON.parse(result.stdout);
  assert.equal(tools.find(({ name }) => name === 'audit_mcp_manifest')?.description,
    'Free local scan of an MCP manifest with deterministic rules.');
  assert.equal(tools.find(({ name }) => name === 'audit_mcp_file')?.description,
    'Free local scan of an MCP manifest file with deterministic rules.');
});
