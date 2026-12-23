import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const cwd = '/srv/workspace/toolshield-audit';

test('cli prints markdown and exits non-zero on medium findings', () => {
  const bad = spawnSync('node', ['bin/toolshield-audit.mjs', 'examples/vulnerable-mcp.json', '--format', 'markdown'], { cwd, encoding: 'utf8' });
  assert.equal(bad.status, 2);
  assert.match(bad.stdout, /ToolShield Audit Report/);
  assert.equal((bad.stdout.match(/Pro: CI gating \+ SARIF \+ 5 deep audits for \$9 -> https:\/\/app\.toolshield-audit\.workers\.dev\/#pro/g) || []).length, 1);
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
  assert.match(ok.stderr, /Pro: CI gating \+ SARIF \+ 5 deep audits for \$9/);
});
