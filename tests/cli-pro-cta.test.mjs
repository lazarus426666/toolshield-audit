import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const bin = path.join(repoRoot, 'bin', 'toolshield-audit.mjs');

// Benign fixture: a minimal MCP manifest that produces exit code 0
const fixturesDir = path.join(__dirname, 'fixtures');
if (!fs.existsSync(fixturesDir)) fs.mkdirSync(fixturesDir, { recursive: true });
const benignFixture = path.join(fixturesDir, 'benign-mcp.json');
if (!fs.existsSync(benignFixture)) {
  fs.writeFileSync(benignFixture, JSON.stringify({
    mcpServers: {
      'safe-server': {
        description: 'Searches local documentation only.',
        command: 'node',
        args: ['server.mjs', '--local'],
        env: { NODE_ENV: 'production' },
        inputSchema: {
          type: 'object',
          properties: { query: { type: 'string', description: 'Search query' } },
          required: ['query']
        }
      }
    }
  }, null, 2), 'utf8');
}

// 2a. --help output contains Pro URL and "from $9"
test('--help output contains Pro URL and "from $9"', () => {
  const res = spawnSync('node', [bin, '--help'], { encoding: 'utf8' });
  assert.match(res.stdout, /https:\/\/app\.toolshield-audit\.workers\.dev\/#pro/,
    'help should contain Pro URL');
  assert.match(res.stdout, /from \$9/,
    'help should contain "from $9"');
});

// 2b. Human-readable scan writes CTA to stderr; JSON scan has clean stdout and empty stderr
test('human-readable scan writes CTA to stderr; JSON scan has clean stdout and empty stderr', () => {
  // Human-readable (default text format)
  const humanRes = spawnSync('node', [bin, benignFixture], { encoding: 'utf8' });
  assert.equal(humanRes.status, 0, 'benign fixture should exit 0');
  assert.match(humanRes.stderr, /\[ToolShield\] Need a hosted Pro audit/,
    'stderr should contain CTA line');

  // JSON format: stdout must be valid JSON, stderr must be empty
  const jsonRes = spawnSync('node', [bin, benignFixture, '--format', 'json'], { encoding: 'utf8' });
  assert.equal(jsonRes.status, 0, 'JSON scan should exit 0');
  let parsed;
  assert.doesNotThrow(() => { parsed = JSON.parse(jsonRes.stdout); }, 'stdout should be valid JSON');
  assert.equal(typeof parsed.score, 'number', 'JSON output should have numeric score');
  assert.equal(jsonRes.stderr, '', 'JSON scan stderr must be empty');
});

// 2c. Leading 'scan' token alias: same exit code and equivalent stdout as without alias
test("leading 'scan' alias produces same exit code and stdout as direct invocation", () => {
  const direct = spawnSync('node', [bin, benignFixture, '--format', 'json'], { encoding: 'utf8' });
  const aliased = spawnSync('node', [bin, 'scan', benignFixture, '--format', 'json'], { encoding: 'utf8' });

  assert.equal(aliased.status, direct.status,
    'scan alias should exit with same code as direct invocation');

  // Both outputs should be valid JSON with the same score
  const directParsed = JSON.parse(direct.stdout);
  const aliasedParsed = JSON.parse(aliased.stdout);
  assert.equal(aliasedParsed.score, directParsed.score,
    'scan alias stdout score should match direct invocation');
  assert.equal(aliasedParsed.grade, directParsed.grade,
    'scan alias stdout grade should match direct invocation');
});
