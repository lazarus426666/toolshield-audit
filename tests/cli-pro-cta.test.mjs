import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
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

const promoCopy = /\bPro\b|\$\d|buy\.stripe\.com|workers\.dev\/(?:#pro|pricing)/i;

test('--help points to the README, which keeps the pricing link', () => {
  const res = spawnSync('node', [bin, '--help'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  assert.match(res.stdout, /^Usage: .*<file>/m);
  assert.match(res.stdout, /^Docs: https:\/\/github\.com\/lazarus426666\/toolshield-audit#readme$/m);
  assert.doesNotMatch(res.stdout + res.stderr, promoCopy);
  const readme = fs.readFileSync(path.join(repoRoot, 'README.md'), 'utf8');
  assert.match(readme, /https:\/\/app\.toolshield-audit\.workers\.dev\/pricing\b/);
  assert.doesNotMatch(readme, /buy\.stripe\.com/i);
});

test('benign scan reports no findings without promoting Pro in text or JSON', () => {
  const humanRes = spawnSync('node', [bin, benignFixture], { encoding: 'utf8' });
  assert.equal(humanRes.status, 0, 'benign fixture should exit 0');
  assert.match(humanRes.stdout, /^Score: \*\*100\*\* Grade: \*\*A\*\*$/m);
  assert.match(humanRes.stdout, /## Findings\n- None/);
  assert.doesNotMatch(humanRes.stdout, promoCopy);
  assert.equal(humanRes.stderr, '');

  // JSON format: stdout must be valid JSON, stderr must be empty
  const jsonRes = spawnSync('node', [bin, benignFixture, '--format', 'json'], { encoding: 'utf8' });
  assert.equal(jsonRes.status, 0, 'JSON scan should exit 0');
  let parsed;
  assert.doesNotThrow(() => { parsed = JSON.parse(jsonRes.stdout); }, 'stdout should be valid JSON');
  assert.equal(parsed.score, 100);
  assert.deepEqual(parsed.findings, []);
  assert.doesNotMatch(jsonRes.stdout, promoCopy);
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
