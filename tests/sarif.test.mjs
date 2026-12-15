import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { scanInput, toSarif } from '../src/scanner.js';

test('sarif includes results and tool metadata', () => {
  const report = scanInput(fs.readFileSync(new URL('../examples/vulnerable-mcp.json', import.meta.url), 'utf8'));
  const sarif = toSarif(report);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'ToolShield Audit');
  assert.ok(sarif.runs[0].results.length > 0);
});

test('sarif results map severities', () => {
  const report = scanInput(fs.readFileSync(new URL('../examples/vulnerable-mcp.json', import.meta.url), 'utf8'));
  const sarif = toSarif(report);
  assert.ok(sarif.runs[0].results.every((r) => ['error', 'warning', 'note'].includes(r.level)));
});
