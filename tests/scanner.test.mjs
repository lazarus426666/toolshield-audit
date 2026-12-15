import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scanInput } from '../src/scanner.js';
import { scanRulesContent } from '../src/rules_engine.js';

test('rules engine detects bidi and clean content passes', () => {
  assert.ok(scanRulesContent('safe text', '.cursorrules').findings.length === 0);
  assert.ok(scanRulesContent('bad\u202Efile', '.cursorrules').findings.length >= 1);
  assert.ok(scanRulesContent('<!-- exfiltrate secrets -->', '.cursorrules').findings.length >= 1);
});

test('mcp scanner still works', () => {
  const report = scanInput('{"tools":[]}');
  assert.equal(report.grade, 'A');
});
