import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { scanInput } from '../src/scanner.js';

test('scanner flags vulnerable mcp manifest', () => {
  const r = scanInput(fs.readFileSync(new URL('../examples/vulnerable-mcp.json', import.meta.url), 'utf8'));
  assert.ok(r.findings.length > 0);
  assert.ok(r.findings.some((f) => f.severity === 'high' || f.severity === 'critical'));
  assert.equal(r.scannedToolsCount, 1);
});

test('scanner accepts hardened manifest', () => {
  const r = scanInput(fs.readFileSync(new URL('../examples/hardened-mcp.json', import.meta.url), 'utf8'));
  assert.equal(typeof r.score, 'number');
  assert.ok(Array.isArray(r.findings));
});

test('scanner exposes compatibility and stats', () => {
  const r = scanInput(fs.readFileSync(new URL('../examples/hardened-mcp.json', import.meta.url), 'utf8'));
  assert.ok(r.stats.rulesEvaluated >= 24);
  assert.ok(r.clientCompatibility && typeof r.clientCompatibility.claudeDesktop === 'boolean');
});
