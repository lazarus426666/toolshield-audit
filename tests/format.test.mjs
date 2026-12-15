import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { scanInput, toMarkdown } from '../src/scanner.js';

test('markdown contains report heading', () => {
  const md = toMarkdown(scanInput(fs.readFileSync(new URL('../examples/hardened-mcp.json', import.meta.url), 'utf8')));
  assert.match(md, /ToolShield Audit Report/);
});

test('markdown emits none for hardened manifest', () => {
  const md = toMarkdown(scanInput(fs.readFileSync(new URL('../examples/hardened-mcp.json', import.meta.url), 'utf8')));
  assert.match(md, /- None/);
});
