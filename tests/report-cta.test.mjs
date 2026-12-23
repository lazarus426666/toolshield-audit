import test from 'node:test';
import assert from 'node:assert/strict';
import { renderReportPage } from '../src/ui.js';

test('report CTA uses top finding title and links to sample report', () => {
  const html = renderReportPage({
    scan_type: 'mcp',
    score: 42,
    grade: 'D',
    findings: [
      { title: 'Medium issue', severity: 'medium', summary: 'm' },
      { title: 'Critical takeover path', severity: 'critical', summary: 'c' },
    ],
  });
  assert.match(html, /Fix &quot;Critical takeover path&quot; and 1 more with Pro/);
  assert.match(html, /href="\/sample-report"/);
});

test('report CTA quiet variant renders for zero findings without undefined', () => {
  const html = renderReportPage({ scan_type: 'mcp', score: 100, grade: 'A', findings: [] });
  assert.match(html, /Re-scan anytime/);
  assert.match(html, /Pro adds continuous monitoring \\+ deep pass|Pro adds continuous monitoring \+ deep pass/);
  assert.doesNotMatch(html, /undefined/);
});

test('report CTA escapes top finding title', () => {
  const html = renderReportPage({
    scan_type: 'mcp',
    findings: [
      { title: '<script>alert(1)</script>', severity: 'high', summary: 'x' },
    ],
  });
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.doesNotMatch(html, /Fix &quot;<script>/);
  assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
});
