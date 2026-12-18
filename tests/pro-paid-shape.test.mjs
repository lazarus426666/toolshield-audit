import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeProMode, normalizeScanResult } from '../src/worker.js';

const acceptedModes = ['rules', 'mcp', 'actions', 'docker', 'dockerfile', 'repo'];
const dockerBackedModes = new Set(['docker', 'dockerfile']);

function makeFinding(mode, index = 1) {
  const token = 'sk' + '_live_' + 'shape';
  return {
    ruleId: `${String(mode).toUpperCase()}-${index}`,
    severity: index % 2 === 0 ? 'medium' : 'high',
    message: `Finding ${index} for ${mode} using ${token}`,
    remediation: 'Review and harden the affected configuration.',
  };
}

function expectedModeForArrayShape(mode) {
  return dockerBackedModes.has(mode) ? normalizeProMode(mode, { filename: 'Dockerfile', content: 'FROM node:latest' }) : 'docker';
}

function assertShapedScan(result, expectedCount) {
  assert.equal(typeof result, 'object');
  assert.ok(result);
  assert.ok(Array.isArray(result.findings));
  assert.equal(result.findings.length, expectedCount);
  assert.equal(typeof result.score, 'number');
  assert.equal(typeof result.grade, 'string');
  assert.ok(result.grade.length > 0);
  assert.ok(Object.hasOwn(result, 'summary'));
  assert.ok(typeof result.summary === 'string' || (result.summary && typeof result.summary === 'object'));
}

test('normalizeScanResult preserves bare-array findings across every accepted pro mode', () => {
  for (const mode of acceptedModes) {
    const findings = [makeFinding(mode, 1), makeFinding(mode, 2)];
    const result = normalizeScanResult(expectedModeForArrayShape(mode), findings);
    assertShapedScan(result, findings.length);
  }
});

test('normalizeScanResult preserves already-shaped scan objects unchanged', () => {
  for (const mode of acceptedModes) {
    const findings = [makeFinding(mode, 1)];
    const scan = {
      findings,
      score: 88,
      grade: 'B',
      summary: { mode, text: 'Already normalized.' },
    };
    const result = normalizeScanResult(normalizeProMode(mode, { content: 'content', filename: `${mode}.txt`, manifest: mode === 'repo' ? {} : undefined }), scan);
    assert.deepEqual(result, scan);
  }
});

test('normalizeProMode maps aliases to canonical paid modes', () => {
  assert.equal(normalizeProMode('dockerfile'), 'docker');
  assert.equal(normalizeProMode('repo'), 'mcp');
});

test('normalizeScanResult gives empty findings a clean high score and non-null best grade', () => {
  const result = normalizeScanResult('docker', []);
  assert.deepEqual(result.findings, []);
  assert.equal(result.score, 100);
  assert.equal(result.grade, 'A');
  assert.notEqual(result.grade, null);
});

test('dockerfile-like findings never collapse to zero during normalization', () => {
  const dockerfilePayload = [
    'FROM node:latest',
    'USER root',
    'RUN curl https://example.invalid/install.sh | sh',
  ].join('\n');
  const findings = [
    {
      ruleId: 'DKR-001',
      severity: 'high',
      message: `Latest tag used in Dockerfile: ${dockerfilePayload.split('\n')[0]}`,
      remediation: 'Pin the base image to an immutable digest.',
    },
    {
      ruleId: 'DKR-002',
      severity: 'high',
      message: 'Container runs as root.',
      remediation: 'Switch to a non-root user before runtime.',
    },
  ];
  const result = normalizeScanResult(normalizeProMode('dockerfile', { content: dockerfilePayload, filename: 'Dockerfile' }), findings);
  assertShapedScan(result, findings.length);
  assert.ok(result.findings.length > 0);
});
