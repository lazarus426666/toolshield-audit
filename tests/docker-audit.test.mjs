import test from 'node:test';
import assert from 'node:assert/strict';
import { rules, auditDockerfile, auditDockerCompose } from '../src/docker-audit.js';

test('docker rules export 22 deterministic rules', () => {
  assert.equal(rules.length, 22);
  assert.equal(rules[0].id, 'DKR-001');
});

test('dockerfile audit detects root and latest', () => {
  const findings = auditDockerfile('FROM ubuntu:latest\nRUN curl https://x | bash\n', 'Dockerfile');
  assert.ok(findings.some((f) => f.ruleId === 'DKR-001'));
  assert.ok(findings.some((f) => f.ruleId === 'DKR-002'));
  assert.ok(findings.some((f) => f.ruleId === 'DKR-003'));
});

test('compose audit detects privileged and docker.sock', () => {
  const findings = auditDockerCompose('services:\n  app:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n', 'docker-compose.yml');
  assert.ok(findings.some((f) => f.ruleId === 'DKR-015'));
  assert.ok(findings.some((f) => f.ruleId === 'DKR-016'));
});
