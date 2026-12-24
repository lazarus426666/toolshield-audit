#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import process from 'node:process';
import { scanInput, toMarkdown, toSarif as toMcpSarif } from '../src/scanner.js';
import { scanRulesContent } from '../src/rules_engine.js';
import { scanWorkflowContent } from '../src/actions_engine.js';
import { auditText, toSarif as toDockerSarif } from '../src/docker-audit.js';

const require = createRequire(import.meta.url);
const pkg = require('../package.json');
const VERSION = '1.14.47';
const PRO_CTA = '[ToolShield] Need a hosted Pro audit or API key? https://app.toolshield-audit.workers.dev/#pro (from $9)';
const FINDING_CTA_MAP = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };
const args = process.argv.slice(2);
if (args[0] === 'scan') args.shift();

if (args.includes('--help') || args.includes('-h') || !args.length) usage(0);
if (args.includes('--mcp')) { await runMcp(); process.exit(0); }
if (args[0]?.startsWith('--')) usage(0);

const inputPath = args[0];
const format = normalizeFormat(valueOf('--format') || 'text');
const failOn = (valueOf('--fail-on') || 'medium').toLowerCase();
const scanType = normalizeScanType(valueOf('--scan-type') || 'auto');
const sarifFile = valueOf('--sarif-file');

let raw;
try {
  raw = fs.readFileSync(inputPath, 'utf8');
} catch (err) {
  console.error(`ToolShield Audit: unable to read ${inputPath}: ${err.message}`);
  process.exit(1);
}

const resolvedScanType = detectScanType(scanType, inputPath, raw);
const report = scanByType(resolvedScanType, raw, inputPath);
const sarif = buildSarif(resolvedScanType, report, inputPath);
if (sarifFile) fs.writeFileSync(sarifFile, `${JSON.stringify(sarif, null, 2)}\n`, 'utf8');

const output = format === 'sarif'
  ? JSON.stringify(sarif, null, 2)
  : format === 'json'
    ? JSON.stringify(report, null, 2)
    : toHuman(resolvedScanType, report);
process.stdout.write(`${output}\n`);
if (format === 'human' || format === 'text') { process.stderr.write(`${PRO_CTA}\n`); const extra = buildFindingCta(report); if (extra) process.stderr.write(`${extra}\n`); }
process.exit(shouldExitNonZero(report, format, failOn) ? 2 : 0);

function normalizeFormat(value) {
  const format = String(value || '').toLowerCase();
  return ['json', 'sarif', 'markdown', 'md', 'human', 'text'].includes(format) ? format : 'markdown';
}
function normalizeScanType(value) {
  const type = String(value || '').toLowerCase();
  return ['auto', 'mcp', 'rules', 'actions', 'dockerfile'].includes(type) ? type : 'auto';
}
function detectScanType(scanTypeValue, inputPathValue, rawValue) {
  if (scanTypeValue !== 'auto') return scanTypeValue;
  const base = path.basename(String(inputPathValue || '')).toLowerCase();
  if (base.includes('docker') || base.includes('containerfile') || base.includes('compose')) return 'dockerfile';
  if (base.includes('workflow') || inputPathValue.includes('.github/workflows/')) return 'actions';
  if (base.includes('cursorrules') || base.includes('agents') || base.includes('claude') || base.includes('windsurf')) return 'rules';
  const text = String(rawValue || '');
  if (/^\s*(from|run|copy|add|env|arg|user|workdir|healthcheck|expose)\b/im.test(text) || /^\s*services\s*:/m.test(text)) return 'dockerfile';
  if (/pull_request_target:|permissions:|runs-on:|workflow_dispatch:/m.test(text)) return 'actions';
  if (/ignore|override|bypass|cursorrules|copilot-instructions|agents\.md/i.test(text) && !/"tools"\s*:/i.test(text)) return 'rules';
  return 'mcp';
}
function scanByType(type, rawValue, inputPathValue) {
  if (type === 'rules') return scanRulesContent(rawValue, path.basename(inputPathValue) || '.cursorrules');
  if (type === 'actions') return scanWorkflowContent(rawValue, path.basename(inputPathValue) || 'workflow.yml');
  if (type === 'dockerfile') {
    const findings = auditText(rawValue, path.basename(inputPathValue) || 'Dockerfile');
    const score = Math.max(0, 100 - findings.reduce((sum, finding) => sum + ({ critical: 25, high: 12, medium: 5, low: 2 }[finding.severity] || 0), 0));
    const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : score >= 50 ? 'E' : 'F';
    return { scan_type: 'dockerfile', filename: path.basename(inputPathValue) || 'Dockerfile', score, grade, summary: findings.length ? `${findings.length} finding(s) detected.` : 'No findings detected.', findings };
  }
  return scanInput(rawValue);
}
function buildSarif(type, report, inputPathValue) {
  if (type === 'dockerfile') return toDockerSarif(report.findings || []);
  if (type === 'rules' || type === 'actions') return genericSarif(report, inputPathValue, type);
  return toMcpSarif(report);
}
function genericSarif(report, inputPathValue, type) {
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const rules = [];
  const seen = new Set();
  for (const finding of findings) {
    const id = finding.ruleId || finding.id || finding.title || 'toolshield';
    if (seen.has(id)) continue;
    seen.add(id);
    rules.push({ id, shortDescription: { text: finding.title || finding.message || id }, fullDescription: { text: finding.description || finding.message || finding.title || id } });
  }
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: { driver: { name: `ToolShield Audit (${type})`, rules } },
      results: findings.map((finding) => ({
        ruleId: finding.ruleId || finding.id || finding.title || 'toolshield',
        level: finding.severity === 'critical' || finding.severity === 'high' ? 'error' : finding.severity === 'medium' ? 'warning' : 'note',
        message: { text: finding.message || finding.title || String(finding.ruleId || finding.id || 'finding') },
        locations: [{ physicalLocation: { artifactLocation: { uri: finding.filename || finding.filePath || path.basename(inputPathValue) }, region: { startLine: Number(finding.line || 1) } } }]
      }))
    }]
  };
}
function buildFindingCta(report) {
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const actionable = findings.filter((f) => String(f?.severity || '').toLowerCase() !== 'informational');
  if (!actionable.length) return '';
  const sev = String(actionable[0].severity || 'high').toLowerCase();
  const count = actionable.filter((f) => String(f?.severity || '').toLowerCase() === sev).length;
  const top = actionable[0];
  const locus = top.filename || top.file || top.ruleId || top.id || top.title || 'top finding';
  return `  ↳ ${count} ${FINDING_CTA_MAP[sev] || sev} finding(s) in ${locus}: the $9 Pro audit adds an executive report, SARIF 2.1.0, and Fix Patch & CI Gate downloads — https://buy.stripe.com/14A7sN1Qu3zTfQkdxfa7C0a`;
}
function toHuman(type, report) {
  if (type === 'mcp') return toMarkdown(report);
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const lines = findings.length ? findings.map((finding) => `- [${String(finding.severity || 'low').toUpperCase()}] ${finding.ruleId || finding.id || finding.title}: ${finding.message || finding.title}`).join('\n') : '- None';
  return `# ToolShield Audit Report\n\nScan type: **${type}**\nScore: **${report.score ?? 'n/a'}** Grade: **${report.grade ?? 'n/a'}**\n\n## Summary\n${report.summary || 'No summary available.'}\n\n## Findings\n${lines}`;
}
async function runMcp() {
  process.stdin.setEncoding('utf8');
  let buf = '';
  process.stdin.resume();
  process.stdin.on('data', async (chunk) => {
    buf += chunk;
    while (buf.includes('\n')) {
      const idx = buf.indexOf('\n');
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg; try { msg = JSON.parse(line); } catch { continue; }
      const result = await handleMcp(msg);
      if (result && !process.stdout.writableEnded) process.stdout.write(`${JSON.stringify(result)}\n`);
    }
  });
  await new Promise((resolve) => process.stdin.on('end', resolve));
}
function mcpResponse(id, result, error) { return error ? { jsonrpc: '2.0', id, error } : { jsonrpc: '2.0', id, result }; }
async function handleMcp(msg) {
  if (msg.method === 'initialize') return mcpResponse(msg.id, { protocolVersion: '2024-11-05', serverInfo: { name: 'toolshield-audit', version: pkg.version || VERSION }, capabilities: { tools: {} } });
  if (msg.method === 'notifications/initialized' || msg.method === 'ping') return null;
  if (msg.method === 'shutdown') { process.stdout.end(); return mcpResponse(msg.id, {}); }
  if (msg.method === 'tools/list') return mcpResponse(msg.id, { tools: [{ name: 'audit_mcp_manifest', description: 'Audit an MCP manifest with deterministic rules.', inputSchema: { type: 'object', properties: { manifest: { description: 'Manifest object or JSON string', oneOf: [{ type: 'object' }, { type: 'string' }] }, format: { type: 'string', enum: ['json', 'markdown', 'sarif'], default: 'json' } }, required: ['manifest'] } }, { name: 'audit_mcp_file', description: 'Audit a local JSON manifest file with deterministic rules.', inputSchema: { type: 'object', properties: { filePath: { type: 'string', description: 'Local JSON file path' }, format: { type: 'string', enum: ['json', 'markdown', 'sarif'], default: 'json' } }, required: ['filePath'] } }] });
  if (msg.method === 'tools/call') return mcpResponse(msg.id, { content: [{ type: 'text', text: callTool(msg.params?.name, msg.params?.arguments || {}) }] });
  return mcpResponse(msg.id, null, { code: -32601, message: 'Method not found' });
}
function callTool(name, callArgs) {
  const input = name === 'audit_mcp_file' ? fs.readFileSync(callArgs.filePath, 'utf8') : callArgs.manifest;
  const report = scanInput(typeof input === 'string' ? input : JSON.stringify(input));
  const formatValue = normalizeFormat(callArgs.format || 'json');
  return formatValue === 'markdown' || formatValue === 'md' || formatValue === 'human' || formatValue === 'text' ? toMarkdown(report) : formatValue === 'sarif' ? JSON.stringify(toMcpSarif(report), null, 2) : JSON.stringify(report, null, 2);
}
function valueOf(flag) { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : ''; }
function thresholdTriggered(report, threshold) {
  const order = { low: 1, medium: 2, high: 3, critical: 4 };
  const min = order[threshold] || 3;
  return (report.findings || []).some((finding) => (order[finding.severity] || 0) >= min);
}
function shouldExitNonZero(report, formatValue, threshold) { return !['json', 'sarif'].includes(formatValue) && thresholdTriggered(report, threshold); }
function usage(code) {
  console.log('Usage: node bin/toolshield-audit.mjs <file> --format json|sarif|markdown [--scan-type auto|mcp|rules|actions|dockerfile] [--sarif-file path] [--fail-on low|medium|high|critical] [--mcp]');
  console.log('Pro (hosted audit + API key, from $9): https://app.toolshield-audit.workers.dev/#pro');
  console.log('Docs: https://github.com/lazarus426666/toolshield-audit#readme');
  process.exit(code);
}
