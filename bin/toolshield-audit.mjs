#!/usr/bin/env node
import fs from 'node:fs';
import { createRequire } from 'node:module';
import process from 'node:process';
import { scanInput, toMarkdown, toSarif } from '../src/scanner.js';

const require = createRequire(import.meta.url);
const pkg = require('../package.json');
const REMEDIATION_FOOTER = 'Upgrade to the $9 Pro Deep Audit for an LLM-assisted remediation report & patch plan: https://app.toolshield-audit.workers.dev/#pro';

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h') || !args.length) usage(0);
if (args.includes('--mcp')) { await runMcp(); process.exit(0); }
if (args[0].startsWith('--')) usage(0);

const inputPath = args[0];
const format = (valueOf('--format') || 'markdown').toLowerCase();
const failOn = (valueOf('--fail-on') || 'medium').toLowerCase();

let raw;
try { raw = fs.readFileSync(inputPath, 'utf8'); } catch (err) { console.error(`ToolShield Audit: unable to read ${inputPath}: ${err.message}`); process.exit(1); }
const report = scanInput(raw);
const output = format === 'sarif' ? JSON.stringify(toSarif(report), null, 2) : format === 'json' ? JSON.stringify(report, null, 2) : toMarkdown(report);
process.stdout.write(output + '\n');
const exitCode = shouldExitNonZero(report, format, failOn) ? 2 : 0;
if (shouldPrintDeepAuditTip(report, format)) process.stderr.write(`\nTip: ${REMEDIATION_FOOTER}\n`);
process.exit(exitCode);

async function runMcp() {
  process.stdin.setEncoding('utf8');
  let buf = '';
  process.stdin.resume();
  process.stdin.on('data', async (chunk) => {
    buf += chunk;
    while (buf.includes('\n')) {
      const idx = buf.indexOf('\n'); const line = buf.slice(0, idx).trim(); buf = buf.slice(idx + 1); if (!line) continue;
      let msg; try { msg = JSON.parse(line); } catch { continue; }
      const result = await handleMcp(msg);
      if (result && !process.stdout.writableEnded) process.stdout.write(JSON.stringify(result) + '\n');
    }
  });
  await new Promise((resolve) => process.stdin.on('end', resolve));
}
function mcpResponse(id, result, error) { return error ? { jsonrpc: '2.0', id, error } : { jsonrpc: '2.0', id, result }; }
async function handleMcp(msg) {
  if (msg.method === 'initialize') return mcpResponse(msg.id, { protocolVersion: '2024-11-05', serverInfo: { name: 'toolshield-audit', version: pkg.version }, capabilities: { tools: {} } });
  if (msg.method === 'notifications/initialized' || msg.method === 'ping') return null;
  if (msg.method === 'shutdown') { process.stdout.end(); return mcpResponse(msg.id, {}); }
  if (msg.method === 'tools/list') return mcpResponse(msg.id, { tools: [{ name: 'audit_mcp_manifest', description: 'Audit an MCP manifest with 25 deterministic rules.', inputSchema: { type: 'object', properties: { manifest: { description: 'Manifest object or JSON string', oneOf: [{ type: 'object' }, { type: 'string' }] }, format: { type: 'string', enum: ['json', 'markdown', 'sarif'], default: 'json' } }, required: ['manifest'] } }, { name: 'audit_mcp_file', description: 'Audit a local JSON manifest file with 25 deterministic rules.', inputSchema: { type: 'object', properties: { filePath: { type: 'string', description: 'Local JSON file path' }, format: { type: 'string', enum: ['json', 'markdown', 'sarif'], default: 'json' } }, required: ['filePath'] } }] });
  if (msg.method === 'tools/call') return mcpResponse(msg.id, { content: [{ type: 'text', text: callTool(msg.params?.name, msg.params?.arguments || {}) }] });
  return mcpResponse(msg.id, null, { code: -32601, message: 'Method not found' });
}
function callTool(name, args) { const input = name === 'audit_mcp_file' ? fs.readFileSync(args.filePath, 'utf8') : args.manifest; const report = scanInput(typeof input === 'string' ? input : JSON.stringify(input)); const format = (args.format || 'json').toLowerCase(); return format === 'markdown' ? toMarkdown(report) : format === 'sarif' ? JSON.stringify(toSarif(report), null, 2) : JSON.stringify(report, null, 2); }
function valueOf(flag) { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : ''; }
function thresholdTriggered(report, threshold) { const order = { low: 1, medium: 2, high: 3, critical: 4 }; const min = order[threshold] || 3; return report.findings.some((f) => (order[f.severity] || 0) >= min); }
function shouldExitNonZero(report, format, threshold) { return !['json', 'sarif'].includes(format) && thresholdTriggered(report, threshold); }
function shouldPrintDeepAuditTip(report, format) { return ['markdown', 'md', 'human', 'text'].includes(format) && report.findings.some((f) => ['high', 'critical'].includes(f.severity)); }
function remediationFooter(report) { return report.findings.some((f) => ['high', 'critical'].includes(f.severity)) ? `\n\n${REMEDIATION_FOOTER}` : ''; }
function usage(code) { console.log('Usage: node bin/toolshield-audit.mjs <manifest.json> --format json|sarif|markdown [--fail-on low|medium|high|critical] [--mcp]'); process.exit(code); }
