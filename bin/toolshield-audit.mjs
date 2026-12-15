#!/usr/bin/env node
import fs from 'node:fs';
import process from 'node:process';
import { scanInput, toMarkdown, toSarif } from '../src/scanner.js';

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h') || !args.length || args[0].startsWith('--')) usage(0);

const inputPath = args[0];
const format = (valueOf('--format') || 'markdown').toLowerCase();
const failOn = (valueOf('--fail-on') || 'high').toLowerCase();

let raw;
try {
  raw = fs.readFileSync(inputPath, 'utf8');
} catch (err) {
  console.error(`ToolShield Audit: unable to read ${inputPath}: ${err.message}`);
  process.exit(1);
}

const report = scanInput(raw);
const output = format === 'sarif' ? JSON.stringify(toSarif(report), null, 2) : format === 'json' ? JSON.stringify(report, null, 2) : toMarkdown(report);
process.stdout.write(output + '\n');
if (format !== 'sarif') process.stderr.write('\nTip: For AI Deep Threat Modeling & Remediation reports, visit https://app.toolshield-audit.workers.dev\n');
if (thresholdTriggered(report, failOn)) process.exit(2);

function valueOf(flag) {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : '';
}
function thresholdTriggered(report, threshold) {
  const order = { low: 1, medium: 2, high: 3, critical: 4 };
  const min = order[threshold] || 3;
  return report.findings.some((f) => (order[f.severity] || 0) >= min);
}
function usage(code) {
  console.log('Usage: node bin/toolshield-audit.mjs <manifest.json> --format json|sarif|markdown [--fail-on low|medium|high|critical]');
  process.exit(code);
}
