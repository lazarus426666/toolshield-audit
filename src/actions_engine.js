export const RULES = [
  { id: 'GHA-001', severity: 'high', title: 'Unpinned third-party action ref', description: 'Third-party actions should be pinned to a full commit SHA.', recommendation: 'Pin external actions with a 40-character commit SHA.' },
  { id: 'GHA-002', severity: 'high', title: 'Workflow triggered by pull_request_target', description: 'pull_request_target runs with elevated repository context.', recommendation: 'Use pull_request or add strict conditions and read-only permissions.' },
  { id: 'GHA-003', severity: 'medium', title: 'Top-level permissions not declared', description: 'Missing top-level permissions defaults can grant broader token access.', recommendation: 'Set top-level permissions to read-all or explicit least privilege values.' },
  { id: 'GHA-004', severity: 'high', title: 'Dangerous write permissions granted', description: 'Write permissions increase blast radius for compromised jobs.', recommendation: 'Limit permissions to read unless a job strictly requires write.' },
  { id: 'GHA-005', severity: 'critical', title: 'Inline script uses untrusted GitHub context', description: 'Interpolating untrusted event data into shell commands can enable injection.', recommendation: 'Pass untrusted values through environment variables and quote safely.' },
  { id: 'GHA-006', severity: 'medium', title: 'curl pipe to shell detected', description: 'Piping downloaded content directly into a shell bypasses integrity checks.', recommendation: 'Download, verify checksum, and execute trusted artifacts separately.' },
  { id: 'GHA-007', severity: 'high', title: 'Self-hosted runner used', description: 'Self-hosted runners can expose secrets and lateral movement paths.', recommendation: 'Prefer GitHub-hosted runners or isolate and harden self-hosted runners.' },
  { id: 'GHA-008', severity: 'medium', title: 'Secrets exposed to pull request context', description: 'Secrets in pull-request reachable jobs can leak to untrusted contributors.', recommendation: 'Avoid exposing secrets to fork or pull_request workloads.' },
  { id: 'GHA-009', severity: 'low', title: 'Workflow missing concurrency control', description: 'Concurrency can prevent overlapping unsafe deployments or stale runs.', recommendation: 'Set concurrency groups with cancel-in-progress where appropriate.' },
  { id: 'GHA-010', severity: 'medium', title: 'Workflow dispatch input lacks validation hint', description: 'Manual inputs should be validated before use in scripts.', recommendation: 'Constrain or validate workflow_dispatch inputs prior to execution.' },
  { id: 'GHA-011', severity: 'critical', title: 'Potential plaintext credential material found', description: 'Workflow appears to contain hardcoded credentials or private material.', recommendation: 'Remove secrets from workflows and load them from secret stores.' },
  { id: 'GHA-012', severity: 'medium', title: 'Action downloads code without checksum verification', description: 'Remote artifacts should be verified for integrity.', recommendation: 'Verify checksums or signatures for downloaded binaries and archives.' },
  { id: 'GHA-013', severity: 'medium', title: 'Workflow missing timeout-minutes', description: 'Missing timeouts can leave compromised or hung jobs running indefinitely.', recommendation: 'Set timeout-minutes on each job.' },
  { id: 'GHA-014', severity: 'medium', title: 'Mutable container or action version used', description: 'Mutable tags like latest or major-only refs can drift unexpectedly.', recommendation: 'Use immutable digests or full commit SHAs/version pins.' },
  { id: 'GHA-015', severity: 'high', title: 'Workflow writes to $GITHUB_ENV from untrusted data', description: 'Appending untrusted content to GITHUB_ENV can poison later steps.', recommendation: 'Sanitize untrusted data before writing to environment files.' },
  { id: 'GHA-016', severity: 'medium', title: 'Workflow command injection primitive detected', description: 'Deprecated workflow commands or command file abuse can alter runner behavior.', recommendation: 'Use safe command file APIs and sanitize untrusted values.' },
  { id: 'GHA-017', severity: 'medium', title: 'uses: docker:// image not pinned by digest', description: 'Container images should be pinned by immutable digest.', recommendation: 'Reference docker images with @sha256 digests.' },
  { id: 'GHA-018', severity: 'medium', title: 'Matrix sourced from untrusted input', description: 'Dynamic matrices from untrusted inputs can broaden attack paths.', recommendation: 'Validate matrix inputs and constrain allowed values.' },
  { id: 'GHA-019', severity: 'high', title: 'Reusable workflow reference not pinned', description: 'External reusable workflows should be pinned immutably.', recommendation: 'Pin reusable workflow refs to a full commit SHA.' },
  { id: 'GHA-020', severity: 'medium', title: 'Workflow allows script execution with pwsh defaults', description: 'PowerShell shells need strict modes for safer execution.', recommendation: 'Use explicit shells and strict error handling.' },
  { id: 'GHA-021', severity: 'medium', title: 'Job-level permissions omitted', description: 'Sensitive jobs should declare explicit permissions.', recommendation: 'Set job-level permissions for each job, especially deployment jobs.' },
  { id: 'GHA-022', severity: 'low', title: 'Persist credentials left enabled on checkout', description: 'Persisted checkout credentials can be reused by later steps.', recommendation: 'Set persist-credentials: false on actions/checkout when not needed.' }
];

const RULE_MAP = Object.fromEntries(RULES.map((rule) => [rule.id, rule]));
const SEVERITY_SCORE = { low: 2, medium: 5, high: 10, critical: 20 };
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const AWS_PREFIX = ['A', 'K', 'I', 'A'].join('');
const KEYWORD_PREFIX = '(secret|token|password|passwd|key)';

function normalize(text) { return String(text || '').replace(/\r\n/g, '\n'); }
function linesOf(text) { return normalize(text).split('\n'); }
function snip(text) { return String(text || '').trim().slice(0, 200); }
function compareSeverity(a, b) { return (SEVERITY_RANK[a] || 0) - (SEVERITY_RANK[b] || 0); }
function maxSeverity(findings) { return findings.reduce((m, f) => (m === 'none' || compareSeverity(f.severity, m) > 0 ? f.severity : m), 'none'); }
function scoreFindings(findings) { return findings.reduce((sum, f) => sum + (SEVERITY_SCORE[f.severity] || 0), 0); }
function gradeForScore(score) { if (score === 0) return 'A'; if (score <= 4) return 'B'; if (score <= 12) return 'C'; if (score <= 24) return 'D'; return 'F'; }
function pushFinding(findings, ruleId, filename, line, message, evidence) { const rule = RULE_MAP[ruleId]; findings.push({ ruleId, title: rule.title, severity: rule.severity, description: rule.description, recommendation: rule.recommendation, filename, line, message, evidence: snip(evidence) }); }
function containsUntrusted(text) { return /(github\.event\.(pull_request|issue|comment)|inputs\.|matrix\.|env\.)/.test(text || ''); }

function topPermissions(content) {
  const lines = linesOf(content); let active = false; let indent = 0; const map = {};
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!active) { if (/^permissions:\s*$/.test(trimmed)) { active = true; indent = raw.match(/^\s*/)[0].length; } continue; }
    if (!trimmed) continue;
    const currentIndent = raw.match(/^\s*/)[0].length;
    if (currentIndent <= indent) break;
    const match = raw.match(/^\s+([A-Za-z-]+):\s*([A-Za-z-]+)/);
    if (match) map[match[1]] = match[2];
  }
  return { found: active, map };
}

function parseJobs(content) {
  const lines = linesOf(content); const jobs = []; let inJobs = false; let jobsIndent = 0; let job = null; let inSteps = false; let stepsIndent = 0; let step = null;
  const finishStep = () => { if (job && step) { job.steps.push(step); step = null; } };
  const finishJob = () => { finishStep(); if (job) { jobs.push(job); job = null; inSteps = false; } };
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i]; const trimmed = raw.trim(); const indent = raw.match(/^\s*/)[0].length;
    if (!inJobs) { if (/^jobs:\s*$/.test(trimmed)) { inJobs = true; jobsIndent = indent; } continue; }
    if (trimmed && indent <= jobsIndent) { finishJob(); break; }
    const jm = raw.match(new RegExp(`^\\s{${jobsIndent + 2}}([A-Za-z0-9_.-]+):\\s*$`));
    if (jm) { finishJob(); job = { id: jm[1], line: i + 1, uses: null, runsOn: null, permissions: {}, hasPermissions: false, ifLine: null, ifValue: '', matrixLine: null, timeoutLine: null, steps: [] }; continue; }
    if (!job) continue;
    if (indent === jobsIndent + 4 && /^uses:\s*/.test(trimmed)) { job.uses = { value: trimmed.replace(/^uses:\s*/, ''), line: i + 1, text: raw }; continue; }
    if (indent === jobsIndent + 4 && /^runs-on:\s*/.test(trimmed)) { job.runsOn = { value: trimmed.replace(/^runs-on:\s*/, ''), line: i + 1, text: raw }; continue; }
    if (indent === jobsIndent + 4 && /^timeout-minutes:\s*/.test(trimmed)) { job.timeoutLine = { value: trimmed.replace(/^timeout-minutes:\s*/, ''), line: i + 1, text: raw }; continue; }
    if (indent === jobsIndent + 4 && /^if:\s*/.test(trimmed)) { job.ifLine = i + 1; job.ifValue = trimmed.replace(/^if:\s*/, ''); continue; }
    if (indent === jobsIndent + 4 && /^permissions:\s*$/.test(trimmed)) { job.hasPermissions = true; continue; }
    if (job.hasPermissions && indent === jobsIndent + 6) { const pm = trimmed.match(/^([A-Za-z-]+):\s*([A-Za-z-]+)/); if (pm) { job.permissions[pm[1]] = pm[2]; continue; } }
    if (indent >= jobsIndent + 6 && /^matrix:\s*/.test(trimmed)) { job.matrixLine = { line: i + 1, text: raw }; continue; }
    if (indent === jobsIndent + 4 && /^steps:\s*$/.test(trimmed)) { finishStep(); inSteps = true; stepsIndent = indent; continue; }
    if (!inSteps) continue;
    if (trimmed && indent <= stepsIndent) { finishStep(); inSteps = false; continue; }
    const sm = raw.match(new RegExp(`^\\s{${stepsIndent + 2}}-\\s*(.*)$`));
    if (sm) { finishStep(); step = { line: i + 1, uses: null, run: null, shell: null, withValues: [] }; const inline = sm[1]; if (/^uses:\s*/.test(inline)) step.uses = { value: inline.replace(/^uses:\s*/, ''), line: i + 1, text: raw }; if (/^run:\s*/.test(inline)) step.run = { value: inline.replace(/^run:\s*/, ''), line: i + 1, text: raw }; continue; }
    if (!step) continue;
    if (/^uses:\s*/.test(trimmed)) { step.uses = { value: trimmed.replace(/^uses:\s*/, ''), line: i + 1, text: raw }; continue; }
    if (/^run:\s*/.test(trimmed)) { step.run = { value: trimmed.replace(/^run:\s*/, ''), line: i + 1, text: raw }; continue; }
    if (/^shell:\s*/.test(trimmed)) { step.shell = { value: trimmed.replace(/^shell:\s*/, ''), line: i + 1, text: raw }; continue; }
    if (/^[A-Za-z0-9_-]+:\s*/.test(trimmed)) step.withValues.push({ line: i + 1, text: raw });
    if (step.run && indent > stepsIndent + 2) step.run.value += `\n${trimmed}`;
  }
  finishJob();
  return jobs;
}

function collectUses(jobs) { const all = []; for (const job of jobs) { if (job.uses) all.push({ ...job.uses, reusable: true, step: null }); for (const step of job.steps) if (step.uses) all.push({ ...step.uses, reusable: false, step }); } return all; }

export function scanWorkflowContent(content, filename = 'workflow.yml') {
  const text = normalize(content); const lines = linesOf(text); const findings = []; const jobs = parseJobs(text); const permissions = topPermissions(text); const uses = collectUses(jobs);
  if (/^on:\s*[\s\S]*?pull_request_target:/m.test(text)) { const line = lines.findIndex((x) => /pull_request_target:/.test(x)) + 1; pushFinding(findings, 'GHA-002', filename, line || 1, 'Workflow triggers on pull_request_target.', lines[(line || 1) - 1]); }
  if (!permissions.found) pushFinding(findings, 'GHA-003', filename, 1, 'Top-level permissions block is missing.', 'permissions:');
  if (!/^concurrency:/m.test(text)) pushFinding(findings, 'GHA-009', filename, 1, 'Workflow does not define concurrency.', 'concurrency:');
  if (/workflow_dispatch:/m.test(text) && !/(options:|type:\s*(choice|boolean|environment))/m.test(text)) { const line = lines.findIndex((x) => /workflow_dispatch:/.test(x)) + 1; pushFinding(findings, 'GHA-010', filename, line || 1, 'workflow_dispatch inputs lack visible validation hints.', lines[(line || 1) - 1]); }
  const secretPatterns = [new RegExp(`${AWS_PREFIX}[0-9A-Z]{16}`), /-----BEGIN [A-Z ]+PRIVATE KEY-----/, new RegExp(`${KEYWORD_PREFIX}[^\n]{0,20}[:=][^\n]{0,5}["']?[A-Za-z0-9_\/+=-]{12,}`, 'i')];
  lines.forEach((line, index) => {
    if (secretPatterns.some((pattern) => pattern.test(line))) pushFinding(findings, 'GHA-011', filename, index + 1, 'Potential plaintext credential material detected.', line);
    if (/(curl|wget)[^\n|]*\|\s*(sh|bash)/.test(line)) pushFinding(findings, 'GHA-006', filename, index + 1, 'Downloaded content is piped directly to a shell.', line);
    if (/(curl|wget)\s+.*(\.tar\.gz|\.zip|releases\/download)/.test(line) && !/(sha256sum|shasum|cosign|gpg --verify)/.test(text)) pushFinding(findings, 'GHA-012', filename, index + 1, 'Remote artifact download lacks visible checksum verification.', line);
    if (/::set-env|::add-path/.test(line)) pushFinding(findings, 'GHA-016', filename, index + 1, 'Deprecated workflow command detected.', line);
    if (/>>\s*\$GITHUB_ENV/.test(line) && containsUntrusted(line)) pushFinding(findings, 'GHA-015', filename, index + 1, 'Untrusted context is written into $GITHUB_ENV.', line);
  });
  uses.forEach((use) => {
    const value = use.value.trim();
    if (/^docker:\/\//.test(value) && !/@sha256:[a-f0-9]{64}$/i.test(value)) pushFinding(findings, 'GHA-017', filename, use.line, 'docker:// image is not pinned by digest.', use.text);
    const match = value.match(/^([^@\s]+)@(.+)$/); if (!match) return; const target = match[1]; const ref = match[2];
    if (/^[.]/.test(target) || /^actions\//.test(target)) { if (target === 'actions/checkout' && !(use.step && use.step.withValues.some((entry) => /persist-credentials:\s*false/.test(entry.text)))) pushFinding(findings, 'GHA-022', filename, use.line, 'actions/checkout does not disable persisted credentials.', use.text); return; }
    if (use.reusable && !/^[a-f0-9]{40}$/i.test(ref)) pushFinding(findings, 'GHA-019', filename, use.line, 'Reusable workflow reference is not pinned to a full SHA.', use.text);
    if (!use.reusable && !/^[a-f0-9]{40}$/i.test(ref)) pushFinding(findings, 'GHA-001', filename, use.line, 'Third-party action is not pinned to a full SHA.', use.text);
    if (/:latest$/.test(value) || /^v\d+$/.test(ref)) pushFinding(findings, 'GHA-014', filename, use.line, 'Mutable version tag detected.', use.text);
  });
  jobs.forEach((job) => {
    if (!job.timeoutLine) pushFinding(findings, 'GHA-013', filename, job.line, `Job ${job.id} is missing timeout-minutes.`, job.id);
    if (job.runsOn && /self-hosted/.test(job.runsOn.value)) pushFinding(findings, 'GHA-007', filename, job.runsOn.line, 'Job uses a self-hosted runner.', job.runsOn.text);
    const permissionEntries = Object.entries(job.permissions);
    if (permissionEntries.length === 0) pushFinding(findings, 'GHA-021', filename, job.line, `Job ${job.id} does not declare job-level permissions.`, job.id);
    permissionEntries.forEach(([key, value]) => { if (/write/.test(value)) pushFinding(findings, 'GHA-004', filename, job.line, `Job ${job.id} grants ${key}: ${value}.`, `${key}: ${value}`); });
    if (/pull_request/.test(text) && /(secrets\.|id-token:\s*write)/.test(text)) pushFinding(findings, 'GHA-008', filename, job.line, 'Secrets or token writes appear in pull request reachable workflow.', job.id);
    if (job.ifValue && containsUntrusted(job.ifValue) && !/github\.event\.pull_request\.head\.repo\.fork\s*==\s*false/.test(job.ifValue)) pushFinding(findings, 'GHA-005', filename, job.ifLine || job.line, 'Job condition references untrusted context.', job.ifValue);
    if (job.matrixLine && containsUntrusted(job.matrixLine.text)) pushFinding(findings, 'GHA-018', filename, job.matrixLine.line, 'Matrix appears sourced from untrusted input.', job.matrixLine.text);
    job.steps.forEach((step) => {
      if (step.run && containsUntrusted(step.run.value)) pushFinding(findings, 'GHA-005', filename, step.run.line, 'Inline script references untrusted context.', step.run.value);
      if (step.shell && /pwsh|powershell/.test(step.shell.value)) pushFinding(findings, 'GHA-020', filename, step.shell.line, 'PowerShell shell detected without visible strict mode.', step.shell.text);
    });
  });
  const score = scoreFindings(findings); const grade = gradeForScore(score); const summary = { fileCount: 1, findingCount: findings.length, score, grade, maxSeverity: maxSeverity(findings) };
  return { files: [{ filename, findings }], findings, summary };
}

export function scanWorkflowFiles(files) {
  const results = []; const findings = [];
  for (const file of files) { const report = scanWorkflowContent(file.content, file.filename); results.push(...report.files); findings.push(...report.findings); }
  const score = scoreFindings(findings); const grade = gradeForScore(score);
  return { files: results, findings, summary: { fileCount: files.length, findingCount: findings.length, score, grade, maxSeverity: maxSeverity(findings) } };
}

export function formatSarif(report) {
  return JSON.stringify({ version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json', runs: [{ tool: { driver: { name: 'actions-audit', informationUri: 'https://app.toolshield-audit.workers.dev/actions', rules: RULES.map((rule) => ({ id: rule.id, name: rule.title, shortDescription: { text: rule.title }, fullDescription: { text: rule.description }, help: { text: rule.recommendation }, defaultConfiguration: { level: rule.severity === 'critical' || rule.severity === 'high' ? 'error' : rule.severity === 'medium' ? 'warning' : 'note' } })) } }, results: report.findings.map((finding) => ({ ruleId: finding.ruleId, level: finding.severity === 'critical' || finding.severity === 'high' ? 'error' : finding.severity === 'medium' ? 'warning' : 'note', message: { text: finding.message }, locations: [{ physicalLocation: { artifactLocation: { uri: finding.filename }, region: { startLine: finding.line } } }] })) }] }, null, 2);
}

export function formatMarkdown(report) { const rows = report.findings.map((f) => `| ${f.ruleId} | ${f.severity} | ${f.filename}:${f.line} | ${f.message} |`).join('\n'); return `# Actions Audit\n\n- Score: **${report.summary.score}**\n- Grade: **${report.summary.grade}**\n- Findings: **${report.summary.findingCount}**\n\n| Rule | Severity | Location | Message |\n| --- | --- | --- | --- |\n${rows || '| None | none | - | No findings |'}\n`; }
export function formatText(report) { const header = `Actions Audit\nScore: ${report.summary.score}\nGrade: ${report.summary.grade}\nFindings: ${report.summary.findingCount}`; const body = report.findings.map((f) => `- [${f.severity}] ${f.ruleId} ${f.filename}:${f.line} ${f.message}`).join('\n'); return `${header}\n${body ? `${body}\n` : 'No findings\n'}`; }
export function shouldFail(report, threshold) { return Boolean(threshold && threshold !== 'none' && report.findings.some((finding) => compareSeverity(finding.severity, threshold) >= 0)); }
