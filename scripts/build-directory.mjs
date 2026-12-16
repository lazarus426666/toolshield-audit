import { writeFile, mkdir } from 'node:fs/promises';
import { Buffer } from 'node:buffer';
import { scanInput } from '../src/scanner.js';
import { scanRulesContent } from '../src/rules_engine.js';
import { scanWorkflowContent } from '../src/actions_engine.js';
import { auditText } from '../src/docker-audit.js';

const REPOS = [
  ['modelcontextprotocol','servers'],
  ['modelcontextprotocol','typescript-sdk'],
  ['modelcontextprotocol','python-sdk'],
  ['github','github-mcp-server'],
  ['microsoft','playwright-mcp'],
  ['cloudflare','mcp-server-cloudflare'],
  ['supabase-community','supabase-mcp'],
  ['stripe','agent-toolkit'],
  ['browserbase','mcp-server-browserbase'],
  ['makenotion','notion-mcp-server'],
  ['grafana','mcp-grafana'],
  ['docker','mcp-gateway'],
  ['pydantic','pydantic-ai'],
  ['langchain-ai','langgraph'],
  ['anthropics','claude-code'],
  ['cline','cline'],
  ['continuedev','continue'],
  ['zed-industries','zed'],
  ['openai','codex'],
  ['google-gemini','gemini-cli'],
  ['apify','actors-mcp-server'],
  ['upstash','context7'],
  ['punkpeye','awesome-mcp-servers'],
  ['mark3labs','mcp-go'],
  ['jlowin','fastmcp'],
  ['lastmile-ai','mcp-agent'],
  ['vercel','ai'],
  ['mastra-ai','mastra'],
  ['awslabs','mcp'],
  ['mendableai','firecrawl-mcp-server']
];
const RAW_CANDIDATES = ['README.md','readme.md','package.json','Dockerfile','dockerfile','server.json','.cursorrules','CLAUDE.md','AGENTS.md','mcp.json','.mcp.json','.github/copilot-instructions.md'];
const WORKFLOW_NAMES = ['ci.yml','ci.yaml','release.yml','release.yaml','build.yml','build.yaml','test.yml','test.yaml','publish.yml','publish.yaml','docker.yml','docker.yaml','main.yml','main.yaml'];
const APP_URL = 'https://app.toolshield-audit.workers.dev';

async function fetchText(url) {
  const res = await fetch(url, { headers: { 'user-agent': 'toolshield-audit-directory-builder/1.9.0', accept: 'application/vnd.github+json' } });
  if (!res.ok) return null;
  return res.text();
}
async function fetchJson(url) {
  const res = await fetch(url, { headers: { 'user-agent': 'toolshield-audit-directory-builder/1.9.0', accept: 'application/vnd.github+json' } });
  if (!res.ok) return null;
  return res.json();
}
async function resolveBranch(owner, repo) {
  for (const branch of ['main','master']) {
    const res = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/README.md`, { method: 'HEAD', headers: { 'user-agent': 'toolshield-audit-directory-builder/1.9.0' } }).catch(() => null);
    if (res && res.ok) return branch;
  }
  return null;
}
function summarizeFindings(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings || []) counts[String(finding.severity || 'low').toLowerCase()] = (counts[String(finding.severity || 'low').toLowerCase()] || 0) + 1;
  return counts;
}
function topFindings(findings) {
  const rank = { critical: 4, high: 3, medium: 2, low: 1 };
  return [...(findings || [])].sort((a, b) => (rank[b.severity] || 0) - (rank[a.severity] || 0)).slice(0, 5).map((f) => ({ ruleId: f.ruleId || f.id || 'N/A', title: f.title || f.message || 'Finding', severity: f.severity || 'low', remediation: f.remediation || f.recommendation || 'Review and harden the affected configuration.' }));
}
function grade(score) { return score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F'; }
function compactAudit(entry, findings) {
  const sev = summarizeFindings(findings);
  return { ...entry, severityCounts: sev, topFindings: topFindings(findings) };
}

async function buildRepo(owner, repo) {
  const branch = await resolveBranch(owner, repo);
  if (!branch) return null;
  const fetched = [];
  for (const path of RAW_CANDIDATES) {
    const text = await fetchText(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${path}`).catch(() => null);
    if (text) fetched.push({ path, content: text });
  }
  const wfListing = await fetchJson(`https://api.github.com/repos/${owner}/${repo}/contents/.github/workflows?ref=${branch}`).catch(() => null);
  if (Array.isArray(wfListing)) {
    for (const item of wfListing.filter((x) => /\.ya?ml$/i.test(x.name)).slice(0, 4)) {
      const text = item.download_url ? await fetchText(item.download_url).catch(() => null) : null;
      if (text) fetched.push({ path: `.github/workflows/${item.name}`, content: text });
    }
  } else {
    for (const name of WORKFLOW_NAMES) {
      const text = await fetchText(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/.github/workflows/${name}`).catch(() => null);
      if (text) fetched.push({ path: `.github/workflows/${name}`, content: text });
    }
  }
  if (!fetched.length) return null;
  const findings = [];
  const surfaces = [];
  let scores = [];
  for (const file of fetched) {
    const lower = file.path.toLowerCase();
    if (lower.endsWith('package.json') || lower.endsWith('server.json') || lower.endsWith('mcp.json') || lower.endsWith('.mcp.json')) {
      const report = scanInput(file.content);
      scores.push(report.score); surfaces.push('mcp'); findings.push(...report.findings);
    } else if (lower.includes('.github/workflows/')) {
      const report = scanWorkflowContent(file.content, file.path);
      scores.push(report.score); surfaces.push('actions'); findings.push(...report.findings);
    } else if (lower.endsWith('dockerfile') || lower.includes('dockerfile')) {
      const report = auditText(file.content, file.path);
      const score = Math.max(0, 100 - report.reduce((sum, f) => sum + ({ critical:25, high:12, medium:5, low:2 }[f.severity] || 0), 0));
      scores.push(score); surfaces.push('docker'); findings.push(...report);
    } else if (['.cursorrules','claude.md','agents.md','.github/copilot-instructions.md','readme.md'].some((x) => lower.endsWith(x))) {
      const report = scanRulesContent(file.content, file.path);
      scores.push(report.score); surfaces.push('rules'); findings.push(...report.findings);
    }
  }
  const dedupSurfaces = [...new Set(surfaces)];
  if (!dedupSurfaces.length) return null;
  const score = Math.max(0, Math.round(scores.reduce((a,b)=>a+b,0) / scores.length));
  return compactAudit({
    owner, repo, repoSlug: `${owner}/${repo}`, branch, score, grade: grade(score), scannedSurfaces: dedupSurfaces,
    scannedFiles: fetched.slice(0, 10).map((f) => f.path),
    summary: `${findings.length} automated static finding(s) across ${fetched.length} public file(s).`,
    snapshotType: 'automated-static-security-snapshot',
    snapshotLabel: 'Automated static security snapshot from public GitHub repository files.',
    scannedAt: new Date().toISOString(),
    auditUrl: `/audit/${owner}/${repo}`,
    badgeUrl: `/badge/repo/${owner}/${repo}.svg`,
    liveUrl: `/audit/${owner}/${repo}?live=1`,
    badgeMarkdown: `[![ToolShield Audit](https://app.toolshield-audit.workers.dev/badge/repo/${owner}/${repo}.svg)](https://app.toolshield-audit.workers.dev/audit/${owner}/${repo})`
  }, findings);
}

const audits = [];
for (const [owner, repo] of REPOS) {
  const built = await buildRepo(owner, repo).catch(() => null);
  if (built) audits.push(built);
}
audits.sort((a,b)=>b.score-a.score || a.repoSlug.localeCompare(b.repoSlug));
await mkdir(new URL('../src/', import.meta.url), { recursive: true });
const out = `export const DIRECTORY_GENERATED_AT = ${JSON.stringify(new Date().toISOString())};\nexport const DIRECTORY_AUDITS = ${JSON.stringify(audits)};\n`;
await writeFile(new URL('../src/directory-data.js', import.meta.url), out);
console.log(`Generated ${audits.length} audits`);
console.log(`directory-data.js bytes=${Buffer.byteLength(out)}`);
