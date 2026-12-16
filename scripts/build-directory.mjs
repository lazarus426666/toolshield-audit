import { writeFile, mkdir } from 'node:fs/promises';
import { Buffer } from 'node:buffer';
import { scanInput } from '../src/scanner.js';
import { scanRulesContent } from '../src/rules_engine.js';
import { scanWorkflowContent } from '../src/actions_engine.js';
import { auditText } from '../src/docker-audit.js';

const REPOS = [
  ['modelcontextprotocol','servers'],['modelcontextprotocol','typescript-sdk'],['modelcontextprotocol','python-sdk'],['modelcontextprotocol','javascript-sdk'],['modelcontextprotocol','specification'],['modelcontextprotocol','docs'],['modelcontextprotocol','inspector'],['modelcontextprotocol','python-sdk-examples'],['modelcontextprotocol','rust-sdk'],['modelcontextprotocol','dotnet-sdk'],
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
  ['mendableai','firecrawl-mcp-server'],['microsoft','playwright-mcp'],['github','github-mcp-server'],['cloudflare','mcp-server-cloudflare'],['supabase-community','supabase-mcp'],['stripe','agent-toolkit'],['browserbase','mcp-server-browserbase'],['upstash','context7'],['mark3labs','mcp-go'],['jlowin','fastmcp'],['continuedev','continue'],['cline','cline'],['anthropics','claude-code'],['Aider-AI','aider'],['crewAIInc','crewAI'],['goose-ai','goose'],['openai','openai-agents-js'],['vercel','ai'],['langchain-ai','langgraph'],['qdrant','mcp-server-qdrant'],['chroma-core','chroma-mcp'],['elastic','mcp-server-elasticsearch'],['mistralai','mistral-common'],['linear','linear-mcp'],['notion','notion-mcp'],['sentry','sentry-mcp'],['slackapi','slack-mcp'],['figma','figma-mcp'],['brave','brave-search-mcp'],['puppeteer','puppeteer-mcp'],['apache','airflow-mcp'],['postgresml','postgres-mcp'],['firebase','firebase-mcp'],['cloudinary','cloudinary-mcp'],['airtable','airtable-mcp'],['salesforce','salesforce-mcp'],['atlassian','atlassian-mcp-server'],['docker','mcp-gateway'],['hashicorp','terraform-mcp-server'],['githubnext','github-copilot-cli'],['openhands','openhands'],['roo-code','roo-code'],['cursor','cursor'],['codium-ai','windsurf'],['posthog','mcp'],['pinecone-io','pinecone-mcp'],['tavily-ai','tavily-mcp'],['replicate','replicate-python'],['nomic-ai','gpt4all'],['elevenlabs','elevenlabs-mcp'],['ray-project','ray'],['modal-labs','modal-client'],['figma','plugin-samples'],['github','docs'],['microsoft','semantic-kernel'],['microsoft','autogen'],['langchain-ai','langchain'],['crewai-inc','crewai'],['google-gemini','gemini-cli'],['pydantic','pydantic-ai'],['vercel','ai-sdk'],['twilio','twilio-mcp'],['zapier','zapier-mcp'],['intercom','intercom-mcp'],['asana','asana-mcp'],['mondaycom','monday-mcp'],['trello','trello-mcp'],['clickup','clickup-mcp'],['jira','jira-mcp'],['confluence','confluence-mcp'],['discord','discord-mcp'],['telegramdesktop','tdesktop'],['signalapp','Signal-Desktop'],['obsidianmd','obsidian-api'],['replit','replit'],['huggingface','huggingface_hub'],['databricks','databricks-sdk-py'],['snowflake','snowflake-connector-python'],['redhat-developer','devspaces'],['sourcegraph','cody'],['open-webui','open-webui'],['meta-llama','llama-stack'],['ollama','ollama'],['stackblitz','bolt.new'],['supabase','supabase'],['firebase','firebase-tools'],['apache','superset']
];
const RULE_FILES = ['.cursorrules','CLAUDE.md','AGENTS.md','.github/copilot-instructions.md','.windsurfrules'];
const MCP_FILES = ['server.json','mcp.json','.mcp.json','.cursor/mcp.json'];
const DOCKER_FILES = ['Dockerfile','dockerfile','Containerfile','docker-compose.yml','docker-compose.yaml','compose.yml','compose.yaml'];
const FINDING_WEIGHT = { critical: 25, high: 12, medium: 5, low: 2 };

async function fetchText(url) {
  const res = await fetch(url, { headers: { 'user-agent': 'toolshield-audit-directory-builder/1.10.0', accept: 'application/vnd.github+json', ...(process.env.GITHUB_TOKEN ? { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) } });
  if (!res.ok) return null;
  return res.text();
}
async function fetchJson(url) {
  const res = await fetch(url, { headers: { 'user-agent': 'toolshield-audit-directory-builder/1.10.0', accept: 'application/vnd.github+json', ...(process.env.GITHUB_TOKEN ? { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) } });
  if (!res.ok) return null;
  return res.json();
}
async function resolveBranch(owner, repo) {
  const meta = await fetchJson(`https://api.github.com/repos/${owner}/${repo}`).catch(() => null);
  if (meta?.default_branch) return meta.default_branch;
  for (const branch of ['main','master']) {
    const res = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/README.md`, { method: 'HEAD', headers: { 'user-agent': 'toolshield-audit-directory-builder/1.10.0' } }).catch(() => null);
    if (res && res.ok) return branch;
  }
  return null;
}
function summarizeFindings(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings || []) {
    const sev = String(finding.severity || 'low').toLowerCase();
    counts[sev] = (counts[sev] || 0) + 1;
  }
  return counts;
}
function topFindings(findings) {
  const rank = { critical: 4, high: 3, medium: 2, low: 1 };
  return [...(findings || [])].sort((a, b) => (rank[b.severity] || 0) - (rank[a.severity] || 0)).slice(0, 5).map((f) => ({ ruleId: f.ruleId || f.id || 'N/A', title: f.title || f.message || 'Finding', severity: f.severity || 'low', remediation: f.remediation || f.recommendation || 'Review and harden the affected configuration.' }));
}
function grade(score) { return score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F'; }
function compactAudit(entry, findings) { const sev = summarizeFindings(findings); return { ...entry, severityCounts: sev, topFindings: topFindings(findings) }; }
function normalizeSurfaceReport(surface, reportOrFindings, fileCount) {
  if (surface === 'actions') {
    const findings = Array.isArray(reportOrFindings?.findings) ? reportOrFindings.findings : [];
    const penalty = Number(reportOrFindings?.summary?.score ?? 0);
    return { surface, fileCount, findings, score: Math.max(0, 100 - penalty) };
  }
  if (surface === 'docker') {
    const findings = Array.isArray(reportOrFindings) ? reportOrFindings : [];
    const score = Math.max(0, 100 - findings.reduce((sum, f) => sum + (FINDING_WEIGHT[f.severity] || 0), 0));
    return { surface, fileCount, findings, score };
  }
  const findings = Array.isArray(reportOrFindings?.findings) ? reportOrFindings.findings : [];
  const score = Number.isFinite(reportOrFindings?.score) ? reportOrFindings.score : 100;
  return { surface, fileCount, findings, score };
}
function aggregateSurfaceScores(surfaceReports) {
  if (!surfaceReports.length) return 0;
  const totalFiles = surfaceReports.reduce((sum, r) => sum + Math.max(1, r.fileCount || 1), 0);
  const weighted = surfaceReports.reduce((sum, r) => sum + (r.score * Math.max(1, r.fileCount || 1)), 0);
  return Math.max(0, Math.min(100, Math.round(weighted / totalFiles)));
}
async function fetchCandidateFiles(owner, repo, branch) {
  const files = [];
  for (const path of [...RULE_FILES, ...MCP_FILES, ...DOCKER_FILES]) {
    const text = await fetchText(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${path}`).catch(() => null);
    if (text) files.push({ path, content: text });
  }
  const wfListing = await fetchJson(`https://api.github.com/repos/${owner}/${repo}/contents/.github/workflows?ref=${branch}`).catch(() => null);
  if (Array.isArray(wfListing)) {
    for (const item of wfListing.filter((x) => /\.ya?ml$/i.test(x.name)).slice(0, 10)) {
      const text = item.download_url ? await fetchText(item.download_url).catch(() => null) : null;
      if (text) files.push({ path: `.github/workflows/${item.name}`, content: text });
    }
  }
  return files;
}
async function buildRepo(owner, repo) {
  const branch = await resolveBranch(owner, repo);
  if (!branch) return null;
  const fetched = await fetchCandidateFiles(owner, repo, branch);
  if (!fetched.length) return null;

  const rulesFiles = fetched.filter((file) => RULE_FILES.some((name) => file.path.toLowerCase() === name.toLowerCase()));
  const mcpFiles = fetched.filter((file) => MCP_FILES.some((name) => file.path.toLowerCase() === name.toLowerCase()));
  const dockerFiles = fetched.filter((file) => DOCKER_FILES.some((name) => file.path.toLowerCase() === name.toLowerCase()));
  const workflowFiles = fetched.filter((file) => file.path.startsWith('.github/workflows/') && /\.ya?ml$/i.test(file.path));

  const findings = [];
  const surfaceReports = [];

  if (rulesFiles.length) {
    const combined = [];
    for (const file of rulesFiles) {
      const report = scanRulesContent(file.content, file.path);
      combined.push(...report.findings.map((f) => ({ ...f, file: file.path, scan_type: 'rules' })));
    }
    surfaceReports.push(normalizeSurfaceReport('rules', { findings: combined, score: Math.max(0, 100 - combined.reduce((sum, f) => sum + (FINDING_WEIGHT[f.severity] || 0), 0)) }, rulesFiles.length));
    findings.push(...combined);
  }

  if (mcpFiles.length) {
    const combined = [];
    let bestScore = 100;
    for (const file of mcpFiles) {
      const report = scanInput(file.content);
      bestScore = Math.min(bestScore, Number.isFinite(report.score) ? report.score : 100);
      combined.push(...report.findings.map((f) => ({ ...f, file: file.path, scan_type: 'mcp' })));
    }
    surfaceReports.push(normalizeSurfaceReport('mcp', { findings: combined, score: bestScore }, mcpFiles.length));
    findings.push(...combined);
  }

  if (dockerFiles.length) {
    const combined = [];
    for (const file of dockerFiles) combined.push(...auditText(file.content, file.path).map((f) => ({ ...f, file: file.path, scan_type: 'docker' })));
    surfaceReports.push(normalizeSurfaceReport('docker', combined, dockerFiles.length));
    findings.push(...combined);
  }

  if (workflowFiles.length) {
    const combined = [];
    let totalPenalty = 0;
    for (const file of workflowFiles) {
      const report = scanWorkflowContent(file.content, file.path);
      totalPenalty += Number(report.summary?.score ?? 0);
      combined.push(...(report.findings || []).map((f) => ({ ...f, file: file.path, scan_type: 'actions' })));
    }
    surfaceReports.push(normalizeSurfaceReport('actions', { findings: combined, summary: { score: workflowFiles.length ? Math.round(totalPenalty / workflowFiles.length) : 0 } }, workflowFiles.length));
    findings.push(...combined);
  }

  if (!surfaceReports.length) return null;
  const score = aggregateSurfaceScores(surfaceReports);
  return compactAudit({
    owner, repo, repoSlug: `${owner}/${repo}`, branch, score, grade: grade(score), scannedSurfaces: surfaceReports.map((r) => r.surface),
    scannedFiles: fetched.slice(0, 12).map((f) => f.path),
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
const queue = [...REPOS];
const workers = Array.from({ length: 8 }, async () => { while (queue.length) { const next = queue.shift(); if (!next) continue; const built = await buildRepo(...next).catch(() => null); if (built) audits.push(built); } });
await Promise.all(workers);
audits.sort((a,b)=>b.score-a.score || a.repoSlug.localeCompare(b.repoSlug));
await mkdir(new URL('../src/', import.meta.url), { recursive: true });
const out = `export const DIRECTORY_GENERATED_AT = ${JSON.stringify(new Date().toISOString())};\nexport const DIRECTORY_AUDITS = ${JSON.stringify(audits)};\n`;
await writeFile(new URL('../src/directory-data.js', import.meta.url), out);
console.log(`Generated ${audits.length} audits`);
console.log(`directory-data.js bytes=${Buffer.byteLength(out)}`);
