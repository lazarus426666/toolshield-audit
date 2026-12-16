import { scanInput } from './scanner.js';
import { scanRulesContent } from './rules_engine.js';
import { scanWorkflowContent } from './actions_engine.js';
import { auditText } from './docker-audit.js';

export const MCP_VERSION = '1.13.0';
const SUPPORTED_PROTOCOLS = new Set(['2025-03-26', '2025-06-18', '2024-11-05']);
const DEFAULT_PROTOCOL = '2025-03-26';
const APP_URL = 'https://app.toolshield-audit.workers.dev';
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const IDENT_RE = /^[A-Za-z0-9_.-]{1,100}$/;
const REPO_FILES = ['.cursorrules', 'AGENTS.md', 'CLAUDE.md', '.github/copilot-instructions.md', '.windsurfrules', 'mcp.json', '.mcp.json', '.cursor/mcp.json'];
const WORKFLOW_API_LIMIT = 10;
const REMEDIATION_FOOTER = 'Upgrade to the $9 Pro Deep Audit for an LLM-assisted remediation report & patch plan: https://app.toolshield-audit.workers.dev/#pro';

const MODE_CONFIG = {
  all: {
    name: 'ToolShield Audit',
    slug: 'mcp',
    version: '1.13.0',
    endpoint: `${APP_URL}/mcp`,
    serverInfoName: 'toolshield-audit',
    tools: [
      {
        name: 'audit_mcp_tools',
        description: 'Scan an MCP tools array or JSON string with deterministic MCP security rules.',
        inputSchema: { type: 'object', properties: { tools_json: { type: 'string' }, tools: { type: 'array' } } },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'audit_agent_rules',
        description: 'Scan AI agent rules files with deterministic agent-rules checks.',
        inputSchema: { type: 'object', properties: { content: { type: 'string' }, filename: { type: 'string' } }, required: ['content'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'audit_github_actions',
        description: 'Scan GitHub Actions workflow YAML for supply-chain and pinning risks.',
        inputSchema: { type: 'object', properties: { yaml: { type: 'string' }, filename: { type: 'string' } }, required: ['yaml'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'audit_github_repo',
        description: 'Fetch and scan allowlisted public files from a GitHub repo.',
        inputSchema: { type: 'object', properties: { repo: { type: 'string' } }, required: ['repo'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
      },
      {
        name: 'audit_dockerfile',
        description: 'Scan Dockerfile or compose content for deterministic container security issues.',
        inputSchema: { type: 'object', properties: { content: { type: 'string' }, filename: { type: 'string' } }, required: ['content'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      }
    ]
  },
  rules: {
    name: 'agent-rules-lint',
    slug: 'rules',
    version: '1.13.0',
    endpoint: `${APP_URL}/mcp/rules`,
    serverInfoName: 'agent-rules-lint',
    tools: [
      {
        name: 'audit_agent_rules',
        description: 'Scan AI agent rules files with deterministic agent-rules checks.',
        inputSchema: { type: 'object', properties: { content: { type: 'string' }, filename: { type: 'string' } }, required: ['content'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'audit_github_repo',
        description: 'Fetch and scan allowlisted public rules files from a GitHub repo.',
        inputSchema: { type: 'object', properties: { repo: { type: 'string' } }, required: ['repo'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
      }
    ]
  },
  actions: {
    name: 'actions-audit',
    slug: 'actions',
    version: '1.13.0',
    endpoint: `${APP_URL}/mcp/actions`,
    serverInfoName: 'actions-audit',
    tools: [
      {
        name: 'audit_github_actions',
        description: 'Scan GitHub Actions workflow YAML for supply-chain and pinning risks.',
        inputSchema: { type: 'object', properties: { yaml: { type: 'string' }, filename: { type: 'string' } }, required: ['yaml'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'audit_github_repo',
        description: 'Fetch and scan allowlisted public GitHub Actions workflow files from a GitHub repo.',
        inputSchema: { type: 'object', properties: { repo: { type: 'string' } }, required: ['repo'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
      }
    ]
  },
  docker: {
    name: 'docker-audit',
    slug: 'docker',
    version: '1.13.0',
    endpoint: `${APP_URL}/mcp/docker`,
    serverInfoName: 'docker-audit',
    tools: [
      {
        name: 'audit_dockerfile',
        description: 'Scan Dockerfile or compose content for deterministic container security issues.',
        inputSchema: { type: 'object', properties: { content: { type: 'string' }, filename: { type: 'string' } }, required: ['content'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      }
    ]
  }
};

function corsHeaders() {
  return {
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type, mcp-protocol-version',
    'access-control-expose-headers': 'MCP-Protocol-Version, content-type'
  };
}

function responseHeaders(extra = {}) {
  return {
    'content-type': 'application/json; charset=utf-8',
    'MCP-Protocol-Version': extra['MCP-Protocol-Version'] || DEFAULT_PROTOCOL,
    ...corsHeaders(),
    ...extra
  };
}

function jsonRpcResult(id, result, protocolVersion = DEFAULT_PROTOCOL, status = 200) {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id, result }), { status, headers: responseHeaders({ 'MCP-Protocol-Version': protocolVersion }) });
}

function jsonRpcError(id, code, message, protocolVersion = DEFAULT_PROTOCOL, status = 400) {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id: id ?? null, error: { code, message } }), { status, headers: responseHeaders({ 'MCP-Protocol-Version': protocolVersion }) });
}

function normalizeRepo(input) {
  const raw = String(input || '').trim();
  if (!raw) return null;
  let repo = raw;
  try {
    if (/^https?:\/\//i.test(raw)) {
      const url = new URL(raw);
      if (url.hostname !== 'github.com') return null;
      const parts = url.pathname.replace(/^\/+|\/+$/g, '').split('/').filter(Boolean);
      repo = parts.length >= 2 ? `${parts[0]}/${parts[1]}` : '';
    }
  } catch {
    return null;
  }
  return REPO_RE.test(repo) ? repo : null;
}

function validOwnerRepo(owner, repo) {
  return IDENT_RE.test(owner || '') && IDENT_RE.test(repo || '');
}

async function safeFetch(url, timeoutMs = 5000, headers = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { signal: controller.signal, headers: { 'user-agent': 'toolshield-audit/1.13.0', ...headers } });
  } finally {
    clearTimeout(timer);
  }
}

async function fetchRepoFiles(repo) {
  const [owner, name] = repo.split('/');
  for (const branch of ['main', 'master']) {
    const files = [];
    let found = false;
    for (const path of REPO_FILES) {
      const url = `https://raw.githubusercontent.com/${owner}/${name}/${branch}/${path}`;
      const res = await safeFetch(url, 4000).catch(() => null);
      if (res && res.ok) {
        files.push({ path, branch, url, content: await res.text(), kind: /mcp\.json$/i.test(path) ? 'mcp' : 'rules' });
        found = true;
      }
    }
    const wfRes = await safeFetch(`https://api.github.com/repos/${owner}/${name}/contents/.github/workflows?ref=${branch}`, 5000, { accept: 'application/vnd.github+json' }).catch(() => null);
    if (wfRes && wfRes.ok) {
      const listing = await wfRes.json().catch(() => []);
      for (const item of Array.isArray(listing) ? listing.slice(0, WORKFLOW_API_LIMIT) : []) {
        if (!item?.name || !/\.ya?ml$/i.test(item.name) || !item.download_url) continue;
        const res = await safeFetch(item.download_url, 4000).catch(() => null);
        if (res && res.ok) {
          files.push({ path: `.github/workflows/${item.name}`, branch, url: item.download_url, content: await res.text(), kind: 'actions' });
          found = true;
        }
      }
    }
    if (found) return { branch, files };
  }
  return { branch: null, files: [] };
}

function summarizeFindings(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) counts[finding.severity] = (counts[finding.severity] || 0) + 1;
  return counts;
}

function remediationUrl(scanType) {
  return `${APP_URL}/${scanType === 'rules' ? 'rules' : scanType === 'actions' ? 'actions' : ''}`.replace(/\/$/, '') || APP_URL;
}

function withRemediation(scanType, result) {
  const findings = Array.isArray(result.findings) ? result.findings : [];
  const findingsCount = findings.length;
  const needsHint = findings.some((finding) => ['high', 'critical'].includes(String(finding.severity || '').toLowerCase()));
  return findingsCount > 0 ? { ...result, remediation_url: remediationUrl(scanType), ...(needsHint ? { remediation_hint: REMEDIATION_FOOTER } : {}) } : result;
}

function mergeReports(repo, fetched) {
  const findings = [];
  let totalScore = 100;
  const filesScanned = [];
  const scanned = { mcp: 0, rules: 0, actions: 0 };
  for (const file of fetched.files) {
    filesScanned.push(file.path);
    let report;
    if (file.kind === 'mcp') {
      scanned.mcp += 1;
      report = scanInput(file.content);
      findings.push(...report.findings.map((f) => ({ ...f, file: file.path, message: f.title || f.message, scan_type: 'mcp' })));
    } else if (file.kind === 'actions') {
      scanned.actions += 1;
      report = scanWorkflowContent(file.content, file.path);
      findings.push(...report.findings.map((f) => ({ ...f, file: file.path, scan_type: 'actions' })));
    } else {
      scanned.rules += 1;
      report = scanRulesContent(file.content, file.path);
      findings.push(...report.findings.map((f) => ({ ...f, file: file.path, scan_type: 'rules' })));
    }
    totalScore = Math.min(totalScore, report.score);
  }
  const score = fetched.files.length ? Math.max(0, totalScore - Math.max(0, findings.length - 5)) : 100;
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : score >= 50 ? 'E' : 'F';
  return withRemediation('repo', {
    ok: true,
    repo,
    branch: fetched.branch,
    score,
    grade,
    summary: fetched.files.length ? `${findings.length} finding(s) across ${fetched.files.length} discovered file(s).` : 'No allowlisted AI rules, MCP config files, or workflows found.',
    findings,
    severity_counts: summarizeFindings(findings),
    files_scanned: filesScanned,
    scan_breakdown: scanned,
    scanId: `repo_${repo.replace(/[^A-Za-z0-9_.-]/g, '_')}`,
    scan_type: 'repo'
  });
}

async function incrementKv(env, key) {
  if (!env?.AUDIT_KV?.get || !env?.AUDIT_KV?.put) return;
  try {
    const current = Number(await env.AUDIT_KV.get(key) || '0');
    await env.AUDIT_KV.put(key, String(current + 1));
  } catch {}
}

export async function runRepoAudit(repoInput) {
  const repo = normalizeRepo(repoInput);
  if (!repo) return { ok: false, error: 'Invalid repo. Use owner/repo or https://github.com/owner/repo' };
  const fetched = await fetchRepoFiles(repo);
  return mergeReports(repo, fetched);
}

export function getMcpDiscovery(mode = 'all') {
  const cfg = MODE_CONFIG[mode] || MODE_CONFIG.all;
  return {
    name: cfg.name,
    version: cfg.version,
    transport: 'streamable-http',
    endpoint: cfg.endpoint,
    tools: cfg.tools,
    usage: {
      claude_desktop: { mcpServers: { [cfg.serverInfoName]: { url: cfg.endpoint } } },
      cursor: { mcpServers: { [cfg.serverInfoName]: { url: cfg.endpoint } } },
      vscode: { mcpServers: { [cfg.serverInfoName]: { url: cfg.endpoint } } }
    }
  };
}

export async function handleMcpRequest(request, env = {}, mode = 'all') {
  const cfg = MODE_CONFIG[mode] || MODE_CONFIG.all;
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: responseHeaders() });
  if (request.method === 'GET') return new Response(JSON.stringify(getMcpDiscovery(mode)), { status: 200, headers: responseHeaders() });
  if (request.method !== 'POST') return new Response(JSON.stringify({ error: 'Method not allowed' }), { status: 405, headers: responseHeaders() });

  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonRpcError(null, -32700, 'Parse error', DEFAULT_PROTOCOL, 400);
  }
  const id = payload?.id;
  const method = payload?.method;
  const clientVersion = String(payload?.params?.protocolVersion || request.headers.get('MCP-Protocol-Version') || '');
  const protocolVersion = SUPPORTED_PROTOCOLS.has(clientVersion) ? clientVersion : DEFAULT_PROTOCOL;

  if (!method) return jsonRpcError(id, -32600, 'Invalid Request', protocolVersion, 400);
  if (id === undefined) return new Response(null, { status: 202, headers: responseHeaders({ 'MCP-Protocol-Version': protocolVersion }) });
  if (method === 'initialize') {
    await incrementKv(env, 'stats:mcp_init');
    return jsonRpcResult(id, { protocolVersion, capabilities: { tools: {} }, serverInfo: { name: cfg.serverInfoName, version: cfg.version } }, protocolVersion, 200);
  }
  if (method === 'ping') return jsonRpcResult(id, {}, protocolVersion, 200);
  if (method === 'tools/list') {
    await incrementKv(env, 'stats:mcp_list');
    return jsonRpcResult(id, { tools: cfg.tools }, protocolVersion, 200);
  }
  if (method === 'notifications/initialized') return new Response(null, { status: 202, headers: responseHeaders({ 'MCP-Protocol-Version': protocolVersion }) });
  if (method !== 'tools/call') return jsonRpcError(id, -32601, 'Method not found', protocolVersion, 404);

  const name = payload?.params?.name;
  const args = payload?.params?.arguments || {};
  if (!cfg.tools.some((tool) => tool.name === name)) return jsonRpcError(id, -32601, 'Tool not found', protocolVersion, 404);

  let result;
  if (name === 'audit_mcp_tools') {
    const source = Array.isArray(args.tools) ? args.tools : (typeof args.tools_json === 'string' ? args.tools_json : JSON.stringify({ tools: [] }));
    const report = scanInput(source);
    result = withRemediation('mcp', { ok: true, tool: name, score: report.score, grade: report.grade, findings: report.findings, summary: report.summary });
  } else if (name === 'audit_agent_rules') {
    const report = scanRulesContent(String(args.content || ''), args.filename || '.cursorrules');
    result = withRemediation('rules', { ok: true, tool: name, score: report.score, grade: report.grade, findings: report.findings, summary: report.summary });
  } else if (name === 'audit_github_actions') {
    const report = scanWorkflowContent(String(args.yaml || ''), args.filename || 'workflow.yml');
    result = withRemediation('actions', { ok: true, tool: name, score: report.score, grade: report.grade, findings: report.findings, summary: report.summary });
  } else if (name === 'audit_github_repo') {
    const repoReport = await runRepoAudit(args.repo);
    if (!repoReport.ok) return jsonRpcError(id, -32602, repoReport.error, protocolVersion, 400);
    result = repoReport;
  } else if (name === 'audit_dockerfile') {
    const findings = auditText(String(args.content || ''), args.filename || 'Dockerfile');
    const score = Math.max(0, 100 - findings.reduce((sum, finding) => sum + ({ critical: 25, high: 12, medium: 5, low: 2 }[finding.severity] || 0), 0));
    const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : score >= 50 ? 'E' : 'F';
    result = { ok: true, tool: name, scan_type: 'docker', score, grade, findings, summary: findings.length ? `${findings.length} finding(s) detected.` : 'No findings detected.' };
  }

  await incrementKv(env, 'stats:mcp_calls');
  await incrementKv(env, `stats:mcp_tool:${name}`);
  return jsonRpcResult(id, { content: [{ type: 'text', text: JSON.stringify(result) }] }, protocolVersion, 200);
}

export { validOwnerRepo };
