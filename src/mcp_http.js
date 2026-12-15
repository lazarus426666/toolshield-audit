import { scanInput } from './scanner.js';
import { scanRulesContent } from './rules_engine.js';

export const MCP_VERSION = '1.4.0';
const SUPPORTED_PROTOCOLS = new Set(['2025-03-26', '2025-06-18', '2024-11-05']);
const DEFAULT_PROTOCOL = '2025-03-26';
const APP_URL = 'https://app.toolshield-audit.workers.dev';
const MCP_URL = `${APP_URL}/mcp`;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const DISCOVERY_TOOLS = [
  {
    name: 'scan_mcp_tools',
    description: 'Scan an MCP tools array or JSON string with all 25 ToolShield rules.',
    inputSchema: {
      type: 'object',
      properties: {
        tools_json: { type: 'string', description: 'JSON string containing a tools array or object.' },
        tools: { type: 'array', description: 'Parsed tools array to scan.' }
      }
    }
  },
  {
    name: 'scan_agent_rules',
    description: 'Scan AI agent rules files with all 20 ARL rules.',
    inputSchema: {
      type: 'object',
      properties: {
        content: { type: 'string', description: 'Rules file content.' },
        filename: { type: 'string', description: 'Optional rules filename.' }
      },
      required: ['content']
    }
  },
  {
    name: 'audit_github_repo',
    description: 'Fetch key public AI rules and MCP config files from a GitHub repo and scan them.',
    inputSchema: {
      type: 'object',
      properties: {
        repo: { type: 'string', description: 'GitHub repo as owner/repo or full GitHub URL.' }
      },
      required: ['repo']
    }
  }
];
const REPO_FILES = ['.cursorrules', 'AGENTS.md', 'CLAUDE.md', '.github/copilot-instructions.md', '.windsurfrules', 'mcp.json', '.mcp.json', '.cursor/mcp.json'];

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

async function safeFetch(url, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { signal: controller.signal, headers: { 'user-agent': 'toolshield-audit/1.4.0' } });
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
        const text = await res.text();
        files.push({ path, branch, url, content: text });
        found = true;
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

function mergeReports(repo, fetched) {
  const findings = [];
  let totalScore = 100;
  const filesScanned = [];
  for (const file of fetched.files) {
    filesScanned.push(file.path);
    if (/mcp\.json$/i.test(file.path)) {
      const report = scanInput(file.content);
      totalScore = Math.min(totalScore, report.score);
      findings.push(...report.findings.map((f) => ({ ...f, file: file.path, message: f.title || f.message })));
    } else {
      const report = scanRulesContent(file.content, file.path);
      totalScore = Math.min(totalScore, report.score);
      findings.push(...report.findings.map((f) => ({ ...f, file: file.path })));
    }
  }
  const score = fetched.files.length ? Math.max(0, totalScore - Math.max(0, findings.length - 5)) : 100;
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : score >= 50 ? 'E' : 'F';
  return {
    ok: true,
    repo,
    branch: fetched.branch,
    score,
    grade,
    summary: fetched.files.length ? `${findings.length} finding(s) across ${fetched.files.length} discovered file(s).` : 'No allowlisted AI rules or MCP config files found.',
    findings,
    severity_counts: summarizeFindings(findings),
    files_scanned: filesScanned,
    scanId: `repo_${repo.replace(/[^A-Za-z0-9_.-]/g, '_')}`,
    scan_type: 'repo',
    upgrade_url: `${APP_URL}?upgrade=deep-ai-audit`
  };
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

export function getMcpDiscovery() {
  return {
    name: 'toolshield-audit',
    version: MCP_VERSION,
    transport: 'streamable-http',
    endpoint: MCP_URL,
    tools: DISCOVERY_TOOLS,
    usage: {
      claude_desktop: { mcpServers: { 'toolshield-audit': { url: MCP_URL } } },
      cursor: { mcpServers: { 'toolshield-audit': { url: MCP_URL } } },
      vscode: { mcpServers: { 'toolshield-audit': { url: MCP_URL } } }
    }
  };
}

export async function handleMcpRequest(request, env = {}) {
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: responseHeaders() });
  if (request.method === 'GET') return new Response(JSON.stringify(getMcpDiscovery()), { status: 200, headers: responseHeaders() });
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
    return jsonRpcResult(id, { protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'toolshield-audit', version: MCP_VERSION } }, protocolVersion, 200);
  }
  if (method === 'ping') return jsonRpcResult(id, {}, protocolVersion, 200);
  if (method === 'tools/list') return jsonRpcResult(id, { tools: DISCOVERY_TOOLS }, protocolVersion, 200);
  if (method === 'tools/call') {
    const name = payload?.params?.name;
    const args = payload?.params?.arguments || {};
    let result;
    if (name === 'scan_mcp_tools') {
      const source = Array.isArray(args.tools) ? args.tools : (typeof args.tools_json === 'string' ? args.tools_json : JSON.stringify({ tools: [] }));
      const report = scanInput(source);
      result = { ok: true, tool: name, score: report.score, grade: report.grade, findings: report.findings, summary: report.summary, upgrade_url: APP_URL, cta: '$19 Deep AI Remediation available at https://app.toolshield-audit.workers.dev' };
    } else if (name === 'scan_agent_rules') {
      const report = scanRulesContent(String(args.content || ''), args.filename || '.cursorrules');
      result = { ok: true, tool: name, score: report.score, grade: report.grade, findings: report.findings, summary: report.summary, upgrade_url: `${APP_URL}/rules`, cta: '$19 Deep AI Remediation available at https://app.toolshield-audit.workers.dev/rules' };
    } else if (name === 'audit_github_repo') {
      const repoReport = await runRepoAudit(args.repo);
      if (!repoReport.ok) return jsonRpcError(id, -32602, repoReport.error, protocolVersion, 400);
      result = { ...repoReport, tool: name, cta: '$19 Deep AI Audit available at https://app.toolshield-audit.workers.dev' };
    } else {
      return jsonRpcError(id, -32601, 'Tool not found', protocolVersion, 404);
    }
    await incrementKv(env, 'stats:mcp_calls');
    return jsonRpcResult(id, { content: [{ type: 'text', text: JSON.stringify(result) }] }, protocolVersion, 200);
  }
  if (method === 'notifications/initialized') return new Response(null, { status: 202, headers: responseHeaders({ 'MCP-Protocol-Version': protocolVersion }) });
  return jsonRpcError(id, -32601, 'Method not found', protocolVersion, 404);
}
