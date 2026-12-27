import { scanInput } from './scanner.js';
import { scanRulesContent } from './rules_engine.js';
import { scanWorkflowContent } from './actions_engine.js';
import { auditText } from './docker-audit.js';
import { VERSION } from './version.js';
import { isSyntheticCheckoutRequest, isUsableCheckoutUrl, rateLimitCheckoutIp } from './checkout_guard.js';

export const MCP_VERSION = VERSION;
const SUPPORTED_PROTOCOLS = new Set(['2025-03-26', '2025-06-18', '2024-11-05']);
const DEFAULT_PROTOCOL = '2025-03-26';
const APP_URL = 'https://app.toolshield-audit.workers.dev';
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const IDENT_RE = /^[A-Za-z0-9_.-]{1,100}$/;
const REPO_FILES = ['.cursorrules', 'AGENTS.md', 'CLAUDE.md', '.github/copilot-instructions.md', '.windsurfrules', 'mcp.json', '.mcp.json', '.cursor/mcp.json'];
const WORKFLOW_API_LIMIT = 10;
const REMEDIATION_FOOTER = 'Upgrade to the $9 Pro Deep Audit for an LLM-assisted remediation report & patch plan: https://app.toolshield-audit.workers.dev/#pro Free no-signup scanner: https://app.toolshield-audit.workers.dev/#free-scan';

const MODE_CONFIG = {
  all: {
    name: 'ToolShield Audit',
    slug: 'mcp',
    version: VERSION,
    endpoint: `${APP_URL}/mcp`,
    serverInfoName: 'toolshield-audit',
    tools: [
      {
        name: 'audit_mcp_tools',
        description: 'Free offline deterministic scan for pasted MCP tools/list JSON. Call when a user shares tool definitions. Returns score, grade, and findings.',
        inputSchema: { type: 'object', properties: { tools_json: { type: 'string' }, tools: { type: 'array' } } },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'audit_agent_rules',
        description: 'Free offline deterministic scan for pasted CLAUDE.md, AGENTS.md, or .cursorrules content. Call when a user shares agent rules. Returns score, grade, and findings.',
        inputSchema: { type: 'object', properties: { content: { type: 'string' }, filename: { type: 'string' } }, required: ['content'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'audit_github_actions',
        description: 'Free offline deterministic scan for pasted GitHub Actions YAML. Call when a user shares a workflow file. Returns score, grade, and findings.',
        inputSchema: { type: 'object', properties: { yaml: { type: 'string' }, filename: { type: 'string' } }, required: ['yaml'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'audit_github_repo',
        description: 'Fetch allowlisted public repo files, then scan them. Call when given owner/repo. Returns score, grade, and findings; not fully offline.',
        inputSchema: { type: 'object', properties: { repo: { type: 'string' } }, required: ['repo'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
      },
      {
        name: 'audit_dockerfile',
        description: 'Free offline deterministic scan for pasted Dockerfile or compose content. Call when a user shares container build config. Returns score, grade, and findings.',
        inputSchema: { type: 'object', properties: { content: { type: 'string' }, filename: { type: 'string' } }, required: ['content'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'get_pro_checkout_link',
        description: 'Paid step: call only if the user asks for a deep audit or Pro key. entry_2=$2/1 deep audit, single_9=$9/5 deep audits, deep_19=$19, bundle_49=$49; no subscription or auto-renew. Returns a Stripe Checkout URL the user must open in a browser to pay.',
        inputSchema: { type: 'object', properties: { tier: { type: 'string', enum: ['entry_2','single_9','deep_19','bundle_49'] }, email: { type: 'string' } } },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true }
      },
      {
        name: 'pro_deep_audit',
        description: 'Run a paid deep audit after the user has a Pro key. Call for a deeper report/remediation. Returns a deep score, grade, findings, and remediation outputs.',
        inputSchema: { type: 'object', properties: { api_key: { type: 'string' }, scan_type: { type: 'string', enum: ['mcp','rules','actions','dockerfile'] }, payload: { type: 'string' }, target: { type: 'string' } }, required: ['scan_type', 'payload'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
      },
      {
        name: 'claim_pro_key',
        description: 'Claim a Pro API key after paying. Call with the session_id shown on the Stripe success page to retrieve your api_key. Idempotent: safe to call multiple times.',
        inputSchema: { type: 'object', properties: { session_id: { type: 'string', pattern: '^cs_(test|live)_[A-Za-z0-9]{20,}$' } }, required: ['session_id'] },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
      }
    ]
  },
  rules: {
    name: 'agent-rules-lint',
    slug: 'rules',
    version: VERSION,
    endpoint: `${APP_URL}/mcp/rules`,
    serverInfoName: 'agent-rules-lint',
    tools: [
      {
        name: 'audit_agent_rules',
        description: 'Free offline deterministic scan for pasted CLAUDE.md, AGENTS.md, or .cursorrules content. Call when a user shares agent rules. Returns score, grade, and findings.',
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
    version: VERSION,
    endpoint: `${APP_URL}/mcp/actions`,
    serverInfoName: 'actions-audit',
    tools: [
      {
        name: 'audit_github_actions',
        description: 'Free offline deterministic scan for pasted GitHub Actions YAML. Call when a user shares a workflow file. Returns score, grade, and findings.',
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
    version: VERSION,
    endpoint: `${APP_URL}/mcp/docker`,
    serverInfoName: 'docker-audit',
    tools: [
      {
        name: 'audit_dockerfile',
        description: 'Free offline deterministic scan for pasted Dockerfile or compose content. Call when a user shares container build config. Returns score, grade, and findings.',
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
    return await fetch(url, { signal: controller.signal, headers: { 'user-agent': `toolshield-audit/${VERSION}`, ...headers } });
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
  return findingsCount > 0 ? { ...result, remediation_url: remediationUrl(scanType), remediation_hint: REMEDIATION_FOOTER } : result;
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

async function kvPut(env, key, value, ttl) { if (env.AUDIT_KV?.put) await env.AUDIT_KV.put(key, value, ttl ? { expirationTtl: ttl } : undefined); }
async function safeKvPut(env, key, value, ttl) { try { await kvPut(env, key, value, ttl); return true; } catch { return false; } }
async function kvIncr(env, key, by = 1) { try { const cur = Number(await env?.AUDIT_KV?.get?.(key) || '0'); const next = (Number.isFinite(cur) ? cur : 0) + by; await kvPut(env, key, String(next)); return next; } catch { return null; } }
function logTelemetry(metric, extra = {}) { console.log(JSON.stringify({ event: 'telemetry', metric, ts: Date.now(), ...extra })); }
async function incrementKv(env, key, extra = {}) { logTelemetry(key.replace(/^stats:/, ''), extra); return false; }

async function azureChat(prompt, env = {}) {
  if (!env?.AZURE_ENDPOINT || !env?.AZURE_API_KEY) return null;
  const base = String(env.AZURE_ENDPOINT).replace(/\/$/, '');
  const model = env.AZURE_MODEL || 'gpt-5.4-mini';
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    const res = await fetch(`${base}/openai/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'api-key': env.AZURE_API_KEY },
      body: JSON.stringify({ model, max_completion_tokens: 2400, messages: [{ role: 'user', content: prompt }] }),
      signal: controller.signal
    });
    clearTimeout(timer);
    const json = await res.json();
    return json?.choices?.[0]?.message?.content || null;
  } catch {
    return null;
  }
}

export const MCP_TOOL_NAMES = [
  'audit_mcp_tools', 'audit_agent_rules', 'audit_github_actions', 'audit_github_repo', 'audit_dockerfile', 'get_pro_checkout_link', 'pro_deep_audit', 'claim_pro_key'
];

const PRICE_MAP = { entry_2: { price: 2, credits: 1, priceIdEnv: 'STRIPE_PRICE_ENTRY_2' }, single_9: { price: 9, credits: 5, priceIdEnv: 'STRIPE_PRICE_SINGLE_9' }, deep_19: { price: 19, credits: 25, priceIdEnv: 'STRIPE_PRICE_DEEP_19' }, bundle_49: { price: 49, credits: 100, priceIdEnv: 'STRIPE_PRICE_BUNDLE_49' } };


const STATELESS_KEY_PREFIX = 'ts_live_s1';
function b64uEncode(bytes) { const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes); let s = ''; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function bytesToBase64Url(bytes) { return b64uEncode(bytes); }
function textToBase64Url(text) { return b64uEncode(new TextEncoder().encode(String(text))); }
function base64UrlToText(text) { const s = String(text).replace(/-/g, '+').replace(/_/g, '/'); const pad = s + '='.repeat((4 - (s.length % 4)) % 4); const bin = atob(pad); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return new TextDecoder().decode(u); }
async function importHmacKey(secret) { return crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); }
function statelessSigningSecret(env = {}) { return String(env.TOOLSHIELD_STATELESS_KEY_SECRET || env.STRIPE_RESTRICTED_KEY || env.STRIPE_SECRET_KEY || ''); }
async function signStatelessPayload(payload, env = {}) { const secret = statelessSigningSecret(env); if (!secret) return ''; const key = await importHmacKey(secret); const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload)); return bytesToBase64Url(new Uint8Array(sig)); }
async function mintStatelessProKey(record, env = {}) { const payload = textToBase64Url(JSON.stringify(record)); const sig = await signStatelessPayload(payload, env); return sig ? `${STATELESS_KEY_PREFIX}.${payload}.${sig}` : ''; }
async function verifyStatelessProKey(token, env = {}) { const parts = String(token || '').split('.'); if (parts.length !== 3 || parts[0] !== STATELESS_KEY_PREFIX) return null; const payload = parts[1]; const sig = parts[2]; const expected = await signStatelessPayload(payload, env); if (!expected || expected !== sig) return null; try { return JSON.parse(base64UrlToText(payload)); } catch { return null; } }
function parseJsonValue(value, fallback = null) { if (!value) return fallback; try { return JSON.parse(value); } catch { return fallback; } }
async function stripeSession(sessionId, env = {}) { const key = env.STRIPE_RESTRICTED_KEY || env.STRIPE_SECRET_KEY || ''; const res = await fetch(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`, { headers: { authorization: `Bearer ${key}` } }); return res.json(); }
function isPaidSession(session) { return session?.status === 'complete' && session?.payment_status === 'paid' && Number(session?.amount_total) > 0; }
async function buildPaidRecordFromSession(sessionId, env = {}) {
  const session = await stripeSession(sessionId, env);
  if (!isPaidSession(session)) return null;
  const meta = session.metadata || {};
  const tier = meta.tier === 'entry_2' ? 'entry_2' : meta.tier === 'deep_19' ? 'deep_19' : meta.tier === 'bundle_49' ? 'bundle_49' : 'single_9';
  const amount = Number(session.amount_total);
  const discounted = Number(session.total_details?.amount_discount) > 0;
  const tierAmount = PRICE_MAP[tier].price * 100;
  if (amount !== tierAmount && !discounted) return null;
  const creditsTotal = PRICE_MAP[tier].credits;
  return { key: '', tier, credits_total: creditsTotal, credits_remaining: creditsTotal, session_id: sessionId, created_at: new Date().toISOString(), scans_completed: 0, target: String(meta.target || ''), scan_type: String(meta.scan_type || 'mcp'), project_name: String(meta.project_name || ''), audit_id: String(meta.audit_id || '') };
}

async function getProKeyRecord(env = {}, apiKey) {
  if (!apiKey) return null;
  const key = String(apiKey);
  if (key.startsWith(`${STATELESS_KEY_PREFIX}.`)) return await verifyStatelessProKey(key, env);
  let kvRaw = null;
  try {
    kvRaw = await env?.AUDIT_KV?.get?.(`pro_key:${key}`);
  } catch {}
  const kvRecord = parseProKeyRow(kvRaw);
  if (kvRecord) return kvRecord;
  return null;
}
async function ensurePaidApiKey(sessionId, env = {}) { const existing = parseJsonValue(await env?.AUDIT_KV?.get?.(`pro_session:${sessionId}`), null); if (existing?.key) { const record = await getProKeyRecord(env, existing.key); if (record) { await kvIncr(env, 'stats:pro_activations_hits'); return { api_key: existing.key, record, stateless: false }; } }
  const record = await buildPaidRecordFromSession(sessionId, env); if (!record) return null;
  const kvKey = `ts_live_${crypto.randomUUID().replace(/-/g, '')}`;
  record.key = kvKey;
  const statelessKey = await mintStatelessProKey(record, env);
  const storedKey = await safeKvPut(env, `pro_key:${kvKey}`, JSON.stringify(record), 31536000);
  const linked = await safeKvPut(env, `pro_session:${sessionId}`, JSON.stringify({ key: kvKey }), 31536000);
  if (storedKey && linked) {
    await kvIncr(env, 'stats:pro_activations');
    return { api_key: kvKey, record, stateless: false };
  }
  if (!statelessKey) return null;
  record.key = statelessKey;
  return { api_key: statelessKey, record, stateless: true };
}


function checkoutPriceId(env, tier) { return env?.[PRICE_MAP[tier]?.priceIdEnv] || env?.[`STRIPE_PRICE_${tier.toUpperCase()}`] || null; }

function parseProKeyRow(raw) {
  if (!raw) return null;
  if (typeof raw === 'string') {
    try { return JSON.parse(raw); } catch { return null; }
  }
  return raw;
}

function toNumber(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function normalizeProMode(input, body = {}) {
  const mode = String(input || '').trim().toLowerCase();
  if (['mcp', 'rules', 'actions', 'docker', 'dockerfile'].includes(mode)) {
    return mode === 'dockerfile' ? 'docker' : mode;
  }
  if (body && typeof body.manifest === 'object' && body.manifest) return 'mcp';
  const filename = String(body?.filename || '').toLowerCase();
  if (filename.includes('docker')) return 'docker';
  if (filename.includes('workflow')) return 'actions';
  return typeof body?.content === 'string' ? 'rules' : 'mcp';
}

function deterministicRemediationFallback(mode, scan) {
  const findings = Array.isArray(scan?.findings) ? scan.findings : [];
  const top = findings.slice(0, 3).map((f) => `- [${String(f.severity || 'low').toUpperCase()}] ${f.message || f.title || f.ruleId || 'Review finding'}`).join('\n');
  return [
    `Deterministic remediation summary for ${mode} scan.`,
    top || '- No blocking findings detected.',
    'Address higher-severity findings first, then rerun the audit.'
  ].join('\n');
}

function buildRemediationPack({ scanResult, target, scanType, aiRemediation }) {
  return {
    scan_type: scanType,
    target: target || '',
    summary: scanResult?.summary || '',
    findings: Array.isArray(scanResult?.findings) ? scanResult.findings : [],
    remediation: aiRemediation || deterministicRemediationFallback(scanType, scanResult)
  };
}

function validateProAuditPayload(scanType, payload, target) {
  const normalizedScan = normalizeProMode(scanType, { content: payload, filename: target, manifest: scanType === 'mcp' ? {} : null });
  if (normalizedScan === 'mcp') {
    const scanResult = scanInput(payload || '');
    if (!scanResult?.scannedToolsCount) {
      return { ok: true, mode: normalizedScan, scanResult };
    }
    return { ok: true, mode: normalizedScan, scanResult };
  }
  const scanResult = normalizedScan === 'rules' ? scanRulesContent(payload || '', target || '.cursorrules') : normalizedScan === 'actions' ? scanWorkflowContent(payload || '', target || '.github/workflows/workflow.yml') : auditText(payload || '', target || 'Dockerfile');
  return { ok: true, mode: normalizedScan, scanResult };
}

function scheduleKvIncrement(env, ctx, key) {
  const promise = incrementKv(env, key);
  if (ctx?.waitUntil) ctx.waitUntil(promise);
  return promise;
}

export async function createStripeCheckout({ tier = 'single_9', email = '', env = {}, ctx, telemetryKey = 'checkout_starts', request = null, args = null } = {}) {
  const rl = await rateLimitCheckoutIp(request, env, 'mcp_checkout', 4, 300);
  if (rl.limited) {
    logTelemetry('checkout_rate_limited', { scope: 'mcp_checkout' });
    const p = kvIncr(env, 'stats:checkout_rate_limited');
    if (ctx?.waitUntil) ctx.waitUntil(p);
    await p;
    return { ok: false, rateLimited: true, error: 'Rate limit exceeded for checkout creation; visit https://app.toolshield-audit.workers.dev/pricing' };
  }
  const syntheticCheckout = isSyntheticCheckoutRequest(request, args || {});
  if (!syntheticCheckout) await kvIncr(env, 'stats:funnel_checkout_attempt_mcp');
  const cfg = PRICE_MAP[tier];
  if (!cfg) return { ok: false, error: 'Invalid tier. Use entry_2, single_9, deep_19, or bundle_49.' };
  const restricted = env.STRIPE_RESTRICTED_KEY || env.STRIPE_SECRET_KEY;
  if (!restricted) return { ok: false, error: 'Stripe key is unconfigured in this environment.' };
  const priceId = checkoutPriceId(env, tier);
  if (!priceId) return { ok: false, error: `Stripe price ID is unconfigured for tier ${tier}.` };
  const cleanEmail = typeof email === 'string' ? email.trim() : '';
  const body = new URLSearchParams({ 'mode': 'payment', 'success_url': `${APP_URL}/?pro_session={CHECKOUT_SESSION_ID}#pro`, 'cancel_url': `${APP_URL}/#pro`, 'line_items[0][price]': priceId, 'line_items[0][quantity]': '1', 'metadata[tier]': tier, 'metadata[credits]': String(cfg.credits), 'metadata[mode]': 'deep_report', 'metadata[scan_type]': 'mcp', 'metadata[project_name]': 'ToolShield Audit', ...(cleanEmail ? { customer_email: cleanEmail } : {}) });
  if (syntheticCheckout) body.set('metadata[synthetic]', 'true');
  const res = await fetch('https://api.stripe.com/v1/checkout/sessions', { method: 'POST', headers: { authorization: `Bearer ${restricted}`, 'content-type': 'application/x-www-form-urlencoded' }, body });
  const json = await res.json();
  if (!res.ok) return { ok: false, error: json?.error?.message || 'Stripe checkout failed.' };
  if (syntheticCheckout) {
    logTelemetry('synthetic_checkout_starts', { route: 'mcp', tool: telemetryKey });
    const p = kvIncr(env, 'stats:synthetic_checkout_starts');
    if (ctx?.waitUntil) ctx.waitUntil(p);
    await p;
  } else {
    await scheduleKvIncrement(env, ctx, `stats:${telemetryKey}`);
    if (telemetryKey !== 'checkout_starts') await scheduleKvIncrement(env, ctx, 'stats:checkout_starts');
  }
  const checkoutUrl = json?.url || json?.checkout_url || '';
  if (!syntheticCheckout && isUsableCheckoutUrl(checkoutUrl)) await kvIncr(env, 'stats:funnel_stripe_session_created_mcp');
  return { ok: true, checkout_url: checkoutUrl, session_id: json.id || '', tier, price_usd: cfg.price, audits_included: cfg.credits, next_step: 'Complete checkout to unlock the Pro Deep Audit.' };
}

export async function runLiveProDeepAudit({ apiKey, scanType, payload, target, env, ctx } = {}) {
  const key = String(apiKey || '').trim();
  if (!key) return { ok: false, error: 'API key required.' };
  const row = await getProKeyRecord(env, key);
  if (!row) return { ok: false, error: 'Invalid API key.' };
  const credits = toNumber(row.credits_remaining ?? row.credits ?? 0, 0);
  if (credits <= 0) return { ok: false, error: 'No credits remaining.' };
  const validation = validateProAuditPayload(scanType, payload, target);
  if (!validation.ok) return { ok: false, error: validation.error, invalid: true };
  const normalizedScan = validation.mode;
  const scanResult = validation.scanResult;
  const aiResult = await azureChat(`You are ToolShield Audit. Return concise executive remediation plus patch plan for ${target || 'unnamed'}. Static findings JSON:
${JSON.stringify(scanResult)}`, env);
  const creditsRemaining = credits - 1;
  const updated = { ...row, credits_remaining: creditsRemaining, scans_completed: toNumber(row.scans_completed, 0) + 1 };
  await safeKvPut(env, `pro_key:${key}`, JSON.stringify(updated));
  if (key !== updated.key) await safeKvPut(env, `pro_key:${updated.key}`, JSON.stringify(updated));
  return { ok: true, mode: normalizedScan, scan_type: normalizedScan, score: scanResult.score, grade: scanResult.grade, summary: scanResult.summary, findings: scanResult.findings, ai_remediation: aiResult || deterministicRemediationFallback(normalizedScan, scanResult), remediation_pack: buildRemediationPack({ scanResult, target, scanType: normalizedScan, aiRemediation: aiResult }), credits_remaining: creditsRemaining, api_key: key, target };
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

export async function handleMcpRequest(request, env = {}, mode = 'all', ctx) {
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
    return jsonRpcResult(id, { protocolVersion, capabilities: { tools: {} }, serverInfo: { name: cfg.serverInfoName, version: cfg.version }, instructions: 'ToolShield Audit exposes free deterministic security scanners. When a user pastes an MCP tool list, agent rules file (CLAUDE.md/AGENTS.md/.cursorrules), GitHub Actions YAML, or a Dockerfile, call the matching audit_* tool and summarize the grade plus the top findings. If they want a deep report or remediation, call get_pro_checkout_link.' }, protocolVersion, 200);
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
  } else if (name === 'get_pro_checkout_link') {
    const tier = ['entry_2','single_9','deep_19','bundle_49'].includes(String(args.tier || 'single_9')) ? String(args.tier || 'single_9') : 'single_9';
    const checkout = await createStripeCheckout({ tier, env, ctx, telemetryKey: 'mcp_tool_get_pro_checkout_link', request, args });
    if (!checkout.ok) return jsonRpcError(id, checkout.rateLimited ? -32029 : -32000, checkout.error || 'Checkout unavailable', protocolVersion, checkout.rateLimited ? 429 : 400);
    result = { ok: true, tool: name, ...checkout, next_step: 'After checkout, visit the activation page to get your api_key, then call pro_deep_audit.', plain_english: 'One-time $' + checkout.price_usd + ' charge for ' + checkout.audits_included + (checkout.audits_included === 1 ? ' deep audit' : ' deep audits') + '; no subscription and no auto-renew; after payment the page prints your Pro API key.' };
  } else if (name === 'pro_deep_audit') {
    let apiKey = String(args.api_key || '').trim();
    let directSessionFlow = false;
    if (!apiKey && String(args.session_id || '').trim()) {
      const ensured = await ensurePaidApiKey(String(args.session_id).trim(), env);
      if (!ensured) return jsonRpcError(id, -32001, 'Checkout session is not paid', protocolVersion, 402);
      apiKey = ensured.api_key;
      directSessionFlow = true;
    }
    if (!apiKey) {
      const checkout = await createStripeCheckout({ tier: 'single_9', env, ctx, telemetryKey: 'mcp_tool_pro_deep_audit', request, args });
      if (!checkout.ok) return jsonRpcError(id, checkout.rateLimited ? -32029 : -32000, checkout.error || 'Checkout unavailable', protocolVersion, checkout.rateLimited ? 429 : 400);
      const message = `API key required for Pro Deep Audit. Unlock 5 AI-powered Deep Audits (executive report + SARIF 2.1.0 + copy-paste patch plan) for $9 here: ${checkout.checkout_url}`;
      result = { ok: true, tool: name, message, ...checkout };
    } else {
      const live = await runLiveProDeepAudit({ apiKey, scanType: args.scan_type, payload: args.payload, target: args.target, env, ctx });
      if (!live.ok) return jsonRpcError(id, live.invalid ? -32602 : -32001, live.error || 'Pro Deep Audit failed', protocolVersion, live.invalid ? 400 : 401);
      result = directSessionFlow ? { ok: true, ...live, api_key: apiKey } : { ok: true, tool: name, ...live, api_key: apiKey };
    }
  } else if (name === 'claim_pro_key') {
    const sid = String(args.session_id || '').trim();
    if (!sid || !/^cs_(test|live)_[A-Za-z0-9]{20,}$/.test(sid)) {
      return jsonRpcError(id, -32602, 'Invalid or missing session_id', protocolVersion, 400);
    }
    const ensured = await ensurePaidApiKey(sid, env);
    if (!ensured) return jsonRpcError(id, -32001, 'Checkout session is not paid', protocolVersion, 402);
    const rec = ensured.record;
    result = { ok: true, api_key: ensured.api_key, audits: Number(rec.credits_remaining ?? rec.credits_total ?? 0) };
  }

  await scheduleKvIncrement(env, ctx, 'stats:mcp_calls');
  await scheduleKvIncrement(env, ctx, `stats:mcp_tool:${name}`);
  return jsonRpcResult(id, { ...result, content: [{ type: 'text', text: JSON.stringify(result) }] }, protocolVersion, 200);
}

export { validOwnerRepo };
