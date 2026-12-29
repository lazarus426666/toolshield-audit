import { renderHomePage, renderMcpQuickstart, renderReportPage, renderRulesPage, renderGuidePage, renderDockerPage, renderActionsPage, renderDemoPage, renderSampleReportPage, layout, pricingCard, checkoutScript, WEB_CHECKOUT_NEXT_STEP } from './ui.js';
import { ROUTES as SEO_ROUTES } from './seo_pages.js';
import { renderDirectoryPage, DIRECTORY_REPOS, findDirectoryAudit, getDirectoryApiPayload } from './directory.js';
import { scanInput, toMarkdown, toSarif } from './scanner.js';
import { scanRulesContent } from './rules_engine.js';
import { scanWorkflowContent } from './actions_engine.js';
import { handleMcpRequest, runRepoAudit as scanGitHubRepo } from './mcp_http.js';
import { auditText } from './docker-audit.js';
import { VERSION } from './version.js';
import { buildRulesIndex } from './rules_index.js';
import { FREE_SCAN_RATE_LIMIT } from './free_scan_config.js';
import { hasExplicitSyntheticFlag, isSyntheticCheckoutRequest, isUsableCheckoutUrl, rateLimitCheckoutIp } from './checkout_guard.js';

const MAX_BODY_BYTES = 150 * 1024;
const FREE_SCAN_BODY_BYTES = 64 * 1024;
const JSON_HEADERS = { 'content-type': 'application/json; charset=utf-8' };
const NO_STORE = { 'cache-control': 'no-store' };
const TEXT_HEADERS = { 'content-type': 'text/plain; charset=utf-8' };
const HTML_HEADERS = { 'content-type': 'text/html; charset=utf-8' };
const SVG_HEADERS = { 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'public, max-age=86400' };
const XML_HEADERS = { 'content-type': 'application/xml; charset=utf-8' };
const APP_URL = 'https://app.toolshield-audit.workers.dev';

function slugToTitle(slug) {
  return String(slug || '').split('-').filter(Boolean).map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join(' ');
}

const GUIDE_METADATA = {
  'mcp-tool-poisoning': {
    title: 'MCP Tool Poisoning Guide',
    description: 'How to spot MCP tool poisoning patterns and validate mitigations before you ship an MCP server.',
  },
  'cursorrules-security': {
    title: 'Cursor Rules Security Guide',
    description: 'Review .cursorrules files for hidden instructions, secret leakage, and prompt-injection risk.',
  },
  'dockerfile-security': {
    title: 'Dockerfile Security Guide',
    description: 'Audit Dockerfiles for unsafe base images, secret exposure, and container hardening gaps.',
  },
  'github-actions-security': {
    title: 'GitHub Actions Supply-Chain Security Guide',
    description: 'Check GitHub Actions workflows for supply-chain abuse, secret exposure, and dangerous permissions.',
  },
  'github-actions-supply-chain': {
    title: 'GitHub Actions Supply-Chain Security Guide',
    description: 'Understand supply-chain risk in GitHub Actions workflows and how to harden CI before release.',
  },
};

function renderStaticPage(origin, path, title, description, body, meta = {}) {
  return layout(title, description, body, {
    url: `${origin}${path}`,
    ogTitle: meta.ogTitle || title,
    ogDescription: meta.ogDescription || description,
    ...(meta.jsonLd ? { jsonLd: meta.jsonLd } : {}),
  });
}

function renderPricingPage(origin) {
  const tiers = [
    { title: 'Entry Deep Audit', price: '$2', tier: 'entry_2' },
    { title: 'Instant Deep Audit + Fix Patch', price: '$9', tier: 'single_9' },
    { title: 'Deep Audit', price: '$19', tier: 'deep_19' },
    { title: 'Bundle Pack', price: '$49', tier: 'bundle_49' },
  ];
  const entry = tiers[0];
  const largerPacks = tiers.slice(1).map((tier) => pricingCard(tier.title, tier.price, tier.tier, 'mcp', '', { primary: false })).join('');
  return renderStaticPage(origin, '/pricing', 'MCP Security Audit Pricing', 'Compare ToolShield free scans with one-time Pro audit credits and remediation packs.', `
    <main>
      <section class="panel price-section">
        <h1>MCP Security Audit Pricing</h1>
        <p>Use the free scan to find issues. Use Pro when you want a prioritized fix plan and files to help you act on it.</p>
        <table class="value-table">
          <caption>Free scan vs. Pro audit</caption>
          <thead><tr><th scope="col">Included</th><th scope="col">Free</th><th scope="col">Pro</th></tr></thead>
          <tbody>
            <tr><th scope="row">Security scan</th><td>Static checks, score, grade, and findings</td><td>Static checks plus deeper analysis and prioritized fixes</td></tr>
            <tr><th scope="row">Deliverables</th><td>Shareable findings report</td><td>Remediation report, SARIF, suggested patch, and CI workflow</td></tr>
            <tr><th scope="row">Price and access</th><td>$0, no account or key</td><td>From $2 one-time; includes a Pro API key</td></tr>
          </tbody>
        </table>
        <p><a href="/#free-scan">Run a free scan</a></p>
        ${pricingCard(entry.title, entry.price, entry.tier, 'mcp', '', { primary: true, ctaLabel: 'Get 1 Pro audit — $2 one-time, instant access' })}
        <h2>5-, 25-, and 100-audit packs</h2>
        <div class="cards">${largerPacks}</div>
      </section>
      <section class="panel">
        <h2>Before you buy</h2>
        <p>Each Pro audit includes static findings, deeper analysis, and suggested fixes. <a href="/sample-report">View a sample Pro report</a>.</p>
        <details><summary>Is this a subscription?</summary><p>No. Every pack is a one-time purchase. One credit runs one Pro audit.</p></details>
        <details><summary>What happens after I pay?</summary><p>Stripe sends you back to ToolShield to activate your purchase. ${WEB_CHECKOUT_NEXT_STEP} Paste your config into the runner if it is not already filled in.</p></details>
        <details><summary>Will Pro apply the fixes for me?</summary><p>No. You get suggested changes and a CI workflow to review and apply yourself.</p></details>
        <details><summary>Do I need to pay to see my free findings?</summary><p>No. Your score, grade, and findings are available without checkout or email.</p></details>
        <p><a href="/docs">Read the docs</a> · <a href="/#pro">Homepage pricing section</a> · <a href="/directory">Browse the directory</a> · <a href="/">Home</a></p>
      </section>
      ${renderMcpQuickstart({ pricing: true })}
    </main>${checkoutScript('mcp')}`);
}

function renderAboutPage(origin) {
  return renderStaticPage(
    origin,
    '/about',
    'About ToolShield Audit: Deterministic MCP Security Scanner',
    'Learn what ToolShield Audit scans, how its deterministic MCP security workflow works, and which one-time audit plans are available.',
    `<main class="panel"><h1>About ToolShield Audit</h1><p>ToolShield Audit is a Cloudflare Worker that provides a deterministic security scanner for MCP tools, agent rule files, GitHub Actions workflows, public repositories, and Docker definitions. The homepage free scan is designed for fast checks, while the paid audit flow adds deeper remediation output and reusable Pro access.</p><p>The product surface in this repository includes the web scanner, a remote MCP endpoint at <code>${APP_URL}/mcp</code>, directory listings, sample reports, and SEO guidance pages that explain MCP tool poisoning and scoring. The scanner output is intended to stay reproducible so the same input produces the same rule findings and grade.</p><h2>Plans and pricing</h2><ul><li><strong>Entry Deep Audit</strong> — $2 for 1 audit</li><li><strong>Instant Deep Audit + Fix Patch</strong> — $9 for 5 audits</li><li><strong>Deep Audit</strong> — $19 for 25 audits</li><li><strong>Bundle Pack</strong> — $49 for 100 audits</li></ul><p>Those paid packs are one-time purchases used for deeper audits and remediation work. If you want to compare the plans in more detail, go to <a href="/pricing">/pricing</a>.</p><h2>Where to go next</h2><p>Read the product documentation at <a href="/docs">/docs</a>, browse public examples in the <a href="/directory">/directory</a>, or run the free scanner from the <a href="/">homepage</a>. You can also review the sample output on <a href="/sample-report">/sample-report</a>.</p></main>`
  );
}

function renderDocsPage(origin) {
  const tools = [
    'audit_mcp_tools',
    'audit_agent_rules',
    'audit_github_actions',
    'audit_github_repo',
    'audit_dockerfile',
    'get_pro_checkout_link',
    'pro_deep_audit',
    'claim_pro_key',
  ];
  const toolItems = tools.map((name) => `<li><code>${name}</code></li>`).join('');
  return renderStaticPage(
    origin,
    '/docs',
    'ToolShield Audit Docs: MCP Endpoint, Tools, and Audit Workflow',
    'Documentation for the ToolShield Audit MCP endpoint, supported tool names, API paths, and pricing workflow for deterministic security scans.',
    `<main class="panel"><h1>ToolShield Audit Docs</h1><p>ToolShield Audit exposes a remote MCP endpoint at <code>${APP_URL}/mcp</code> and a browser-based scanner on the <a href="/">homepage</a>. The worker also serves dedicated endpoints for rules, actions, Docker, reports, checkout, and Pro audit recovery.</p>${renderMcpQuickstart({ docs: true })}<h2>MCP endpoint and transport</h2><p>Use <code>POST ${APP_URL}/mcp</code> for the full streamable HTTP MCP endpoint. The repository also exposes scoped MCP routes at <code>${APP_URL}/mcp/rules</code>, <code>${APP_URL}/mcp/actions</code>, and <code>${APP_URL}/mcp/docker</code>. The SEO guides in this repo document JSON-RPC 2.0 requests with <code>tools/list</code> and <code>tools/call</code>.</p><h2>Available MCP tools</h2><ul>${toolItems}</ul><p>These tools cover deterministic scans for pasted MCP tools JSON, agent rules such as <code>AGENTS.md</code>, <code>CLAUDE.md</code>, or <code>.cursorrules</code>, GitHub Actions workflows, allowlisted public repositories, and pasted Dockerfile content. The Pro flow also includes checkout-link generation, deep audits, and Pro key claiming after payment.</p><h2>Related HTTP routes</h2><ul><li><code>/api/free-scan</code> for the free browser scan</li><li><code>/api/scan</code>, <code>/api/scan-rules</code>, <code>/api/scan-actions</code>, and <code>/api/scan-docker</code> for direct scan requests</li><li><code>/api/scan-repo</code> and <code>/api/directory</code> for public repository scans and directory data</li><li><code>/api/checkout</code>, <code>/api/pro/activate</code>, <code>/api/pro/recover</code>, <code>/api/pro/status</code>, and <code>/api/pro/audit</code> for the paid audit flow</li><li><code>/.well-known/mcp.json</code>, <code>/.well-known/mcp/server-card.json</code>, and <code>/.well-known/ai-plugin.json</code> for machine-readable manifests</li></ul><h2>Pricing and examples</h2><p>The current plans are $2, $9, $19, and $49 for one-time audit packs. See <a href="/pricing">/pricing</a> for the plan names and counts, or browse the <a href="/directory">/directory</a> and <a href="/sample-report">/sample-report</a> pages for examples of how results are presented.</p></main>`
  );
}

function renderGlamaPage(origin) {
  return renderStaticPage(origin, '/glama', 'ToolShield Audit on Glama MCP Connectors', 'Find ToolShield Audit on Glama and connect the hosted MCP security scanner.', `<main><h1>ToolShield Audit on Glama</h1><p>ToolShield Audit is available as a remote MCP connector on Glama.</p><p><a href="https://glama.ai/mcp/connectors/io.github.lazarus426666/toolshield-audit" rel="noopener" target="_blank">ToolShield Audit on Glama MCP connectors</a></p><p><a href="/">Home</a> &middot; <a href="/mcp">MCP endpoint</a></p></main>`);
}

function renderGuideRoute(origin, slug, body = '') {
  const meta = GUIDE_METADATA[slug] || {
    title: `${slugToTitle(slug)} Guide`,
    description: `${slugToTitle(slug)} guidance for ToolShield Audit users.`,
  };
  return renderGuidePage(slug, { ...meta, path: `/guides/${slug}`, body });
}

const DISCOVERY_TOOL_NAMES = ['audit_mcp_tools', 'audit_agent_rules', 'audit_github_actions', 'audit_github_repo', 'audit_dockerfile', 'get_pro_checkout_link', 'pro_deep_audit'];
const INDEXNOW_KEY = 'b3d8dee591d25fe49fc0a64c3b1225d9';
const PRO_KEY_PREFIX = 'pro_key:';
const PRO_AUDIT_LOCKS = new Map();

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
async function safeKvPut(env, key, value, ttl) { try { await kvPut(env, key, value, ttl); return true; } catch { return false; } }
const CREDIT_RESTORE_MAX_ATTEMPTS = 3;
const CREDIT_RESTORE_RETRY_DELAY_MS = 250;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function restoreProCreditWithRetry(env, apiKey, record) { const d = Number((env && env.CREDIT_RESTORE_RETRY_DELAY_MS) ?? CREDIT_RESTORE_RETRY_DELAY_MS); for (let i = 1; i <= CREDIT_RESTORE_MAX_ATTEMPTS; i++) { if (await safeKvPut(env, `${PRO_KEY_PREFIX}${apiKey}`, JSON.stringify(record), 31536000)) return true; if (i < CREDIT_RESTORE_MAX_ATTEMPTS) await sleep(d); } return false; }
function sessionDiscount(session) { return Number(session?.total_details?.amount_discount ?? 0) || 0; }
function isFullyDiscountedFreeSession(session) { return (Number(session?.amount_total ?? NaN) === 0) && sessionDiscount(session) > 0; }
function isPaidSession(session) {
  const complete = session?.status === 'complete';
  if (!complete) return false;
  const currency = String(session?.currency ?? '').toLowerCase();
  // Fail closed on unknown currency: missing/undefined currency is rejected.
  if (currency !== 'usd') return false;
  const status = String(session?.payment_status || '');
  const amount = Number(session?.amount_total ?? NaN);
  if (status === 'paid') return (Number.isFinite(amount) && amount > 0) || isFullyDiscountedFreeSession(session);
  if (status === 'no_payment_required') return isFullyDiscountedFreeSession(session);
  return false;
}
async function buildPaidRecordFromSession(sessionId, env, requirePersisted) {
  const session = await stripeSession(sessionId, env, requirePersisted);
  if (!isPaidSession(session)) return null;
  const meta = session.metadata || {};
  const tier = meta.tier === 'entry_2' ? 'entry_2' : meta.tier === 'deep_19' ? 'deep_19' : meta.tier === 'bundle_49' ? 'bundle_49' : 'single_9';
  const TIER_CREDITS = { entry_2: 1, single_9: 5, deep_19: 25, bundle_49: 100 };
  const TIER_AMOUNTS = { entry_2: 200, single_9: 900, deep_19: 1900, bundle_49: 4900 };
  const creditsTotal = TIER_CREDITS[tier];
  const amount = Number(session.amount_total);
  const discounted = Number(session.total_details?.amount_discount) > 0;
  if (amount !== TIER_AMOUNTS[tier] && !discounted) return null;
  const synthetic = isSyntheticCheckoutRequest(null, { ...meta, synthetic: meta.synthetic === 'true' || meta.synthetic === true });
  return { synthetic, key: '', tier, credits_total: creditsTotal, credits_remaining: creditsTotal, session_id: sessionId, created_at: new Date().toISOString(), scans_completed: 0, target: String(meta.target || ''), scan_type: String(meta.scan_type || 'mcp'), project_name: String(meta.project_name || ''), audit_id: String(meta.audit_id || '') };
}
async function countVerifiedPayment(env, sessionId, synthetic) {
  if (synthetic || !env.AUDIT_KV?.put) return;
  const marker = `funnel_verified:${sessionId}`;
  // shortcut: KV deduplicates visible markers, not concurrent cross-region writes; use transactional storage if exact accounting is needed.
  try {
    if (await kvGet(env, marker)) return;
    await kvPut(env, marker, '1', 31536000);
    await safeBumpStat(env, 'stats:funnel_payment_verified');
  } catch { /* Do not fail an issued entitlement over telemetry. */ }
}
async function ensurePaidApiKey(sessionId, env, requirePersisted = false) {
  const existing = parseJsonValue(await kvGet(env, `pro_session:${sessionId}`), null);
  if (existing?.key) {
    const record = await getProKeyRecord(env, existing.key);
    if (record) { await safeBumpStat(env, 'stats:pro_activations_hits'); return { api_key: existing.key, record, stateless: false }; }
  }
  const paidRecord = await buildPaidRecordFromSession(sessionId, env, requirePersisted);
  if (!paidRecord) return null;
  const { synthetic, ...record } = paidRecord;
  const kvKey = makeProApiKey();
  record.key = kvKey;
  const storedKey = Boolean(env.AUDIT_KV?.put) && await safeKvPut(env, `pro_key:${kvKey}`, JSON.stringify(record), 31536000);
  const linked = storedKey && await safeKvPut(env, `pro_session:${sessionId}`, JSON.stringify({ key: kvKey }), 31536000);
  if (storedKey && linked) {
    await countVerifiedPayment(env, sessionId, synthetic);
    await safeBumpStat(env, 'stats:pro_activations');
    return { api_key: kvKey, record, stateless: false };
  }
  if (requirePersisted) throw new Error('Entitlement persistence failed');
  const statelessKey = await mintStatelessProKey(record, env);
  if (!statelessKey) return null;
  await countVerifiedPayment(env, sessionId, synthetic);
  record.key = statelessKey;
  return { api_key: statelessKey, record, stateless: true };
}

function securityHeaders(extra = {}) { return { ...extra, 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'strict-origin-when-cross-origin', 'content-security-policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self' https://api.stripe.com https://*.openai.azure.com https://*.azure.com" }; }
function jsonResponse(obj, status = 200, extraHeaders = {}) { return new Response(JSON.stringify(obj), { status, headers: securityHeaders({ ...JSON_HEADERS, ...extraHeaders }) }); }
function htmlResponse(html, status = 200) { return new Response(html, { status, headers: securityHeaders(HTML_HEADERS) }); }
function svgResponse(svg, status = 200, method = 'GET') {
  const headers = securityHeaders(SVG_HEADERS);
  return new Response(method === 'HEAD' ? null : svg, { status, headers });
}
function textResponse(text, status = 200, method = 'GET', headers = TEXT_HEADERS) { return new Response(method === 'HEAD' ? null : text, { status, headers: securityHeaders(headers) }); }
function xmlResponse(xml, status = 200) { return new Response(xml, { status, headers: securityHeaders(XML_HEADERS) }); }
async function readBody(request) { const buf = await request.clone().arrayBuffer(); if (buf.byteLength > MAX_BODY_BYTES) return { tooLarge: true, text: '' }; return { tooLarge: false, text: new TextDecoder().decode(buf) }; }
async function readCappedBody(request, maxBytes) {
  if (!request.body) return { text: '' };
  // Read the original stream: cloning would leave a second branch buffering data.
  const reader = request.body.getReader();
  const bytes = new Uint8Array(maxBytes);
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return { text: new TextDecoder().decode(bytes.subarray(0, size)) };
      if (value.byteLength > maxBytes - size) {
        // Don't wait for the sender's cancellation cleanup before replying.
        void reader.cancel().catch(() => {});
        return { tooLarge: true };
      }
      bytes.set(value, size);
      size += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
}
async function readJsonBody(request) { const body = await readBody(request); if (body.tooLarge) return body; try { return { ...body, json: JSON.parse(body.text || '{}') }; } catch { return { ...body, json: {} }; } }
async function kvGet(env, key) { return env.AUDIT_KV?.get ? await env.AUDIT_KV.get(key) : null; }
async function kvPut(env, key, value, ttl) { if (env.AUDIT_KV?.put) await env.AUDIT_KV.put(key, value, ttl ? { expirationTtl: ttl } : undefined); }
async function kvIncr(env, key, by = 1) { try { const cur = Number(await kvGet(env, key) || '0'); const next = (Number.isFinite(cur) ? cur : 0) + by; await kvPut(env, key, String(next)); return next; } catch (e) { return null; } }
function logTelemetry(metric, extra = {}, env = null) { try { console.log(JSON.stringify({ event: 'telemetry', metric, ts: Date.now(), ...extra })); } catch {}
  try { const _e = env || globalThis.__toolshield_test_env; if (_e?.AUDIT_KV) return kvIncr(_e, `stats:${metric}`); } catch {}
  return Promise.resolve(null);
}
function noOpWaitUntil(_promise) {}
function bumpStatBg(waitUntilOrCtx, env, key, extra = {}) {
  const metric = String(key || '').replace(/^stats:/, '');
  const promise = Promise.resolve().then(() => logTelemetry(metric, extra, env)).catch(() => null);
  const waitUntil = typeof waitUntilOrCtx === 'function'
    ? waitUntilOrCtx
    : (waitUntilOrCtx && typeof waitUntilOrCtx.waitUntil === 'function' ? waitUntilOrCtx.waitUntil.bind(waitUntilOrCtx) : null);
  if (waitUntil) waitUntil(promise);
  return promise;
}
function safeBumpStat(env, key, extra = {}) { return bumpStatBg(noOpWaitUntil, env, key, extra); }
async function sha256Prefix(input, length = 12) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(input || '')));
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  return hex.slice(0, length);
}
function getClientIp(request) {
  const forwarded = String(request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || '').trim();
  return forwarded.split(',')[0].trim().slice(0, 128) || 'unknown';
}
async function rateLimitByIp(request, env, scope, limit = 8, windowSec = 60) {
  const ip = getClientIp(request);
  if (!ip || ip === 'unknown' || !env?.AUDIT_KV?.get || !env?.AUDIT_KV?.put) return null;
  const key = `rate:${scope}:${ip}`;
  const cur = Number(await kvGet(env, key) || '0');
  const next = (Number.isFinite(cur) ? cur : 0) + 1;
  await kvPut(env, key, String(next), windowSec);
  if (next > limit) return jsonResponse({ ok: false, error: 'Too many requests' }, 429, NO_STORE);
  return null;
}
function getSessionIdFromRequest(request, body = {}) {
  const params = new URL(request.url).searchParams;
  const urlSession = params.get('session_id');
  const urlProSession = params.get('pro_session');
  // pro_session is the success_url param name used after Stripe checkout.
  const bodySession = body && typeof body === 'object' ? body.session_id : '';
  const bodyProSession = body && typeof body === 'object' ? body.pro_session : '';
  return String(urlSession || urlProSession || bodySession || bodyProSession || '').trim();
}
function isValidStripeSessionId(sessionId) {
  return /^cs_(live|test)_[A-Za-z0-9]{8,128}$/.test(String(sessionId || ''));
}

function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
function redirectResponse(location) {
  return new Response(null, { status: 302, headers: securityHeaders({ location }) });
}
function normalizeStripeSessionParam(raw) {
  if (typeof raw !== 'string' || !raw || raw.length >= 256) return '';
  let decoded = raw;
  try { decoded = decodeURIComponent(raw); } catch {}
  return isValidStripeSessionId(decoded) ? decoded : '';
}
function renderAuditRepoPage(origin, owner, repo) {
  const safeOwner = escapeHtml(owner);
  const safeRepo = escapeHtml(repo);
  const repoPath = `${owner}/${repo}`;
  const safeRepoPath = escapeHtml(repoPath);
  const badgePath = `/badge/repo/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}.svg`;
  const safeBadgePath = escapeHtml(badgePath);
  const ogImage = escapeHtml(`${APP_URL}/og.svg`);
  const canonical = escapeHtml(`${origin}/audit/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`);
  const ogTitle = escapeHtml(`ToolShield Audit Report for ${repoPath}`);
  const ogDescription = escapeHtml('Shareable repository security audit page with badge, scan entry point, and ToolShield report metadata.');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>ToolShield Audit report for ${safeRepoPath}</title><meta property="og:title" content="${ogTitle}"><meta property="og:description" content="${ogDescription}"><meta property="og:type" content="website"><meta property="og:url" content="${canonical}"><meta property="og:image" content="${ogImage}"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${ogTitle}"><meta name="twitter:description" content="${ogDescription}"><meta name="twitter:image" content="${ogImage}"><link rel="canonical" href="${canonical}"></head><body><main><h1>ToolShield Audit report for ${safeRepoPath}</h1><p><img src="${safeBadgePath}" alt="ToolShield badge for ${safeRepoPath}"></p><form method="post" action="/api/scan-repo"><input type="hidden" name="repo" value="${safeRepoPath}"><button type="submit">Scan ${safeOwner}/${safeRepo}</button></form><p><a href="/sample-report">Sample report</a> · <a href="/#pro">ToolShield Pro</a></p></main></body></html>`;
}
async function getPublicStats(env) { const webScans = await kvGet(env, 'stats:web_scans') ?? await kvGet(env, 'stats:web_scan') ?? '0'; return { version: VERSION, scans: Number(await kvGet(env, 'stats:scans') || '0'), rules_scans: Number(await kvGet(env, 'stats:rules_scans') || '0'), actions_scans: Number(await kvGet(env, 'stats:actions_scans') || '0'), docker_scans: Number(await kvGet(env, 'stats:docker_scans') || '0'), repo_scans: Number(await kvGet(env, 'stats:repo_scans') || '0'), checkouts: Number(await kvGet(env, 'stats:checkouts') || '0'), mcp_calls: Number(await kvGet(env, 'stats:mcp_calls') || '0'), checkout_starts: Number(await kvGet(env, 'stats:checkout_starts') || '0'), synthetic_checkout_starts: Number(await kvGet(env, 'stats:synthetic_checkout_starts') || '0'), synthetic_checkouts: Number(await kvGet(env, 'stats:synthetic_checkouts') || '0'), checkout_rate_limited: Number(await kvGet(env, 'stats:checkout_rate_limited') || '0'), free_scans: Number(await kvGet(env, 'stats:free_scans') || '0'), free_scan_started: Number(await kvGet(env, 'stats:free_scan_started') || '0'), sample_scan_starts: Number(await kvGet(env, 'stats:sample_scan_starts') || '0'), free_scan_completed: Number(await kvGet(env, 'stats:free_scan_completed') || '0'), synthetic_free_scans: Number(await kvGet(env, 'stats:synthetic_free_scans') || '0'), free_scan_rate_limited: Number(await kvGet(env, 'stats:free_scan_rate_limited') || '0'), pro_activations: Number(await kvGet(env, 'stats:pro_activations') || '0'), pro_activations_hits: Number(await kvGet(env, 'stats:pro_activations_hits') || '0'), web_scans: Number(webScans), directory_views: Number(await kvGet(env, 'stats:directory_views') || '0'), page_views: Number(await kvGet(env, 'stats:page_views') || '0'), mcp_init: Number(await kvGet(env, 'stats:mcp_init') || '0'), mcp_list: Number(await kvGet(env, 'stats:mcp_list') || '0'), mcp_tool_audit_mcp_tools: Number(await kvGet(env, 'stats:mcp_tool:audit_mcp_tools') || '0'), mcp_tool_audit_agent_rules: Number(await kvGet(env, 'stats:mcp_tool:audit_agent_rules') || '0'), mcp_tool_audit_github_actions: Number(await kvGet(env, 'stats:mcp_tool:audit_github_actions') || '0'), mcp_tool_audit_github_repo: Number(await kvGet(env, 'stats:mcp_tool:audit_github_repo') || '0'), mcp_tool_audit_dockerfile: Number(await kvGet(env, 'stats:mcp_tool:audit_dockerfile') || '0'), mcp_tool_get_pro_checkout_link: Number(await kvGet(env, 'stats:mcp_tool:get_pro_checkout_link') || '0'), mcp_tool_pro_deep_audit: Number(await kvGet(env, 'stats:mcp_tool:pro_deep_audit') || '0') }; }
function renderOgSvg() { return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="ToolShield Audit"><defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#0b1020"/><stop offset="100%" stop-color="#1e293b"/></linearGradient><linearGradient id="accent" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#60a5fa"/><stop offset="100%" stop-color="#a78bfa"/></linearGradient></defs><rect width="1200" height="630" fill="url(#bg)"/><rect x="54" y="54" width="1092" height="522" rx="28" fill="#0f172a" stroke="#334155"/><rect x="84" y="88" width="170" height="14" rx="7" fill="url(#accent)"/><text x="84" y="196" fill="#f8fafc" font-family="Arial, Helvetica, sans-serif" font-size="72" font-weight="700">ToolShield Audit</text><text x="84" y="266" fill="#cbd5e1" font-family="Arial, Helvetica, sans-serif" font-size="34">MCP Tool Poisoning · Agent Rules · Dockerfile · GitHub Actions Security</text><text x="84" y="352" fill="#e2e8f0" font-family="Arial, Helvetica, sans-serif" font-size="40" font-weight="600">Free Live Scanner + Instant Pro Remediation Packs</text><g transform="translate(84 420)"><rect width="262" height="68" rx="18" fill="#111827" stroke="#475569"/><text x="26" y="43" fill="#93c5fd" font-family="Arial, Helvetica, sans-serif" font-size="28">Live scans</text></g><g transform="translate(372 420)"><rect width="314" height="68" rx="18" fill="#111827" stroke="#475569"/><text x="26" y="43" fill="#c4b5fd" font-family="Arial, Helvetica, sans-serif" font-size="28">OpenGraph ready</text></g><g transform="translate(712 420)"><rect width="356" height="68" rx="18" fill="#111827" stroke="#475569"/><text x="26" y="43" fill="#86efac" font-family="Arial, Helvetica, sans-serif" font-size="28">Deterministic remediation</text></g></svg>`; }
function escapeXml(s) { return escapeHtml(s); }
function renderSitemap(origin) { const repoUrls = DIRECTORY_REPOS.map((r) => `<url><loc>${escapeXml(origin)}/audit/${escapeXml(r.owner)}/${escapeXml(r.repo)}</loc></url>`).join(''); return `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${escapeXml(origin)}/</loc></url><url><loc>${escapeXml(origin)}/directory</loc></url><url><loc>${escapeXml(origin)}/rules</loc></url><url><loc>${escapeXml(origin)}/docker</loc></url><url><loc>${escapeXml(origin)}/demo</loc></url><url><loc>${escapeXml(origin)}/sample-report</loc></url><url><loc>${escapeXml(origin)}/mcp-tool-poisoning</loc></url><url><loc>${escapeXml(origin)}/mcp-tool-poisoning-explained</loc></url><url><loc>${escapeXml(origin)}/mcp-security-checklist</loc></url><url><loc>${escapeXml(origin)}/how-scoring-works</loc></url><url><loc>${escapeXml(origin)}/guides/mcp-tool-poisoning</loc></url><url><loc>${escapeXml(origin)}/guides/cursorrules-security</loc></url><url><loc>${escapeXml(origin)}/guides/dockerfile-security</loc></url><url><loc>${escapeXml(origin)}/pricing</loc></url><url><loc>${escapeXml(origin)}/rules.json</loc></url><url><loc>${escapeXml(origin)}/llms.txt</loc></url>${repoUrls}</urlset>`; }
function getPublicBaseUrl(request, env = {}) { return String(env.PUBLIC_BASE_URL || '').trim() || new URL(request.url).origin || APP_URL; }
function buildMcpManifest(baseUrl) { return { name: 'ToolShield Audit', description: 'Deterministic MCP security scanner for MCP manifests, agent rules, GitHub Actions, repositories, and Dockerfiles.', version: VERSION, transport: 'streamable-http', endpoint: `${baseUrl}/mcp`, server_card_url: `${baseUrl}/.well-known/mcp/server-card.json`, tools: DISCOVERY_TOOL_NAMES.map((name) => ({ name })) }; }
function buildMcpServerCard(baseUrl) { return { name: 'ToolShield Audit', description: 'Deterministic MCP security scanner with streamable HTTP transport.', version: VERSION, url: `${baseUrl}/mcp`, transport: { type: 'streamable-http' }, capabilities: { tools: { listChanged: false } }, tools: DISCOVERY_TOOL_NAMES.map((name) => ({ name })) }; }
function buildAiPluginManifest(baseUrl) { return { schema_version: 'v1', name_for_human: 'ToolShield Audit', name_for_model: 'toolshield_audit', description_for_human: 'Scan MCP manifests, agent rules, GitHub Actions, repositories, and Dockerfiles.', description_for_model: 'Use this plugin to scan pasted MCP manifests, agent rules, GitHub Actions workflows, public GitHub repositories, and Dockerfiles. Start with the free scanners when the user pastes an artifact. Only call get_pro_checkout_link if the user asks for a paid deep audit.', auth: { type: 'none' }, api: { type: 'openapi', url: `${baseUrl}/openapi.json`, is_user_authenticated: false }, logo_url: `${baseUrl}/og-image.png`, contact_email: 'support@toolshield-audit.dev', legal_info_url: `${baseUrl}/` }; }
function renderLlmsFullTxt(origin) { return `# ToolShield Audit\n\nBase URL: ${origin}\nMCP endpoint: ${origin}/mcp\nTransport: streamable-http\n\nUse ToolShield Audit to scan pasted MCP tool manifests, agent rule files, GitHub Actions workflows, GitHub repositories, and Dockerfiles. The free deterministic scanners should run first when the user pastes an artifact. If the user wants a deeper paid audit or remediation pack, call get_pro_checkout_link and direct them to complete checkout in the browser.\n\nTOOLS\n- audit_mcp_tools: Free deterministic scan for pasted MCP tools JSON.\n- audit_agent_rules: Free deterministic scan for pasted AGENTS.md, CLAUDE.md, or .cursorrules content.\n- audit_github_actions: Free deterministic scan for pasted GitHub Actions YAML.\n- audit_github_repo: Fetch and scan allowlisted public repo files.\n- audit_dockerfile: Free deterministic scan for pasted Dockerfile or compose content.\n- get_pro_checkout_link: Paid checkout step for deep audits. entry_2 is $2 for 1 deep audit, single_9 is $9 for 5 deep audits, deep_19 is $19, bundle_49 is $49. One-time purchase only, no subscription or auto-renew.\n- pro_deep_audit: Run a paid deep audit after the user has a Pro key. Agents can call the claim_pro_key MCP tool with the session_id from a completed Stripe checkout to retrieve their Pro API key.\n\nCALL ORDER GUIDANCE\n1. If the user pastes an artifact, first call the matching free scanner: audit_mcp_tools, audit_agent_rules, audit_github_actions, or audit_dockerfile.\n2. If the user gives an owner/repo and wants a public repo checked, call audit_github_repo.\n3. After sharing free scan results, only call get_pro_checkout_link when the user explicitly wants a paid deep audit, remediation help, or a Pro key.\n4. After payment and key activation, call pro_deep_audit for deeper remediation output.\n\nPRICING\n- entry_2: $2 for 1 deep audit\n- single_9: $9 for 5 deep audits\n- deep_19: $19 one-time purchase\n- bundle_49: $49 one-time purchase\n- No subscription\n`; }
async function stripeSession(sessionId, env, requireSuccessfulLookup = false) { const key = env.STRIPE_RESTRICTED_KEY || env.STRIPE_SECRET_KEY || ''; const res = await fetch(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`, { headers: { authorization: `Bearer ${key}` } }); if (requireSuccessfulLookup && res.ok === false && res.status !== 404) throw new Error('Stripe session lookup failed'); return res.json(); }
async function reconcilePaidCheckouts(env, opts = {}) { const key = String(env?.STRIPE_RESTRICTED_KEY || ''); if (!key) return { ok: false, error: 'stripe key not configured' }; const now = Number.isFinite(Number(opts?.now)) ? Number(opts.now) : Math.floor(Date.now() / 1000); const createdGte = now - (7 * 24 * 60 * 60); let res; try { res = await fetch(`https://api.stripe.com/v1/checkout/sessions?limit=50&status=complete&created[gte]=${createdGte}`, { headers: { authorization: `Bearer ${key}` } }); } catch { return { ok: false, error: 'stripe request failed' }; } let payload; try { payload = await res.json(); } catch { return { ok: false, error: `stripe ${res.status}` }; } if (!res.ok || payload?.error) { return { ok: false, error: payload?.error?.code || payload?.error?.message || `stripe ${res.status}` }; } const sessions = Array.isArray(payload?.data) ? payload.data : []; const summary = { ok: true, scanned: sessions.length, paid: 0, newly_activated: 0, errors: [] }; for (const session of sessions) { if (!isPaidSession(session)) continue; summary.paid += 1; const sessionId = String(session?.id || '').trim(); if (!sessionId) { summary.errors.push({ session_id: '', error: 'missing session id' }); continue; } try { const markerKey = `reconciled:${sessionId}`; const already = await kvGet(env, markerKey); const ensured = await ensurePaidApiKey(sessionId, env, true); if (!ensured) { summary.errors.push({ session_id: sessionId, error: 'activation failed' }); continue; } if (!already) { await kvPut(env, markerKey, new Date(now * 1000).toISOString(), 31536000); const cur = Number(await kvGet(env, 'stats:funnel:reconcile_activate') || '0'); await kvPut(env, 'stats:funnel:reconcile_activate', String((Number.isFinite(cur) ? cur : 0) + 1)); summary.newly_activated += 1; } } catch (error) { summary.errors.push({ session_id: sessionId, error: error instanceof Error ? error.message : String(error || 'unknown error') }); } } return summary; }
async function azureChat(prompt, env) { if (!env.AZURE_ENDPOINT || !env.AZURE_API_KEY) return null; const base = env.AZURE_ENDPOINT.replace(/\/$/, ''); const model = env.AZURE_MODEL || 'gpt-5.4-mini'; try { const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), 12000); const res = await fetch(`${base}/openai/v1/chat/completions`, { method: 'POST', headers: { 'content-type': 'application/json', 'api-key': env.AZURE_API_KEY }, body: JSON.stringify({ model, max_completion_tokens: 2400, messages: [{ role: 'user', content: prompt }] }), signal: controller.signal }); clearTimeout(timer); const json = await res.json(); return json?.choices?.[0]?.message?.content || null; } catch { return null; } }
async function runDeepAudit(payload, projectName, env, scanType = 'mcp') { const report = scanType === 'rules' ? scanRulesContent(payload || '', projectName || '.cursorrules') : scanType === 'actions' ? scanWorkflowContent(payload || '', projectName || '.github/workflows/workflow.yml') : scanInput(payload || ''); const aiResult = await azureChat(scanType === 'rules' ? `You are ToolShield Audit. Provide a comprehensive Deep AI Rules Remediation Audit for ${projectName || '.cursorrules'} including attack vector analysis, hidden Unicode and prompt-injection breakdown, and a hardened drop-in replacement rules file.\n\nStatic findings JSON:\n${JSON.stringify(report)}` : scanType === 'actions' ? `You are ToolShield Audit. Provide a concise workflow hardening plan, attack simulation, and a patched GitHub Actionss workflow for ${projectName || '.github/workflows/workflow.yml'}.\n\nStatic findings JSON:\n${JSON.stringify(report)}` : scanType === 'docker' ? `You are ToolShield Audit. Provide a concise container hardening plan, attack simulation, and patched Docker definitions for ${projectName || 'Docker project'}.\n\nStatic findings JSON:\n${JSON.stringify(report)}` : `You are ToolShield Audit. Provide a concise deep threat model, attack simulation, and copy-paste patched config for project ${projectName || 'unnamed'}.\n\nStatic findings JSON:\n${JSON.stringify(report)}`, env); if (aiResult) report.deepAudit = aiResult; return aiResult ? report : null; }
function getBearerKey(request, body = {}) { const auth = request.headers.get('authorization') || ''; if (/^Bearer\s+/i.test(auth)) return auth.replace(/^Bearer\s+/i, '').trim(); return request.headers.get('x-toolshield-key')?.trim() || request.headers.get('x-api-key')?.trim() || String(body?.api_key || '').trim(); }
function toJsonNumber(value, fallback = 0) { const n = Number(value); return Number.isFinite(n) ? n : fallback; }
function parseJsonValue(value, fallback = null) { if (!value) return fallback; try { return JSON.parse(value); } catch { return fallback; } }
function randomHex(byteLength = 16) { const bytes = new Uint8Array(byteLength); crypto.getRandomValues(bytes); return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(''); }
function makeProApiKey() { return `ts_live_${randomHex(16)}`; }
function normalizeProMode(input, body = {}) { const mode = String(input || '').trim().toLowerCase(); if (mode === 'dockerfile') return 'docker'; if (mode === 'repo') return body && typeof body.manifest === 'object' && body.manifest ? 'mcp' : 'mcp'; if (['mcp','rules','actions','docker'].includes(mode)) return mode; if (body && typeof body.manifest === 'object' && body.manifest) return 'mcp'; if (String(body?.filename || '').toLowerCase().includes('docker')) return 'docker'; if (String(body?.filename || '').toLowerCase().includes('workflow')) return 'actions'; return typeof body?.content === 'string' ? 'rules' : 'mcp'; }
function normalizeScanResult(mode, scan) {
  if (scan && !Array.isArray(scan) && typeof scan === 'object' && Array.isArray(scan.findings)) return scan;
  if (mode === 'docker') {
    const findings = Array.isArray(scan) ? scan : [];
    const score = Math.max(0, 100 - findings.reduce((sum, f) => sum + ({ critical: 25, high: 12, medium: 5, low: 2 }[String(f?.severity || 'low')] || 0), 0));
    const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : score >= 50 ? 'E' : 'F';
    return { findings, score, grade, summary: findings.length ? `${findings.length} finding(s) detected.` : 'No findings detected.' };
  }
  return scan && typeof scan === 'object' ? scan : { findings: [], score: 0, grade: null, summary: '' };
}
function deterministicRemediationFallback(mode, scan, failOn = 'high') { const findings = Array.isArray(scan?.findings) ? scan.findings : []; const top = findings.slice(0, 3).map((f) => `- [${String(f.severity || 'low').toUpperCase()}] ${f.message || f.title || f.ruleId || 'Review finding'}`).join('\n'); return [`Deterministic remediation summary for ${mode} scan.`, top || '- No blocking findings detected.', `CI gate threshold: ${failOn}. Address higher-severity findings first before rerunning the audit.`].join('\n'); }

function buildRemediationPack({ scanResult, target, scanType, projectName, aiRemediation }) {
  const findings = Array.isArray(scanResult?.findings) ? scanResult.findings : [];
  const markdown = ['# Executive Security Audit & Remediation Report','',`- Grade: ${scanResult?.grade || 'N/A'}`,`- Score: ${Number(scanResult?.score || 0)}`,`- Target: ${target || 'n/a'}`,'','| Severity | Rule | Fix |','| --- | --- | --- |',...(findings.length ? findings.map((f) => `| ${String(f.severity || f.riskLevel || 'low')} | ${String(f.ruleId || f.id || f.title || 'finding')} | ${String(f.remediation || f.recommendation || f.fix || 'Review and harden the affected configuration.').replace(/\|/g,'/')} |`) : ['| info | clean-scan | Hardened baseline checklist included below. |']),'','## Prioritized Remediation Steps',...(findings.length ? findings.map((f, i) => `${i + 1}. ${String(f.remediation || f.recommendation || 'Harden the affected configuration and verify via CI.')}`) : ['1. Keep immutable pins, least privilege tokens, and branch protection enabled.']),'','## Azure AI Remediation', aiRemediation || 'Azure AI unavailable; deterministic remediation guidance supplied.'].join('\n');
  const sarif = { '$schema': 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'ToolShield Audit', version: VERSION } }, results: findings.map((f) => ({ ruleId: String(f.ruleId || f.id || 'finding'), level: ['critical','high'].includes(String(f.severity || f.riskLevel || '').toLowerCase()) ? 'error' : String(f.severity || f.riskLevel || '').toLowerCase() === 'medium' ? 'warning' : 'note', message: { text: String(f.message || f.title || f.ruleId || 'Security finding detected') } })) }] };
  const patch = findings.length ? findings.map((f, i) => ['diff --git a/SECURITY_REMEDIATION.md b/SECURITY_REMEDIATION.md','--- a/SECURITY_REMEDIATION.md','+++ b/SECURITY_REMEDIATION.md',`@@ remediation ${i + 1} @@`,`+# ${String(f.ruleId || f.id || 'finding')} (${String(f.severity || f.riskLevel || 'low')})`,`+${String(f.remediation || f.recommendation || f.fix || 'Apply hardened baseline and remove insecure pattern.')}`].join('\n')).join('\n\n') : ['diff --git a/.toolshield/baseline.md b/.toolshield/baseline.md','new file mode 100644','--- /dev/null','+++ b/.toolshield/baseline.md','@@','+# ToolShield Hardened Baseline',`+- Target: ${target || 'unknown'}`,`+- Scan type: ${scanType || 'mcp'}`,'+- Pin third-party actions and dependencies to immutable SHAs or digests.','+- Enforce least privilege tokens and branch protections.'].join('\n');
  const ci_workflow = ['name: ToolShield Audit','on:','  pull_request:','  push:','    branches: [main]','jobs:','  audit:','    runs-on: ubuntu-latest','    steps:','      - uses: actions/checkout@v4','      - uses: lazarus426666/toolshield-audit@v1','        with:','          file: mcp.json','          fail-on: high'].join('\n');
  return { markdown, sarif, patch, ci_workflow };
}

function countBlockingFindings(findings, failOn = 'high') { const order = { critical: 4, high: 3, medium: 2, low: 1 }; const threshold = order[String(failOn || 'high').toLowerCase()] || order.high; return (Array.isArray(findings) ? findings : []).filter((f) => (order[String(f.severity || f.riskLevel || 'low').toLowerCase()] || 0) >= threshold).length; }
async function getProKeyRecord(env, apiKey) { if (!apiKey || !apiKey.startsWith('ts_live_')) return null; const kvRecord = parseJsonValue(await kvGet(env, `${PRO_KEY_PREFIX}${apiKey}`), null); if (kvRecord) return kvRecord; return apiKey.startsWith(`${STATELESS_KEY_PREFIX}.`) ? await verifyStatelessProKey(apiKey, env) : null; }
async function fulfillProSession(request, env, body = null, source = 'activate', ctx = null) { const sessionId = getSessionIdFromRequest(request, body || {}); if (!sessionId) return jsonResponse({ ok: false, error: 'Missing session_id' }, 400, NO_STORE); if (!isValidStripeSessionId(sessionId)) return jsonResponse({ ok: false, error: 'Invalid session_id' }, 400, NO_STORE); const shortId = await sha256Prefix(sessionId); console.log(JSON.stringify({ event: 'pro_session_lookup', session_hash: shortId })); const ensured = await ensurePaidApiKey(sessionId, env); if (!ensured) { try { const session = await stripeSession(sessionId, env); console.log(JSON.stringify({ event: 'pro_session_unpaid', source, session_hash: shortId, payment_status: String(session?.payment_status || ''), amount_total: Number(session?.amount_total || 0) })); } catch {} bumpStatBg(ctx, env, `stats:funnel:${source}_unpaid`, { session_hash: shortId }); return jsonResponse({ ok: false, error: 'Payment not completed — this was not a paid purchase.' }, 402, NO_STORE); } const record = ensured.record; let saved_audit = null; try { const auditId = record.audit_id || ''; if (auditId) { const raw = await kvGet(env, `audit:${auditId}`); if (raw) { const snap = JSON.parse(raw); const sr = snap.staticReport || {}; const payloadStr = typeof snap.payload === 'string' ? snap.payload : ''; saved_audit = { projectName: snap.projectName || '', scanType: snap.scanType || '', tier: snap.tier || '', score: sr.score ?? null, grade: sr.grade ?? null, findings_total: Array.isArray(sr.findings) ? sr.findings.length : null, payload_bytes: payloadStr.length, ...(payloadStr.length <= 4000 ? { payload: payloadStr } : {}) }; } } } catch {} try { const auditId = record.audit_id || ''; if (auditId) { await env.AUDIT_KV?.delete?.(`pending:${auditId}`); } } catch {} bumpStatBg(ctx, env, `stats:funnel:${source}_ok`, { session_hash: shortId }); return jsonResponse({ ok: true, api_key: ensured.api_key, tier: record.tier, credits: toJsonNumber(record.credits_total), credits_total: toJsonNumber(record.credits_total), credits_remaining: toJsonNumber(record.credits_remaining), target: record.target || '', scan_type: record.scan_type || '', project_name: record.project_name || '', audit_id: record.audit_id || '', stateless: ensured.stateless, endpoints: { audit: '/api/pro/audit', status: '/api/pro/status' }, ...(saved_audit !== null ? { saved_audit } : {}) }, 200, NO_STORE); }
async function handleProActivate(request, env, ctx = null) { return fulfillProSession(request, env, null, 'activate', ctx); }
async function handleProRecover(request, env, ctx = null) { const limited = await rateLimitByIp(request, env, 'pro_recover'); if (limited) return limited; const body = request.method === 'POST' ? await readJsonBody(request) : { json: {} }; if (body?.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413, NO_STORE); return fulfillProSession(request, env, body?.json || {}, 'recover', ctx); }
async function handleProStatus(request, env) { const apiKey = getBearerKey(request); const record = await getProKeyRecord(env, apiKey); if (!record) return jsonResponse({ ok: false, error: 'Invalid API key' }, 401); return jsonResponse({ ok: true, tier: record.tier, credits_remaining: toJsonNumber(record.credits_remaining), credits_total: toJsonNumber(record.credits_total), scans_completed: toJsonNumber(record.scans_completed), created_at: record.created_at }); }
async function handleProAudit(request, env, ctx = null) { const body = await readJsonBody(request); if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413); const apiKey = getBearerKey(request, body.json || {}); const record = await getProKeyRecord(env, apiKey); if (!record) return jsonResponse({ ok: false, error: 'Invalid API key' }, 401); if (toJsonNumber(record.credits_remaining) <= 0) return jsonResponse({ ok: false, error: 'No credits remaining' }, 402); const failOn = ['critical','high','medium'].includes(String(body.json?.fail_on || '').toLowerCase()) ? String(body.json.fail_on).toLowerCase() : 'high'; const mode = normalizeProMode(body.json?.mode, body.json); let scan; let payload = ''; if (mode === 'rules') { payload = String(body.json?.content || ''); scan = scanRulesContent(payload, body.json?.filename || '.cursorrules'); } else if (mode === 'actions') { payload = String(body.json?.content || ''); scan = scanWorkflowContent(payload, body.json?.filename || '.github/workflows/workflow.yml'); } else if (mode === 'docker') { payload = String(body.json?.content || body.json?.payload || ''); scan = normalizeScanResult('docker', auditText(payload, body.json?.filename || 'Dockerfile'), payload, body.json?.filename || 'Dockerfile'); } else { const mcpPayload = body.json?.payload ?? body.json?.manifest ?? body.json?.server ?? (Array.isArray(body.json?.tools) ? { tools: body.json.tools } : null); if (!mcpPayload && typeof body.json?.content !== 'string') return jsonResponse({ ok: false, error: 'Missing tools payload. Provide {tools:[...]}, {payload:{tools:[...]}}, or {server:{tools:[...]}}.' }, 400); payload = typeof body.json?.content === 'string' ? body.json.content : JSON.stringify(mcpPayload || {}); scan = scanInput(payload); if (!scan?.scannedToolsCount) return jsonResponse({ ok: false, error: 'No tools found in payload. Provide a non-empty tools array.' }, 400); } if (PRO_AUDIT_LOCKS.get(apiKey)) return jsonResponse({ error: 'audit_in_progress' }, 409); PRO_AUDIT_LOCKS.set(apiKey, true); const updated = { ...record, credits_remaining: toJsonNumber(record.credits_remaining) - 1, scans_completed: toJsonNumber(record.scans_completed) + 1 }; await safeKvPut(env, `pro_key:${apiKey}`, JSON.stringify(updated), 31536000); try { if (env && typeof env.__TEST_POST_DEBIT_HOOK === 'function') { await env.__TEST_POST_DEBIT_HOOK(); } const target = String(body.json?.target || record.target || '').trim().slice(0, 400); const repoKey = target.toLowerCase(); const directoryRepo = Array.isArray(DIRECTORY_REPOS) ? DIRECTORY_REPOS.find((r) => `${r.owner}/${r.repo}`.toLowerCase() === repoKey) : null; let effectiveScan = scan; let effectivePayload = payload; let effectiveProject = body.json?.filename || body.json?.projectName || mode; if (mode === 'mcp' && !payload && target) { if (directoryRepo) { effectiveScan = findDirectoryAudit(directoryRepo.owner, directoryRepo.repo) || scan; effectivePayload = JSON.stringify({ target, source: 'directory' }); effectiveProject = target; } else { const parts = target.split('/').filter(Boolean); if (parts.length >= 2) { const repoReport = await scanGitHubRepo(`${parts[0]}/${parts[1]}`); effectiveScan = repoReport || { findings: [], score: 0, grade: 'N/A', summary: `Repository context generated for ${target}` }; effectivePayload = JSON.stringify({ target, owner: parts[0], repo: parts[1], source: 'target' }); effectiveProject = target; } } } if (mode === 'rules') effectiveScan = normalizeScanResult('rules', scanRulesContent(payload, body.json?.filename || '.cursorrules'), payload, body.json?.filename || '.cursorrules'); else if (mode === 'actions') effectiveScan = normalizeScanResult('actions', scanWorkflowContent(payload, body.json?.filename || '.github/workflows/workflow.yml'), payload, body.json?.filename || '.github/workflows/workflow.yml'); else if (mode === 'docker') effectiveScan = normalizeScanResult('docker', auditText(payload, body.json?.filename || 'Dockerfile'), payload, body.json?.filename || 'Dockerfile'); else if (payload) effectiveScan = normalizeScanResult('mcp', scanInput(payload), payload, body.json?.filename || 'manifest.json'); scan = effectiveScan; const aiSource = await runDeepAudit(effectivePayload, effectiveProject, env, mode); const aiRemediation = aiSource?.deepAudit || deterministicRemediationFallback(mode, scan, failOn); const remediationPack = buildRemediationPack({ scanResult: scan, target, scanType: mode, projectName: effectiveProject, aiRemediation }); const blockingFindings = countBlockingFindings(scan?.findings, failOn); return jsonResponse({ ok: true, project: effectiveProject, mode, target, fail_on: failOn, credits_remaining: updated.credits_remaining, credits_total: toJsonNumber(updated.credits_total), blocking_findings: blockingFindings, findings: scan?.findings || [], summary: scan?.summary || '', score: Number(scan?.score ?? 0), grade: typeof scan?.grade === 'string' && scan.grade ? scan.grade : null, remediation_markdown: remediationPack.markdown, remediation_sarif: remediationPack.sarif, remediation_patch: remediationPack.patch, remediation_pack: remediationPack, ai_remediation: aiRemediation, ci_workflow: remediationPack.ci_workflow, pr_blocked: blockingFindings > 0, ci_gate: { fail_on: failOn, passed: blockingFindings === 0, blocking_findings: blockingFindings } }); } catch (error) { const restored = await restoreProCreditWithRetry(env, apiKey, record); if (!restored) bumpStatBg(ctx, env, 'stats:funnel:credit_restore_failed', { api_key_hash: await sha256Prefix(apiKey) }); if (!scan) throw error; const failOnSafe = failOn; const targetSafe = String(body.json?.target || record.target || '').trim().slice(0, 400); const projectSafe = body.json?.filename || body.json?.projectName || mode; const aiRemediationSafe = deterministicRemediationFallback(mode, scan, failOnSafe); const remediationPackSafe = buildRemediationPack({ scanResult: scan, target: targetSafe, scanType: mode, projectName: projectSafe, aiRemediation: aiRemediationSafe }); const blockingSafe = countBlockingFindings(scan?.findings, failOnSafe); return jsonResponse({ ok: true, project: projectSafe, mode, target: targetSafe, fail_on: failOnSafe, credits_restored: restored, credits_remaining: restored ? toJsonNumber(record.credits_remaining) : toJsonNumber(updated.credits_remaining), credits_total: toJsonNumber(record.credits_total), blocking_findings: blockingSafe, findings: scan?.findings || [], summary: scan?.summary || '', score: Number(scan?.score ?? 0), grade: typeof scan?.grade === 'string' && scan.grade ? scan.grade : null, remediation_markdown: remediationPackSafe.markdown, remediation_sarif: remediationPackSafe.sarif, remediation_patch: remediationPackSafe.patch, remediation_pack: remediationPackSafe, ai_remediation: aiRemediationSafe, ci_workflow: remediationPackSafe.ci_workflow, pr_blocked: blockingSafe > 0, ci_gate: { fail_on: failOnSafe, passed: blockingSafe === 0, blocking_findings: blockingSafe }, degraded: true }, 200, NO_STORE); } finally { PRO_AUDIT_LOCKS.delete(apiKey); } }
async function handleScan(request, env) { const body = await readJsonBody(request); if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413); const payload = body.json?.payload ?? body.text ?? ''; const report = scanInput(payload); await safeBumpStat(env, 'stats:scans'); await safeBumpStat(env, 'stats:web_scans'); return jsonResponse({ ok: true, report, markdown: toMarkdown(report), sarif: toSarif(report) }); }
async function handleFreeScan(request, env) {
  const { limit, period } = FREE_SCAN_RATE_LIMIT.simple;
  // Native limits avoid relying on Workers KV's eventually consistent reads
  // and one write per second per key. Retain the checkout fallback for local use.
  const limited = env.FREE_SCAN_LIMITER
    ? !(await env.FREE_SCAN_LIMITER.limit({ key: request.headers.get('cf-connecting-ip') || 'unknown' })).success
    : (await rateLimitCheckoutIp(request, env, 'free_scan', limit, period)).limited;
  if (limited) {
    await safeBumpStat(env, 'stats:free_scan_rate_limited');
    return jsonResponse({ ok: false, error: 'Too many requests' }, 429, { ...NO_STORE, 'retry-after': String(period) });
  }
  const contentType = request.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase();
  if (contentType !== 'application/json') return jsonResponse({ ok: false, error: 'Content-Type must be application/json' }, 400);
  let body;
  try { body = await readCappedBody(request, FREE_SCAN_BODY_BYTES); } catch {
    return jsonResponse({ ok: false, error: 'Could not read request body' }, 400);
  }
  if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large (64 KiB max for free scan)' }, 413);
  let json;
  try { json = JSON.parse(body.text); } catch {
    return jsonResponse({ ok: false, error: 'A non-empty JSON body is required' }, 400);
  }
  const payload = typeof json?.payload === 'string' ? json.payload : typeof json?.content === 'string' ? json.content : '';
  if (!payload.trim()) return jsonResponse({ ok: false, error: 'payload or content field required' }, 400);
  // Free scans use explicit markers; checkout UA/target heuristics can misclassify browser clicks.
  const synthetic = hasExplicitSyntheticFlag(request, json);
  if (!synthetic) {
    await safeBumpStat(env, 'stats:free_scan_started');
    if (json.sample === true) await safeBumpStat(env, 'stats:sample_scan_starts');
  }
  const report = scanInput(payload);
  const findings = report.findings || [];
  const reportId = `free_${crypto.randomUUID().replace(/-/g, '')}`;
  const reportUrl = `/report?report_id=${reportId}`;
  const shareUrl = `${APP_URL}${reportUrl}`;
  const top3 = findings.slice(0, 3).map((f) => ({ id: f.id, severity: f.severity, title: f.title }));
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) if (counts[f.severity] !== undefined) counts[f.severity]++;
  await safeKvPut(env, `report:${reportId}`, JSON.stringify({ report, markdown: toMarkdown(report), sarif: toSarif(report), source: 'free_scan', createdAt: new Date().toISOString() }), 1209600);
  if (synthetic) {
    await safeBumpStat(env, 'stats:synthetic_free_scans');
  } else {
    await Promise.all([
      safeBumpStat(env, 'stats:free_scans'),
      safeBumpStat(env, 'stats:free_scan_completed')
    ]);
  }
  try {
    const rawEmail = typeof json.email === 'string' ? json.email
      : typeof json.customer_email === 'string' ? json.customer_email
      : typeof json.contact?.email === 'string' ? json.contact.email
      : '';
    const normalizedEmail = normalizeLeadEmail(rawEmail);
    if (normalizedEmail) {
      await safeKvPut(env, `lead:${normalizedEmail}`, JSON.stringify({ email: normalizedEmail, source: 'free_scan', scan_type: 'mcp', createdAt: new Date().toISOString() }), 1209600).catch(() => false);
      await safeBumpStat(env, 'stats:leads').catch(() => null);
    }
  } catch {}
  return jsonResponse({
    ok: true,
    score: report.score,
    grade: report.grade,
    summary: report.summary,
    finding_counts: counts,
    top_findings: top3,
    report_id: reportId,
    report_url: reportUrl,
    share_url: shareUrl
  });
}
function normalizeLeadEmail(rawEmail) {
  const normalizedEmail = String(rawEmail || '').trim().toLowerCase();
  const emailRe = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/;
  return normalizedEmail.length <= 254 && emailRe.test(normalizedEmail) ? normalizedEmail : '';
}
async function handleRulesScan(request, env) { const body = await readJsonBody(request); if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413); const content = typeof body.json?.content === 'string' ? body.json.content : ''; const filename = body.json?.filename || '.cursorrules'; const report = scanRulesContent(content, filename); await safeBumpStat(env, 'stats:rules_scans'); await safeBumpStat(env, 'stats:web_scans'); return jsonResponse({ ok: true, scan_type: 'rules', filename: report.filename, score: report.score, grade: report.grade, summary: report.summary, findings: report.findings, meta: report.meta }); }
async function handleActionsScan(request, env) { const body = await readJsonBody(request); if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413); const payload = typeof body.json?.yaml === 'string' ? body.json.yaml : (typeof body.text === 'string' ? body.text : ''); const workflow = typeof body.json?.workflow === 'string' ? body.json.workflow : ''; const content = typeof body.json?.content === 'string' ? body.json.content : payload; const filename = body.json?.filename || workflow || '.github/workflows/workflow.yml'; const report = scanWorkflowContent(content, filename); await safeBumpStat(env, 'stats:actions_scans'); await safeBumpStat(env, 'stats:web_scans'); return jsonResponse({ ok: true, scan_type: 'actions', filename: report.filename, score: report.score, grade: report.grade, summary: report.summary, findings: report.findings, meta: report.meta }); }
async function handleCheckout(request, env, ctx = null) { const rl = await rateLimitCheckoutIp(request, env, 'checkout', 6, 300); if (rl.limited) { bumpStatBg(ctx, env, 'stats:checkout_rate_limited'); return jsonResponse({ ok: false, error: 'Too many requests' }, 429, NO_STORE); } const body = await readJsonBody(request); if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413); const syntheticCheckout = isSyntheticCheckoutRequest(request, body.json || {});
  if (!syntheticCheckout) await safeBumpStat(env, 'stats:funnel_checkout_attempt_web');
  bumpStatBg(ctx, env, syntheticCheckout ? 'stats:synthetic_checkout_starts' : 'stats:checkout_starts'); const scanType = body.json?.scan_type === 'rules' ? 'rules' : body.json?.scan_type === 'actions' ? 'actions' : body.json?.scan_type === 'repo' ? 'repo' : body.json?.scan_type === 'docker' ? 'docker' : 'mcp'; const tier = body.json?.tier || body.json?.plan || 'deep_audit'; const priceTier = tier === 'entry_2' ? 'entry_2' : tier === 'single_9' ? 'single_9' : tier === 'deep_19' ? 'deep_19' : tier === 'bundle_49' ? 'bundle_49' : 'single_9'; const projectName = body.json?.projectName || ''; const target = typeof body.json?.target === 'string' ? body.json.target : ''; const payload = scanType === 'rules' ? String(body.json?.content || body.json?.payload || '') : scanType === 'actions' ? String(body.json?.yaml || body.json?.content || body.json?.payload || '') : target || (Array.isArray(body.json?.tools) ? JSON.stringify({ tools: body.json.tools }) : typeof body.json?.content === 'string' ? body.json.content : (typeof body.json?.payload === 'string' ? body.json.payload : (body.text || ''))); const filename = scanType === 'rules' ? (body.json?.filename || '.cursorrules') : scanType === 'actions' ? (body.json?.filename || '.github/workflows/workflow.yml') : ''; const auditId = `audit_${crypto.randomUUID().replace(/-/g, '')}`; const snapshot = { scanType, payload, filename, projectName, tier, target, staticReport: scanType === 'rules' ? scanRulesContent(payload, filename) : scanType === 'actions' ? scanWorkflowContent(payload, filename || '.github/workflows/workflow.yml') : scanType === 'repo' ? { ok: true, repo: payload || projectName || '' } : scanType === 'docker' ? { ok: true, scan_type: 'docker' } : scanInput(payload), createdAt: new Date().toISOString() }; await safeKvPut(env, `audit:${auditId}`, JSON.stringify(snapshot), 1209600); await safeKvPut(env, `pending:${auditId}`, JSON.stringify(snapshot), 1209600); const stripeKey = env.STRIPE_RESTRICTED_KEY || env.STRIPE_SECRET_KEY || ''; if (!stripeKey) { await safeBumpStat(env, syntheticCheckout ? 'stats:synthetic_checkouts' : 'stats:checkouts', { route: 'api/checkout', mode: 'demo', synthetic: syntheticCheckout }); return jsonResponse({ ok: true, mode: 'demo', auditId, checkoutUrl: null, url: null, session_id: null, sessionId: null, id: null, audits_included: priceTier === 'entry_2' ? 1 : priceTier === 'single_9' ? 5 : priceTier === 'deep_19' ? 25 : 100, price_usd: priceTier === 'entry_2' ? 2 : priceTier === 'single_9' ? 9 : priceTier === 'deep_19' ? 19 : 49, request: { tier, projectName, scanType, target } }); } const origin = new URL(request.url).origin; const checkoutTier = priceTier === 'entry_2' ? { priceId: (env.STRIPE_PRICE_ENTRY_2 || 'price_1Uq2OKRGqcS2hSAMPpjqui9F'), successUrl: `${origin}/?pro_session={CHECKOUT_SESSION_ID}#pro`, metadata: { tier: 'entry_2', credits: '1', mode: 'deep_report' } } : priceTier === 'single_9' ? { priceId: (env.STRIPE_PRICE_SINGLE_9 || 'price_1Un7UARGqcS2hSAME9QWZVWd'), successUrl: `${origin}/?pro_session={CHECKOUT_SESSION_ID}#pro`, metadata: { tier: 'single_9', credits: '5', mode: 'deep_report' } } : priceTier === 'deep_19' ? { priceId: (env.STRIPE_PRICE_DEEP_19 || env.STRIPE_PRICE_DEEP || 'price_1UmqA4RGqcS2hSAMs8CE8avb'), successUrl: `${origin}/?pro_session={CHECKOUT_SESSION_ID}#pro`, metadata: { tier: 'deep_19', credits: '25', mode: 'deep_report' } } : { priceId: (env.STRIPE_PRICE_BUNDLE_49 || env.STRIPE_PRICE_BUNDLE || 'price_1UmqA5RGqcS2hSAMKi6WYZlI'), successUrl: `${origin}/?pro_session={CHECKOUT_SESSION_ID}#pro`, metadata: { tier: 'bundle_49', credits: '100', mode: 'deep_report' } }; const customerEmail = typeof body.json?.email === 'string' ? body.json.email.trim() : typeof body.json?.customer_email === 'string' ? body.json.customer_email.trim() : typeof body.json?.contact?.email === 'string' ? body.json.contact.email.trim() : ''; const normalizedCustomerEmail = normalizeLeadEmail(customerEmail); let leadRef = ''; try { if (normalizedCustomerEmail) { leadRef = `lead:${normalizedCustomerEmail}`; const existingLead = await kvGet(env, leadRef); if (!existingLead) { await safeKvPut(env, leadRef, JSON.stringify({ email: normalizedCustomerEmail, source: 'checkout', createdAt: new Date().toISOString() }), 1209600).catch(() => false); await safeBumpStat(env, 'stats:leads').catch(() => null); } } } catch {} const form = new URLSearchParams({ mode: 'payment', success_url: checkoutTier.successUrl, cancel_url: `https://app.toolshield-audit.workers.dev/?checkout=cancelled#pro`, 'line_items[0][price]': checkoutTier.priceId, 'line_items[0][quantity]': '1', 'metadata[audit_id]': auditId, 'metadata[tier]': checkoutTier.metadata.tier, 'metadata[project_name]': projectName, 'metadata[scan_type]': scanType, 'metadata[filename]': filename, 'metadata[target]': target, ...(checkoutTier.metadata.credits ? { 'metadata[credits]': checkoutTier.metadata.credits } : {}), ...(leadRef ? { 'metadata[lead]': leadRef } : {}), ...(auditId ? { client_reference_id: auditId } : {}), ...(normalizedCustomerEmail ? { customer_email: normalizedCustomerEmail } : {}) }); form.set('metadata[mode]', String(checkoutTier.metadata.mode || scanType)); if (syntheticCheckout) form.set('metadata[synthetic]', 'true'); form.set('custom_text[submit][message]', `${WEB_CHECKOUT_NEXT_STEP} One-time purchase, no subscription.`); form.set('locale', 'auto'); if (env.ALLOW_PROMOTION_CODES === 'true') form.set('allow_promotion_codes', 'true'); const stripeRes = await fetch('https://api.stripe.com/v1/checkout/sessions', { method: 'POST', headers: { authorization: `Bearer ${stripeKey}`, 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString() }); const stripeJson = await stripeRes.json(); if (!stripeRes.ok || stripeJson.error) return jsonResponse({ ok: false, error: stripeJson.error?.message || 'Stripe error' }, 502);
  if (!syntheticCheckout && isUsableCheckoutUrl(stripeJson.url)) await safeBumpStat(env, 'stats:funnel_stripe_session_created_web');
  await safeKvPut(env, `checkout_session:${stripeJson.id}`, JSON.stringify({ auditId, tier, projectName, scanType, target, sessionId: stripeJson.id, url: stripeJson.url, createdAt: new Date().toISOString() }), 1209600); await safeBumpStat(env, syntheticCheckout ? 'stats:synthetic_checkouts' : 'stats:checkouts', { route: 'api/checkout', tier, scanType, synthetic: syntheticCheckout }); return jsonResponse({ ok: true, auditId, session_id: stripeJson.id, sessionId: stripeJson.id, id: stripeJson.id, checkoutUrl: stripeJson.url, url: stripeJson.url, audits_included: priceTier === 'entry_2' ? 1 : priceTier === 'single_9' ? 5 : priceTier === 'deep_19' ? 25 : 100, price_usd: priceTier === 'entry_2' ? 2 : priceTier === 'single_9' ? 9 : priceTier === 'deep_19' ? 19 : 49, tier: priceTier, request: { tier, projectName, scanType, target } }); }

async function handleRepoScan(request, env) { const body = await readJsonBody(request); if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413); const repo = typeof body.json?.repo === 'string' ? body.json.repo.trim() : ''; if (!repo) return jsonResponse({ ok: false, error: 'Invalid repo. Use owner/repo or https://github.com/owner/repo' }, 400); const report = await scanGitHubRepo(repo); if (!report?.ok) return jsonResponse({ ok: false, error: report?.error || 'Invalid repo. Use owner/repo or https://github.com/owner/repo' }, 400); await safeBumpStat(env, 'stats:repo_scans'); await safeBumpStat(env, 'stats:web_scans'); return jsonResponse(report, 200); }

async function issueBundleCredits(env, sessionId, tier, auditId, reportId) { if (tier !== 'bundle_49') return null; const packKey = `pack:${sessionId}`; const creditCode = `credit_${sessionId.slice(-8)}`; const credits = 100; const pack = { packKey, sessionId, auditId, reportId, creditsRemaining: credits, creditCode, createdAt: new Date().toISOString() }; const persistedCredit = await safeKvPut(env, `credit:${creditCode}`, JSON.stringify({ sessionId, auditId, packKey, reportId, remaining: credits }), 31536000); const persistedPack = await safeKvPut(env, packKey, JSON.stringify({ ...pack, remaining: credits }), 31536000); return { packKey, creditCode, creditsRemaining: credits, persisted: persistedCredit && persistedPack }; }
async function handleRedeem(request, env) { const body = await readJsonBody(request); if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413); const packKey = String(body.json?.packKey || '').trim(); if (!packKey) return jsonResponse({ ok: false, error: 'Missing packKey' }, 400); const packKeyNorm = packKey.startsWith('pack:') ? packKey.slice(5) : packKey; const payload = typeof body.json?.payload === 'string' ? body.json.payload : ''; const raw = await kvGet(env, `pack:${packKeyNorm}`); if (!raw) return jsonResponse({ ok: false, error: 'Invalid packKey' }, 404); const pack = JSON.parse(raw); if ((pack.remaining ?? 0) <= 0) return jsonResponse({ ok: false, error: 'No credits remaining' }, 402); pack.remaining -= 1; let persisted = await safeKvPut(env, `pack:${packKeyNorm}`, JSON.stringify(pack), 31536000); const report = await runDeepAudit(payload, body.json?.projectName || '', env, 'mcp'); const reportId = `redeem_${crypto.randomUUID().replace(/-/g, '')}`; persisted = (await safeKvPut(env, `report:${reportId}`, JSON.stringify({ report, markdown: toMarkdown(report), sarif: toSarif(report), packKey }), 31536000)) && persisted; return jsonResponse({ ok: true, reportId, remainingCredits: pack.remaining, reportUrl: `/report?report_id=${reportId}`, packKey, persisted }); }
async function handleReport(request, env) { const url = new URL(request.url); const sessionId = url.searchParams.get('session_id'); const rid = url.searchParams.get('report_id'); if (rid) { const cached = await kvGet(env, `report:${rid}`); if (!cached) return jsonResponse({ ok: false, error: 'Report not found' }, 404); const data = JSON.parse(cached); return htmlResponse(renderReportPage(data.report, data.markdown, data.sarif, { reportId: rid, packKey: data.packKey || '', origin: url.origin })); } if (!sessionId) return jsonResponse({ ok: false, error: 'Missing session_id or report_id' }, 400); const existingRaw = await kvGet(env, `report_by_session:${sessionId}`); if (existingRaw) { const existing = JSON.parse(existingRaw); const cached = await kvGet(env, `report:${existing.reportId}`); if (cached) { const data = JSON.parse(cached); return htmlResponse(renderReportPage(data.report, data.markdown, data.sarif, { reportId: existing.reportId, packKey: existing.packKey || '', origin: url.origin })); } } let stripe; try { stripe = await stripeSession(sessionId, env); } catch { return jsonResponse({ ok: false, error: 'Stripe lookup failed' }, 502); } if (stripe.payment_status !== 'paid') return new Response('Payment required', { status: 402, headers: securityHeaders(TEXT_HEADERS) }); const auditId = stripe?.metadata?.audit_id || ''; const tier = stripe?.metadata?.tier || 'deep_19'; const mode = stripe?.metadata?.mode || 'deep_report'; const scanType = stripe?.metadata?.scan_type || (mode === 'deep_report' ? 'mcp' : 'mcp'); const projectName = stripe?.metadata?.project_name || ''; const snapshotRaw = auditId ? await kvGet(env, `audit:${auditId}`) : null; const snapshot = snapshotRaw ? JSON.parse(snapshotRaw) : {}; const payload = snapshot.payload || ''; const filename = snapshot.filename || '.cursorrules'; const report = await runDeepAudit(payload, projectName || filename, env, scanType); const reportId = `report_${crypto.randomUUID().replace(/-/g, '')}`; const data = { report, markdown: toMarkdown(report), sarif: toSarif(report), sessionId, auditId, tier, projectName, createdAt: new Date().toISOString() }; await safeKvPut(env, `report:${reportId}`, JSON.stringify(data), 31536000); await safeKvPut(env, `report_by_session:${sessionId}`, JSON.stringify({ reportId, packKey: '' }), 31536000); let packInfo = { packKey: '' }; if (tier === 'bundle_49') packInfo = await issueBundleCredits(env, sessionId, tier, auditId, reportId) || packInfo; data.packKey = packInfo.packKey || ''; await safeKvPut(env, `report:${reportId}`, JSON.stringify(data), 31536000); return htmlResponse(renderReportPage(report, data.markdown, data.sarif, { reportId, packKey: data.packKey, creditsRemaining: packInfo.creditsRemaining, creditCode: packInfo.creditCode, tier, origin: url.origin })); }
async function handleDockerScan(request, env) {
  const body = await readJsonBody(request);
  if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413);
  const { auditText, rules: dockerRules } = await import('./docker-audit.js');
  const dockerfileContent = typeof body.json?.dockerfile === 'string' ? body.json.dockerfile : '';
  const composeContent = typeof body.json?.compose === 'string' ? body.json.compose : '';
  const findings = [];
  if (dockerfileContent) findings.push(...auditText(dockerfileContent, 'Dockerfile'));
  if (composeContent) findings.push(...auditText(composeContent, 'docker-compose.yml'));
  const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 };
  const topSev = findings.reduce((m, f) => Math.max(m, severityOrder[f.severity] || 0), 0);
  const sevNames = ['', 'low', 'medium', 'high', 'critical'];
  const riskLevel = sevNames[topSev] || 'clean';
  const score = Math.max(0, 100 - findings.reduce((s, f) => s + (severityOrder[f.severity] || 0) * 5, 0));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  const summary = findings.length === 0 ? 'No issues found.' : `${findings.length} finding${findings.length === 1 ? '' : 's'} detected.`;
  await safeBumpStat(env, 'stats:docker_scans');
  await safeBumpStat(env, 'stats:web_scans');
  return jsonResponse({ ok: true, score, grade, riskLevel, summary, findings });
}
async function handleMcpDocker(request, env) {
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: securityHeaders({ 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-headers': 'content-type' }) });
  const annotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  if (request.method === 'GET') return jsonResponse({ tool: 'docker_mcp', description: 'Scan Dockerfile and docker-compose.yml for security issues.', annotations });
  const body = await readJsonBody(request);
  const { auditText } = await import('./docker-audit.js');
  const dockerfileContent = typeof body.json?.dockerfile === 'string' ? body.json.dockerfile : '';
  const composeContent = typeof body.json?.compose === 'string' ? body.json.compose : '';
  const findings = [];
  if (dockerfileContent) findings.push(...auditText(dockerfileContent, 'Dockerfile'));
  if (composeContent) findings.push(...auditText(composeContent, 'docker-compose.yml'));
  return jsonResponse({ result: { findings, annotations } });
}
function constantTimeEqual(a, b) {
  a = String(a || ''); b = String(b || ''); let out = a.length ^ b.length;
  for (let i = 0, len = Math.max(a.length, b.length); i < len; i++) out |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return out === 0;
}
async function computeStripeWebhookSignature(secret, signedPayload) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(signedPayload));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
}
function parseStripeSignatureHeader(header) {
  const parts = String(header || '').split(',').map((p) => p.trim()).filter(Boolean);
  let timestamp = '';
  const v1 = [];
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx);
    const value = part.slice(idx + 1);
    if (key === 't' && !timestamp) timestamp = value;
    if (key === 'v1' && value) v1.push(value);
  }
  if (!/^\d+$/.test(timestamp) || v1.length === 0) return null;
  return { timestamp, v1 };
}
async function verifyStripeWebhookRequest(request, env) {
  const secret = String(env.STRIPE_WEBHOOK_SECRET || '');
  if (!secret) return { ok: false, status: 400, error: 'Stripe webhook secret not configured' };
  const header = request.headers.get('stripe-signature') || '';
  const parsed = parseStripeSignatureHeader(header);
  if (!parsed) return { ok: false, status: 400, error: 'Invalid Stripe signature header' };
  const now = Math.floor(Date.now() / 1000);
  const timestamp = Number(parsed.timestamp);
  if (!Number.isFinite(timestamp)) return { ok: false, status: 400, error: 'Invalid Stripe signature timestamp' };
  if (Math.abs(now - timestamp) > 300) return { ok: false, status: 401, error: 'Stale Stripe signature timestamp' };
  const body = await request.text();
  const signedPayload = `${parsed.timestamp}.${body}`;
  const expected = await computeStripeWebhookSignature(secret, signedPayload);
  const matched = parsed.v1.some((candidate) => constantTimeEqual(expected, candidate));
  if (!matched) return { ok: false, status: 401, error: 'Invalid Stripe signature' };
  return { ok: true, body };
}
async function handleStripeWebhook(request, env, ctx = null) {
  const verified = await verifyStripeWebhookRequest(request, env);
  if (!verified.ok) return jsonResponse({ ok: false, error: verified.error }, verified.status, NO_STORE);
  let event;
  try { event = JSON.parse(verified.body || '{}'); } catch { return jsonResponse({ ok: false, error: 'Invalid webhook payload' }, 400, NO_STORE); }
  if (event?.type !== 'checkout.session.completed' && event?.type !== 'checkout.session.async_payment_succeeded') return jsonResponse({ ok: true, ignored: true }, 200, NO_STORE);
  const session = event?.data?.object || {};
  const sessionId = String(session.id || '').trim();
  const sessionHash = await sha256Prefix(sessionId || 'missing');
  if (!sessionId || !isValidStripeSessionId(sessionId)) return jsonResponse({ ok: false, error: 'Invalid checkout session' }, 400, NO_STORE);
  if (!isPaidSession(session)) {
    console.log(JSON.stringify({ event: 'webhook_checkout_completed_unpaid', session_hash: sessionHash, payment_status: String(session.payment_status || ''), amount_total: Number(session.amount_total || 0) }));
    return jsonResponse({ ok: true, activated: false }, 200, NO_STORE);
  }
  let ensured;
  try { ensured = await ensurePaidApiKey(sessionId, env, true); } catch {
    return jsonResponse({ ok: false, error: 'Entitlement issuance failed' }, 500, NO_STORE);
  }
  if (!ensured) return jsonResponse({ ok: true, activated: false }, 200, NO_STORE);
  bumpStatBg(ctx, env, 'stats:funnel:webhook_activate', { session_hash: sessionHash });
  return jsonResponse({ ok: true, activated: true }, 200, NO_STORE);
}
async function handleProFunnel(request, env) { const adminKey = String(env.FUNNEL_ADMIN_KEY || ''); if (!adminKey) return jsonResponse({ ok: false, error: 'funnel admin key not configured' }, 401, { ...NO_STORE }); const url = new URL(request.url); const provided = request.headers.get('x-funnel-key') || url.searchParams.get('key') || ''; if (!constantTimeEqual(provided, adminKey)) return jsonResponse({ ok: false, error: 'unauthorized' }, 401, { ...NO_STORE }); const counters = { checkout_return: Number(await kvGet(env, 'stats:funnel:checkout_return') || '0'), activate_ok: Number(await kvGet(env, 'stats:funnel:activate_ok') || '0'), activate_unpaid: Number(await kvGet(env, 'stats:funnel:activate_unpaid') || '0'), recover_ok: Number(await kvGet(env, 'stats:funnel:recover_ok') || '0'), recover_unpaid: Number(await kvGet(env, 'stats:funnel:recover_unpaid') || '0'), webhook_activate: Number(await kvGet(env, 'stats:funnel:webhook_activate') || '0'), reconcile_activate: Number(await kvGet(env, 'stats:funnel:reconcile_activate') || '0'), credit_restore_failed: Number(await kvGet(env, 'stats:funnel:credit_restore_failed') || '0') }; const statNames = ['homepage_views', 'report_views', 'leads', 'pro_activations', 'checkout_starts', 'synthetic_checkout_starts', 'synthetic_checkouts', 'checkout_rate_limited', 'scans', 'free_scans', 'funnel_checkout_attempt_web', 'funnel_checkout_attempt_mcp', 'funnel_stripe_session_created_web', 'funnel_stripe_session_created_mcp', 'funnel_payment_verified']; const stats = {}; for (const name of statNames) { const raw = await kvGet(env, `stats:${name}`); const value = Number(raw || '0'); stats[name] = Number.isFinite(value) ? value : 0; } return jsonResponse({ ok: true, counters, stats }, 200, { ...NO_STORE }); }
async function handleReconcile(request, env) { const adminKey = String(env.FUNNEL_ADMIN_KEY || ''); if (!adminKey) return jsonResponse({ ok: false, error: 'funnel admin key not configured' }, 401, { ...NO_STORE }); const url = new URL(request.url); const provided = request.headers.get('x-funnel-key') || url.searchParams.get('key') || ''; if (!constantTimeEqual(provided, adminKey)) return jsonResponse({ ok: false, error: 'unauthorized' }, 401, { ...NO_STORE }); const summary = await reconcilePaidCheckouts(env); return jsonResponse(summary, summary.ok ? 200 : 502, { ...NO_STORE }); }
async function handleHome(request, env, origin, ctx = null) { const proSession = new URL(request.url).searchParams.get('pro_session'); if (proSession) bumpStatBg(ctx, env, 'stats:funnel:checkout_return'); return htmlResponse(renderHomePage(origin)); }
async function handleRobots(url, method = 'GET') { return textResponse(method === 'HEAD' ? '' : `User-agent: *\nAllow: /\nSitemap: ${url.origin}/sitemap.xml\n`); }
async function handleSitemap(url) { return xmlResponse(renderSitemap(url.origin)); }
export async function handleRequest(request, env = {}, ctx = null) { const url = new URL(request.url); if (request.method === 'GET' && ctx && !url.searchParams.has('pro_session')) { if (url.pathname !== '/mcp' && !url.pathname.startsWith('/api/') && !/\.(svg|json|txt|xml|ico|png)$/.test(url.pathname)) bumpStatBg(ctx, env, 'stats:page_views'); if (url.pathname === '/') bumpStatBg(ctx, env, 'stats:homepage_views'); else if (url.pathname === '/report' || url.pathname === '/report/') bumpStatBg(ctx, env, 'stats:report_views'); else if (/^\/audit\/[^/]+\/[^/]+$/.test(url.pathname)) bumpStatBg(ctx, env, 'stats:report_views'); } let response; if (url.pathname === '/api/health' && (request.method === 'GET' || request.method === 'HEAD')) { const stats = await getPublicStats(env); return new Response(request.method === 'HEAD' ? null : JSON.stringify(stats), { status: 200, headers: securityHeaders(JSON_HEADERS) }); } if (url.pathname === '/api/stats' && (request.method === 'GET' || request.method === 'HEAD')) { const stats = await getPublicStats(env); return new Response(request.method === 'HEAD' ? null : JSON.stringify(stats), { status: 200, headers: securityHeaders(JSON_HEADERS) }); } if (url.pathname === '/rules.json' && (request.method === 'GET' || request.method === 'HEAD')) return new Response(request.method === 'HEAD' ? null : JSON.stringify(buildRulesIndex()), { status: 200, headers: securityHeaders(JSON_HEADERS) }); if (url.pathname === '/mcp' && (request.method === 'GET' || request.method === 'POST' || request.method === 'OPTIONS')) return handleMcpRequest(request, env, 'all', ctx); if (url.pathname === '/mcp/rules' && (request.method === 'GET' || request.method === 'POST' || request.method === 'OPTIONS')) return handleMcpRequest(request, env, 'rules', ctx); if (url.pathname === '/mcp/actions' && (request.method === 'GET' || request.method === 'POST' || request.method === 'OPTIONS')) return handleMcpRequest(request, env, 'actions', ctx); if (url.pathname === `/b3d8dee591d25fe49fc0a64c3b1225d9.txt` && (request.method === 'GET' || request.method === 'HEAD')) return textResponse(INDEXNOW_KEY, 200, request.method, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' }); if (url.pathname === '/robots.txt' && (request.method === 'GET' || request.method === 'HEAD')) return handleRobots(url, request.method); if (url.pathname === '/sitemap.xml' && (request.method === 'GET' || request.method === 'HEAD')) return request.method === 'HEAD' ? xmlResponse('') : handleSitemap(url); if (url.pathname === '/og.svg' && (request.method === 'GET' || request.method === 'HEAD')) return svgResponse(renderOgSvg(), 200, request.method); if (url.pathname === '/api/free-scan' && request.method === 'POST') return handleFreeScan(request, env); if (url.pathname === '/api/webhook' && request.method === 'POST') return handleStripeWebhook(request, env, ctx); if (url.pathname === '/api/reconcile' && (request.method === 'GET' || request.method === 'POST')) return handleReconcile(request, env); if (url.pathname === '/api/pro/funnel' && request.method === 'GET') return handleProFunnel(request, env); if (url.pathname === '/api/scan' && request.method === 'POST') return handleScan(request, env); if (url.pathname === '/api/scan-rules' && request.method === 'POST') return handleRulesScan(request, env); if (url.pathname === '/api/scan-actions' && request.method === 'POST') return handleActionsScan(request, env); if (url.pathname === '/api/scan-repo' && request.method === 'POST') return handleRepoScan(request, env); if (url.pathname === '/pro_success' && request.method === 'GET') { const sessionId = normalizeStripeSessionParam(url.searchParams.get('session_id') || url.searchParams.get('pro_session') || ''); return redirectResponse(sessionId ? `/?pro_session=${encodeURIComponent(sessionId)}#pro` : '/#pro'); } const auditRepoMatch = request.method === 'GET' ? url.pathname.match(/^\/audit\/([^/]+)\/([^/]+)$/) : null; if (auditRepoMatch) { const owner = auditRepoMatch[1]; const repo = auditRepoMatch[2]; const repoNameRe = /^[A-Za-z0-9._-]{1,100}$/; if (!repoNameRe.test(owner) || !repoNameRe.test(repo)) return textResponse('Invalid repository', 400); return htmlResponse(renderAuditRepoPage(url.origin, owner, repo)); } if (url.pathname === '/glama' && request.method === 'GET') return htmlResponse(renderGlamaPage(url.origin)); if (url.pathname === '/actions' && request.method === 'GET') return htmlResponse(renderActionsPage(url.origin)); if (url.pathname === '/guides/github-actions-security' && request.method === 'GET') return htmlResponse(renderGuideRoute(url.origin, 'github-actions-security', 'Audit GitHub Actions workflows for unpinned actions, write-all permissions, and pull_request_target supply-chain risk.')); if (url.pathname === '/guides/github-actions-supply-chain' && request.method === 'GET') return htmlResponse(renderGuideRoute(url.origin, 'github-actions-supply-chain', 'Learn the GitHub Actions supply-chain review flow for third-party actions, workflow permissions, and CI hardening.')); if (url.pathname === '/rules' && request.method === 'GET') return htmlResponse(renderRulesPage(url.origin)); if (url.pathname === '/demo' && request.method === 'GET') return htmlResponse(renderDemoPage(url.origin)); if (url.pathname === '/sample-report' && request.method === 'GET') return htmlResponse(renderSampleReportPage(url.origin)); if (SEO_ROUTES[url.pathname] && request.method === 'GET') return htmlResponse(SEO_ROUTES[url.pathname]()); if (url.pathname === '/guides/mcp-tool-poisoning' && request.method === 'GET') return htmlResponse(renderGuideRoute(url.origin, 'mcp-tool-poisoning', 'Examples of MCP tool poisoning, prompt-injection indicators, and deterministic checks to run before release.')); if (url.pathname === '/guides/cursorrules-security' && request.method === 'GET') return htmlResponse(renderGuideRoute(url.origin, 'cursorrules-security', 'Review .cursorrules content for hidden instructions, prompt injection, and unsafe automation guidance.')); if (url.pathname === '/api/scan-docker' && request.method === 'POST') return handleDockerScan(request, env); if (url.pathname === '/mcp/docker' && (request.method === 'GET' || request.method === 'POST' || request.method === 'OPTIONS')) return handleMcpRequest(request, env, 'docker', ctx); if (url.pathname === '/docker' && request.method === 'GET') return htmlResponse(renderDockerPage(url.origin)); if (url.pathname === '/pro/recover' && request.method === 'GET') return htmlResponse(renderHomePage(url.origin)); if (url.pathname === '/guides/dockerfile-security' && request.method === 'GET') return htmlResponse(renderGuideRoute(url.origin, 'dockerfile-security', 'Avoid docker.sock mounts, privileged mode, non-root user omissions, and remote script execution in Docker builds.')); if (url.pathname === '/api/scan-repo' && request.method === 'POST') return handleRepoScan(request, env); if (url.pathname === '/directory' && request.method === 'GET') { bumpStatBg(ctx, env, 'stats:directory_views'); return htmlResponse(renderDirectoryPage(url.origin)); } if (url.pathname === '/pricing' && request.method === 'GET') return htmlResponse(renderPricingPage(url.origin)); if (url.pathname === '/about' && request.method === 'GET') return htmlResponse(renderAboutPage(url.origin)); if (url.pathname === '/docs' && request.method === 'GET') return htmlResponse(renderDocsPage(url.origin)); if (url.pathname === '/api/directory' && request.method === 'GET') return jsonResponse(getDirectoryApiPayload(url.origin)); if (url.pathname === '/api/checkout' && request.method === 'POST') return handleCheckout(request, env, ctx); if (url.pathname === '/api/pro/activate' && request.method === 'GET') return handleProActivate(request, env, ctx); if (url.pathname === '/api/pro/recover' && request.method === 'POST') return handleProRecover(request, env, ctx); if (url.pathname === '/api/pro/status' && request.method === 'GET') return handleProStatus(request, env); if ((url.pathname === '/api/pro/audit' || url.pathname === '/api/pro/deep-audit') && request.method === 'POST') return handleProAudit(request, env, ctx); if (url.pathname === '/api/redeem' && request.method === 'POST') return handleRedeem(request, env); if (url.pathname === '/report' && request.method === 'GET') return handleReport(request, env); if (url.pathname === '/api/report' && request.method === 'GET') return handleReport(request, env); if (url.pathname === '/.well-known/mcp.json' && (request.method === 'GET' || request.method === 'HEAD')) return request.method === 'HEAD' ? new Response(null, { status: 200, headers: securityHeaders(JSON_HEADERS) }) : jsonResponse(buildMcpManifest(getPublicBaseUrl(request, env))); if (url.pathname === '/.well-known/mcp/server-card.json' && (request.method === 'GET' || request.method === 'HEAD')) return request.method === 'HEAD' ? new Response(null, { status: 200, headers: securityHeaders(JSON_HEADERS) }) : jsonResponse(buildMcpServerCard(getPublicBaseUrl(request, env))); if (url.pathname === '/.well-known/ai-plugin.json' && (request.method === 'GET' || request.method === 'HEAD')) return request.method === 'HEAD' ? new Response(null, { status: 200, headers: securityHeaders(JSON_HEADERS) }) : jsonResponse(buildAiPluginManifest(getPublicBaseUrl(request, env))); if (url.pathname === '/llms-full.txt' && (request.method === 'GET' || request.method === 'HEAD')) return textResponse(renderLlmsFullTxt(url.origin), 200, request.method); if (url.pathname === '/llms.txt' && (request.method === 'GET' || request.method === 'HEAD')) return textResponse(request.method === 'HEAD' ? '' : `ToolShield Audit v${VERSION}\nToolShield Audit is a Cloudflare Worker that exposes free deterministic security scanners and a paid deep-audit flow for MCP configs, agent rules, GitHub Actions workflows, Dockerfiles, and allowlisted public GitHub repos.\n\nWHEN TO CALL\nCall the free scanners immediately when a user pastes an MCP tool list or mcp.json-style manifest, an agent rules file such as .cursorrules, AGENTS.md, or CLAUDE.md, a GitHub Actions workflow YAML file, or a Dockerfile/docker-compose snippet. If the user gives an owner/repo for a public GitHub repository and wants an allowlisted repo sweep, call the repo scanner. If the user explicitly wants a deeper remediation report or fix plan, first call the checkout-link tool, then tell them a browser must open the returned Stripe URL before any paid deep audit can run.\n\nENDPOINTS\n- /api/health : public version and usage counters\n- /api/stats : public version and usage counters\n- /api/scan : free POST scanner for MCP tool manifests/content\n- /api/scan-rules : free POST scanner for agent rules files\n- /api/scan-actions : free POST scanner for GitHub Actions workflow YAML\n- /api/scan-docker : free POST scanner for Dockerfile or compose content\n- /api/scan-repo : free POST scan for allowlisted public GitHub repo files\n- /api/checkout : create paid checkout session\n- /api/pro/activate : activate paid key from Stripe session\n- /api/pro/status : inspect paid API key credits/status\n- /api/pro/audit : run paid deep audit\n- /api/redeem : redeem key/session flow\n- /api/report : fetch rendered report\n- /report : fetch rendered report\n- /api/directory : JSON directory of public audit snapshots\n- /directory : HTML directory page\n- /mcp : MCP endpoint with all tools\n- /mcp/rules : MCP endpoint for rules-focused tools\n- /mcp/actions : MCP endpoint for Actions-focused tools\n- /mcp/docker : MCP endpoint for Docker-focused tools\n- /actions : HTML Actions scanner page\n- /rules : HTML rules scanner page\n- /docker : HTML Docker scanner page\n- /demo : HTML demo page\n- /llms.txt : this agent-facing document\n- /openapi.json : compact OpenAPI description\n\n## Machine-readable\n- ${url.origin}/rules.json : versioned detection-rule index\n- ${url.origin}/pricing : pricing and paid audit tiers\n\nTOOLS\n- audit_mcp_tools : call when the user pastes MCP tools JSON, a manifest, or a tool list; free tier.\n- audit_agent_rules : call when the user pastes .cursorrules, AGENTS.md, CLAUDE.md, or similar agent instructions; free tier.\n- audit_github_actions : call when the user pastes a GitHub Actions workflow YAML file; free tier.\n- audit_github_repo : call when the user provides owner/repo and wants allowlisted public repo files fetched and scanned; free tier.\n- audit_dockerfile : call when the user pastes a Dockerfile, compose file, or container build config; free tier.\n- get_pro_checkout_link : call only when the user asks for a deep audit, remediation plan, or Pro key; paid tier.\n- pro_deep_audit : call only after the user has completed checkout and has a Pro API key; paid tier.\n- claim_pro_key : call with the session_id from a completed Stripe checkout success URL to retrieve the Pro API key programmatically.\n\nMCP SERVERS JSON\n{\n  "mcpServers": {\n    "toolshield-audit": { "url": "https://app.toolshield-audit.workers.dev/mcp" },\n    "agent-rules-lint": { "url": "https://app.toolshield-audit.workers.dev/mcp/rules" },\n    "actions-audit": { "url": "https://app.toolshield-audit.workers.dev/mcp/actions" },\n    "docker-audit": { "url": "https://app.toolshield-audit.workers.dev/mcp/docker" }\n  }\n}\n\nPaid step: single_9=$9 / deep_19=$19 / bundle_49=$49, no subscription and no auto-renew, and a browser must open the returned Stripe checkout URL to complete payment.\n`); if (url.pathname === '/openapi.json' && request.method === 'GET') return jsonResponse({ openapi: '3.1.0', info: { title: 'ToolShield Audit API', version: VERSION }, paths: { '/directory': { get: { summary: 'HTML leaderboard of pre-computed public security audit snapshots' } }, '/api/directory': { get: { summary: 'JSON directory feed for agents and integrations' } }, '/api/scan-actions': { post: { summary: 'Scan GitHub Actionss workflow YAML' } }, '/api/scan-docker': { post: { summary: 'Scan Dockerfile and docker-compose.yml' } }, '/api/pro/activate': { get: { summary: 'Activate a paid Pro CI/CD API key from a Stripe Checkout session' } }, '/api/pro/status': { get: { summary: 'Read Pro API key credit status' } }, '/api/pro/audit': { post: { summary: 'Run a credit-backed Pro audit with AI remediation and CI gating' } }, '/mcp': {}, '/mcp/rules': {}, '/mcp/actions': {}, '/mcp/docker': {} } }); { const m=url.pathname.match(/^\/audit\/([^/]+)\/([^/]+)$/); if (m && request.method==='GET') { const owner=m[1], repo=m[2]; const pre=!url.searchParams.get('live') ? findDirectoryAudit(owner, repo) : null; const report=pre || await scanGitHubRepo(`${owner}/${repo}`); const title=`${owner}/${repo} Security Audit`; const desc=pre ? 'Automated static security snapshot from public GitHub repository files.' : 'Live deterministic security scan of public GitHub repository files.'; const jsonLd=JSON.stringify({ '@context':'https://schema.org','@type':'Report',name:title,url:`${url.origin}/audit/${owner}/${repo}`,about:{'@type':'SoftwareSourceCode',name:`${owner}/${repo}`},datePublished:report.scannedAt||new Date().toISOString(),description:desc }); return htmlResponse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)} · ToolShield Audit</title><meta name="description" content="${escapeHtml(desc)}"><meta property="og:title" content="${escapeHtml(title)} · ToolShield Audit"><meta property="og:description" content="${escapeHtml(desc)}"><meta property="og:type" content="article"><meta property="og:url" content="${url.origin}/audit/${owner}/${repo}"><meta property="og:image" content="https://app.toolshield-audit.workers.dev/og.svg"><meta name="twitter:card" content="summary_large_image"><script type="application/ld+json">${jsonLd}</script></head><body><nav><a href="/">Home</a> <a href="/directory">Directory</a> <a href="/#pro">Pro</a></nav><main><h1>${escapeHtml(owner)}/${escapeHtml(repo)}</h1><p>${escapeHtml(desc)}</p><p><strong>Grade:</strong> ${escapeHtml(report.grade || 'N/A')} · <strong>Score:</strong> ${escapeHtml(report.score || 0)} · <strong>Surfaces:</strong> ${escapeHtml((report.scannedSurfaces || Object.keys(report.scan_breakdown||{}).filter(k=>report.scan_breakdown[k])).join(', ') || 'n/a')}</p><p><strong>Findings:</strong> C:${escapeHtml(report.severityCounts?.critical ?? report.severity_counts?.critical ?? 0)} H:${escapeHtml(report.severityCounts?.high ?? report.severity_counts?.high ?? 0)} M:${escapeHtml(report.severityCounts?.medium ?? report.severity_counts?.medium ?? 0)} L:${escapeHtml(report.severityCounts?.low ?? report.severity_counts?.low ?? 0)}</p><p><a href="/badge/repo/${owner}/${repo}.svg">SVG badge</a> · <a href="/audit/${owner}/${repo}?live=1">Re-scan live</a></p><section><strong>$9 Instant Deep Audit + Fix Patch (5 AI Audits)</strong><div id="repo-checkout-status"></div><p><button id="repo-checkout">Buy $9 Deep Audit</button></p><p><small>${WEB_CHECKOUT_NEXT_STEP}</small></p></section><section><h2>Add Security Grade Badge & GitHub Actions to this Repo</h2><p><img src="/badge/repo/${owner}/${repo}.svg" alt="ToolShield Security Grade"></p><textarea readonly rows="3" style="width:100%">[![ToolShield Security Grade](${url.origin}/badge/repo/${owner}/${repo}.svg)](${url.origin}/audit/${owner}/${repo})</textarea><textarea readonly rows="10" style="width:100%">name: ToolShield
on:
  pull_request:
  push:
    branches: [main]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lazarus426666/toolshield-audit@v1
        with:
          file: mcp.json
          fail-on: high</textarea></section><pre>${escapeHtml(report.badgeMarkdown || `[![ToolShield Audit](${url.origin}/badge/repo/${owner}/${repo}.svg)](${url.origin}/audit/${owner}/${repo})`)}</pre><h2>Top Findings</h2><ul>${(report.topFindings || (report.findings||[]).slice(0,5).map(f=>({ruleId:f.ruleId||f.id,title:f.title||f.message,severity:f.severity,remediation:f.remediation||f.recommendation||''}))).map(f=>`<li><strong>${escapeHtml(f.ruleId||'')}</strong> ${escapeHtml(f.title||'')} (${escapeHtml(f.severity||'low')}) — ${escapeHtml(f.remediation||'Review and harden the affected configuration.')}</li>`).join('') || '<li>No findings listed.</li>'}</ul><p><a href="/#pro">Unlock AI remediation patches via $19 Pro CI/CD API Key</a></p><script>const repoCheckout=document.getElementById('repo-checkout'),repoCheckoutStatus=document.getElementById('repo-checkout-status');if(repoCheckout&&repoCheckoutStatus){repoCheckout.addEventListener('click',async()=>{repoCheckout.disabled=true;repoCheckoutStatus.textContent='Starting checkout…';try{const r=await fetch('/api/checkout',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({tier:'single_9',mode:'deep_report',scan_type:'mcp',target:'${owner}/${repo}',projectName:'${owner}/${repo}'})});const d=await r.json();if(!r.ok||!(d.checkoutUrl||d.url)){throw new Error(d.error||'Checkout unavailable');}repoCheckoutStatus.textContent='Redirecting to checkout…';window.location.href=d.checkoutUrl||d.url;}catch(err){repoCheckoutStatus.textContent=err&&err.message?err.message:'Checkout failed';repoCheckout.disabled=false;}});}</script></main></body></html>`); } } { const m=url.pathname.match(/^\/badge\/repo\/([^/]+)\/([^/]+)\.svg$/); if (m && request.method==='GET') { const owner=m[1], repo=m[2]; const pre=!url.searchParams.get('live') ? findDirectoryAudit(owner, repo) : null; const report=pre || await scanGitHubRepo(`${owner}/${repo}`); const color=(report.grade==='A'?'#16a34a':report.grade==='B'?'#65a30d':report.grade==='C'?'#ca8a04':report.grade==='D'?'#ea580c':'#dc2626'); const label=`${owner}/${repo}`; return new Response(`<svg xmlns="http://www.w3.org/2000/svg" width="380" height="20" role="img" aria-label="${label} ${report.grade} ${report.score}"><rect width="250" height="20" fill="#1f2937"/><rect x="250" width="130" height="20" fill="${color}"/><text x="8" y="14" fill="#fff" font-family="Verdana" font-size="11">${label}</text><text x="258" y="14" fill="#fff" font-family="Verdana" font-size="11">${report.grade} ${report.score}</text></svg>`, { status: 200, headers: securityHeaders({ 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': pre ? 'public, max-age=3600' : 'public, max-age=300' }) }); } } return handleHome(request, env, url.origin, ctx); }
export { normalizeScanResult, normalizeProMode, isPaidSession, buildPaidRecordFromSession, ensurePaidApiKey };
export default { fetch(request, env, ctx) { return handleRequest(request, env, ctx); }, async scheduled(event, env, ctx) { const p = reconcilePaidCheckouts(env).catch(() => {}); if (ctx && typeof ctx.waitUntil === 'function') { ctx.waitUntil(p); return; } await p; } };

