import { scanInput, toMarkdown, toSarif } from './scanner.js';
const MAX_BODY_BYTES = 256 * 1024;
const JSON_HEADERS = { 'content-type': 'application/json; charset=utf-8' };
const TEXT_HEADERS = { 'content-type': 'text/plain; charset=utf-8' };
const HTML_HEADERS = { 'content-type': 'text/html; charset=utf-8' };
export async function handleRequest(request, env = {}) {
  const url = new URL(request.url);
  try {
    if (request.method === 'GET' && url.pathname === '/') return htmlResponse(renderLandingPage());
    if (request.method === 'GET' && url.pathname === '/api/health') return jsonResponse({ ok: true, service: 'ToolShield Audit' });
    if (request.method === 'GET' && url.pathname === '/robots.txt') return textResponse('User-agent: *\nAllow: /\n');
    if (request.method === 'GET' && url.pathname === '/sitemap.xml') return xmlResponse(renderSitemap(url.origin));
    if (request.method === 'POST' && url.pathname === '/api/scan') return await handleScan(request);
    if (request.method === 'POST' && url.pathname === '/api/checkout') return await handleCheckout(request, env);
    if (request.method === 'POST' && url.pathname === '/api/redeem') return await handleRedeem(request, env);
    if (request.method === 'GET' && (url.pathname === '/api/report' || url.pathname === '/report')) return await handleReport(request, env);
    return new Response('Not Found', { status: 404, headers: securityHeaders(TEXT_HEADERS) });
  } catch {
    return jsonResponse({ ok: false, error: 'Internal error' }, 500);
  }
}
async function handleScan(request) {
  const body = await readBody(request);
  if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413);
  const report = scanInput(body.text);
  return jsonResponse({ ok: true, report, markdown: toMarkdown(report), sarif: toSarif(report) });
}
async function handleCheckout(request, env) {
  const body = await readJsonBody(request);
  if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413);
  const payload = typeof body.json?.payload === 'string' ? body.json.payload : body.text;
  const auditId = `audit_${crypto.randomUUID().replace(/-/g, '')}`;
  const snapshot = { payload, projectName: body.json?.projectName || '', tier: body.json?.tier || 'deep_19', staticReport: scanInput(payload), createdAt: new Date().toISOString() };
  await kvPut(env, `pending:${auditId}`, JSON.stringify(snapshot), 1209600);
  const price = snapshot.tier === 'bundle_49' ? env.STRIPE_PRICE_BUNDLE : env.STRIPE_PRICE_DEEP;
  const form = new URLSearchParams({ mode: 'payment', success_url: `${new URL(request.url).origin}/report?session_id={CHECKOUT_SESSION_ID}`, cancel_url: `${new URL(request.url).origin}/`, 'line_items[0][price]': price || '', 'line_items[0][quantity]': '1', 'metadata[audit_id]': auditId, 'metadata[tier]': snapshot.tier, 'metadata[project_name]': snapshot.projectName });
  const stripeRes = await fetch('https://api.stripe.com/v1/checkout/sessions', { method: 'POST', headers: { authorization: `Bearer ${env.STRIPE_RESTRICTED_KEY || ''}`, 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString() });
  const stripeJson = await stripeRes.json();
  return jsonResponse({ checkoutUrl: stripeJson.url, auditId });
}
async function handleRedeem(request, env) {
  const body = await readJsonBody(request);
  if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413);
  const packKey = body.json?.packKey || '';
  const entryRaw = await kvGet(env, `pack:${packKey}`);
  if (!entryRaw) return jsonResponse({ ok: false, error: 'Invalid pack key' }, 400);
  const entry = JSON.parse(entryRaw);
  if ((entry.credits || 0) <= 0) return jsonResponse({ ok: false, error: 'No credits remaining' }, 402);
  entry.credits -= 1;
  await kvPut(env, `pack:${packKey}`, JSON.stringify(entry));
  const report = await runDeepAudit(body.json?.payload || body.text, body.json?.projectName || '', env);
  const newReportId = `report_${crypto.randomUUID().replace(/-/g, '')}`;
  await kvPut(env, `report:${newReportId}`, JSON.stringify({ report, markdown: toMarkdown(report), sarif: toSarif(report), createdAt: new Date().toISOString(), packKey }));
  return jsonResponse({ reportId: newReportId, reportUrl: `/report?report_id=${newReportId}`, redirectUrl: `/report?report_id=${newReportId}`, remainingCredits: entry.credits });
}
async function handleReport(request, env) {
  const url = new URL(request.url);
  const sessionId = url.searchParams.get('session_id');
  const rid = url.searchParams.get('report_id');
  if (rid) {
    const cached = await kvGet(env, `report:${rid}`);
    if (!cached) return jsonResponse({ ok: false, error: 'Report not found' }, 404);
    const data = JSON.parse(cached);
    return url.pathname === '/report' ? htmlResponse(renderReportPage(data.report, data.markdown, data.sarif, { reportId: rid, packKey: data.packKey })) : jsonResponse({ ok: true, ...data, reportId: rid });
  }
  if (!sessionId) return jsonResponse({ ok: false, error: 'Missing session_id' }, 400);
  const stripe = await stripeSession(sessionId, env);
  if (stripe.payment_status !== 'paid') return new Response('Payment required', { status: 402, headers: securityHeaders(TEXT_HEADERS) });
  const auditId = stripe?.metadata?.audit_id;
  const tier = stripe?.metadata?.tier || 'deep_19';
  const pendingRaw = auditId ? await kvGet(env, `pending:${auditId}`) : null;
  const pending = pendingRaw ? JSON.parse(pendingRaw) : { payload: '', projectName: '', tier };
  const report = await runDeepAudit(pending.payload, pending.projectName, env);
  const generatedReportId = `report_${crypto.randomUUID().replace(/-/g, '')}`;
  const packKey = tier === 'bundle_49' ? `ts_pack_${crypto.randomUUID().replace(/-/g, '')}` : '';
  if (packKey) await kvPut(env, `pack:${packKey}`, JSON.stringify({ credits: 4, auditId, createdAt: new Date().toISOString() }));
  const payload = { report, markdown: toMarkdown(report), sarif: toSarif(report), createdAt: new Date().toISOString(), packKey, sessionId };
  await kvPut(env, `report:${generatedReportId}`, JSON.stringify(payload));
  await kvPut(env, `report_by_session:${sessionId}`, JSON.stringify({ reportId: generatedReportId, packKey }));
  return jsonResponse({ ok: true, reportId: generatedReportId, reportUrl: `/report?report_id=${generatedReportId}`, packKey });
}
async function runDeepAudit(payload, projectName, env) {
  const report = scanInput(payload || '');
  report.deepAudit = await azureChat(`You are ToolShield Audit. Provide a concise deep threat model, attack simulation, and copy-paste patched config for project ${projectName || 'unnamed'}.

Static findings JSON:
${JSON.stringify(report)}`, env);
  return report;
}
async function azureChat(prompt, env) {
  if (!env.AZURE_ENDPOINT || !env.AZURE_API_KEY) return '# AI report';
  const base = env.AZURE_ENDPOINT.replace(/\/$/, '');
  const model = env.AZURE_MODEL || 'gpt-5.4-mini';
  const res = await fetch(`${base}/openai/v1/chat/completions`, { method: 'POST', headers: { 'content-type': 'application/json', 'api-key': env.AZURE_API_KEY }, body: JSON.stringify({ model, max_completion_tokens: 2400, messages: [{ role: 'user', content: prompt }] }) });
  const json = await res.json();
  return json?.choices?.[0]?.message?.content || '# AI report';
}
async function stripeSession(sessionId, env) {
  const res = await fetch(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`, { headers: { authorization: `Bearer ${env.STRIPE_RESTRICTED_KEY || ''}` } });
  return await res.json();
}
async function readBody(request) {
  const buf = await request.clone().arrayBuffer();
  if (buf.byteLength > MAX_BODY_BYTES) return { tooLarge: true, text: '' };
  return { tooLarge: false, text: new TextDecoder().decode(buf) };
}
async function readJsonBody(request) {
  const body = await readBody(request);
  if (body.tooLarge) return body;
  try { return { ...body, json: JSON.parse(body.text || '{}') }; } catch { return { ...body, json: {} }; }
}
function renderLandingPage() {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ToolShield Audit</title><style>/* modern UI omitted for brevity in patch */</style></head><body><main><h1>Catch MCP Tool Poisoning, Prompt Injection &amp; Broken Client Schemas in 3 Seconds</h1><section><h2>ToolShield Audit</h2><button>Poisoned MCP Tool</button><button>Broken Interop Schema</button><button>Hardened Reference</button></section><section><h3>Pricing</h3><p>Free Static, Deep AI Audit, Team 5-Audit Pack</p></section><section><h3>CLI &amp; GitHub Actions</h3><pre>node cli/toolshield.mjs examples/vulnerable-mcp.json --format sarif</pre><pre>      - uses: github/codeql-action/upload-sarif@v3</pre></section></main></body></html>`;
}
function renderReportPage(report, markdown, sarif, meta = {}) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ToolShield Audit Report</title><style>@media print{.no-print{display:none}}</style></head><body><main><h1>ToolShield Audit Report</h1><section><h2>Risk Summary</h2><pre>${escapeHtml(JSON.stringify(report, null, 2))}</pre></section><section><h2>Deep AI Threat Model &amp; Patch Markdown</h2><article>${renderMarkdown(markdown)}</article></section><section><h2>SARIF</h2><pre>${escapeHtml(JSON.stringify(sarif, null, 2))}</pre></section>${meta.packKey ? `<aside>Team Pack Key: ${escapeHtml(meta.packKey)}</aside>` : ''}</main></body></html>`;
}
function renderMarkdown(md) {
  const lines = String(md || '').split(/\r?\n/);
  return lines.map((line) => {
    if (/^###\s+/.test(line)) return `<h3>${escapeHtml(line.replace(/^###\s+/, ''))}</h3>`;
    if (/^##\s+/.test(line)) return `<h2>${escapeHtml(line.replace(/^##\s+/, ''))}</h2>`;
    if (/^#\s+/.test(line)) return `<h1>${escapeHtml(line.replace(/^#\s+/, ''))}</h1>`;
    if (/^```/.test(line)) return '<pre>';
    return `<p>${escapeHtml(line)}</p>`;
  }).join('');
}
function renderSitemap(origin) { return `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${escapeXml(origin)}/</loc></url><url><loc>${escapeXml(origin)}/report</loc></url></urlset>`; }
function securityHeaders(extra = {}) { return { ...extra, 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'strict-origin-when-cross-origin', 'content-security-policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self' https://api.stripe.com https://*.azure.com" }; }
function jsonResponse(obj, status = 200) { return new Response(JSON.stringify(obj), { status, headers: securityHeaders(JSON_HEADERS) }); }
function htmlResponse(html, status = 200) { return new Response(html, { status, headers: securityHeaders(HTML_HEADERS) }); }
function textResponse(text, status = 200) { return new Response(text, { status, headers: securityHeaders(TEXT_HEADERS) }); }
function xmlResponse(xml, status = 200) { return new Response(xml, { status, headers: securityHeaders({ 'content-type': 'application/xml; charset=utf-8' }) }); }
async function kvGet(env, key) { return env.AUDIT_KV?.get ? await env.AUDIT_KV.get(key) : null; }
async function kvPut(env, key, value, ttl = undefined) { if (env.AUDIT_KV?.put) await env.AUDIT_KV.put(key, value, ttl ? { expirationTtl: ttl } : undefined); }
function escapeHtml(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;'); }
function escapeXml(s) { return escapeHtml(s); }