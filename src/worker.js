/**
 * ToolShield Audit — Cloudflare Worker
 * Exports: handleRequest (named) + default { fetch } (CF Workers entry-point)
 */
import { renderHomePage, renderReportPage } from './ui.js';
import { scanInput, toMarkdown, toSarif } from './scanner.js';

const MAX_BODY_BYTES = 256 * 1024;
const JSON_HEADERS = { 'content-type': 'application/json; charset=utf-8' };
const TEXT_HEADERS = { 'content-type': 'text/plain; charset=utf-8' };
const HTML_HEADERS = { 'content-type': 'text/html; charset=utf-8' };
const XML_HEADERS  = { 'content-type': 'application/xml; charset=utf-8' };

// ─── Security headers ────────────────────────────────────────────────────────
function securityHeaders(extra = {}) {
  return {
    ...extra,
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'content-security-policy':
      "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; " +
      "form-action 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
      "script-src 'self' 'unsafe-inline'; " +
      "connect-src 'self' https://api.stripe.com https://*.openai.azure.com https://*.azure.com",
  };
}

// ─── Response helpers ─────────────────────────────────────────────────────────
function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: securityHeaders(JSON_HEADERS) });
}
function htmlResponse(html, status = 200) {
  return new Response(html, { status, headers: securityHeaders(HTML_HEADERS) });
}
function textResponse(text, status = 200) {
  return new Response(text, { status, headers: securityHeaders(TEXT_HEADERS) });
}
function xmlResponse(xml, status = 200) {
  return new Response(xml, { status, headers: securityHeaders(XML_HEADERS) });
}

// ─── Body readers ─────────────────────────────────────────────────────────────
async function readBody(request) {
  const buf = await request.clone().arrayBuffer();
  if (buf.byteLength > MAX_BODY_BYTES) return { tooLarge: true, text: '' };
  return { tooLarge: false, text: new TextDecoder().decode(buf) };
}
async function readJsonBody(request) {
  const body = await readBody(request);
  if (body.tooLarge) return body;
  try { return { ...body, json: JSON.parse(body.text || '{}') }; }
  catch { return { ...body, json: {} }; }
}

// ─── KV helpers ───────────────────────────────────────────────────────────────
async function kvGet(env, key) {
  return env.AUDIT_KV?.get ? await env.AUDIT_KV.get(key) : null;
}
async function kvPut(env, key, value, ttl = undefined) {
  if (env.AUDIT_KV?.put) {
    await env.AUDIT_KV.put(key, value, ttl ? { expirationTtl: ttl } : undefined);
  }
}

// ─── Escape helpers ───────────────────────────────────────────────────────────
function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
function escapeXml(s) { return escapeHtml(s); }

// ─── Markdown renderer (for report page) ─────────────────────────────────────
function renderMarkdown(md) {
  const lines = String(md || '').split(/\r?\n/);
  return lines.map((line) => {
    if (/^###\s+/.test(line)) return `<h3>${escapeHtml(line.replace(/^###\s+/, ''))}</h3>`;
    if (/^##\s+/.test(line))  return `<h2>${escapeHtml(line.replace(/^##\s+/, ''))}</h2>`;
    if (/^#\s+/.test(line))   return `<h1>${escapeHtml(line.replace(/^#\s+/, ''))}</h1>`;
    if (/^```/.test(line))    return '<pre>';
    return `<p>${escapeHtml(line)}</p>`;
  }).join('');
}

// ─── Sitemap ──────────────────────────────────────────────────────────────────
function renderSitemap(origin) {
  return `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` +
    `<url><loc>${escapeXml(origin)}/</loc></url>` +
    `<url><loc>${escapeXml(origin)}/report</loc></url>` +
    `</urlset>`;
}

// ─── Stripe helpers ───────────────────────────────────────────────────────────
async function stripeSession(sessionId, env) {
  const key = env.STRIPE_RESTRICTED_KEY || env.STRIPE_SECRET_KEY || '';
  const res = await fetch(
    `https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`,
    { headers: { authorization: `Bearer ${key}` } }
  );
  return res.json();
}

// ─── Azure AI enrichment ──────────────────────────────────────────────────────
async function azureChat(prompt, env) {
  if (!env.AZURE_ENDPOINT || !env.AZURE_API_KEY) return null; // graceful fallback
  const base  = env.AZURE_ENDPOINT.replace(/\/$/, '');
  const model = env.AZURE_MODEL || 'gpt-5.4-mini';
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12_000);
    const res = await fetch(
      `${base}/openai/v1/chat/completions`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'api-key': env.AZURE_API_KEY },
        body: JSON.stringify({
          model,
          max_completion_tokens: 2400,
          messages: [{ role: 'user', content: prompt }],
        }),
        signal: controller.signal,
      }
    );
    clearTimeout(timer);
    const json = await res.json();
    return json?.choices?.[0]?.message?.content || null;
  } catch {
    return null; // timeout or network error → deterministic fallback
  }
}

// ─── Deep audit (static + optional AI enrichment) ────────────────────────────
async function runDeepAudit(payload, projectName, env) {
  const report = scanInput(payload || '');
  const aiResult = await azureChat(
    `You are ToolShield Audit. Provide a concise deep threat model, attack simulation, ` +
    `and copy-paste patched config for project ${projectName || 'unnamed'}.\n\n` +
    `Static findings JSON:\n${JSON.stringify(report)}`,
    env
  );
  if (aiResult) report.deepAudit = aiResult;
  return report;
}

// ─── Route handlers ───────────────────────────────────────────────────────────

async function handleScan(request) {
  const body = await readJsonBody(request);
  if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413);
  const payload = body.json?.payload ?? body.text ?? '';
  const report   = scanInput(payload);
  const markdown = toMarkdown(report);
  const sarif    = toSarif(report);
  return jsonResponse({ ok: true, report, markdown, sarif });
}

async function handleCheckout(request, env) {
  const body = await readJsonBody(request);
  if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413);

  const tier        = body.json?.tier        || 'deep_19';
  const projectName = body.json?.projectName || '';
  const payload     = typeof body.json?.payload === 'string' ? body.json.payload : (body.text || '');

  const auditId = `audit_${crypto.randomUUID().replace(/-/g, '')}`;
  const snapshot = {
    payload,
    projectName,
    tier,
    staticReport: scanInput(payload),
    createdAt: new Date().toISOString(),
  };
  await kvPut(env, `audit:${auditId}`, JSON.stringify(snapshot), 1_209_600);
  // also store under pending: key for legacy compatibility
  await kvPut(env, `pending:${auditId}`, JSON.stringify(snapshot), 1_209_600);

  const stripeKey = env.STRIPE_RESTRICTED_KEY || env.STRIPE_SECRET_KEY || '';

  // Demo mode — no Stripe key configured
  if (!stripeKey) {
    return jsonResponse({
      ok: true,
      mode: 'demo',
      auditId,
      checkoutUrl: null,
      url: null,
      request: { tier, projectName },
    });
  }

  // Resolve Price IDs
  const priceId =
    tier === 'bundle_49'
      ? (env.STRIPE_PRICE_BUNDLE_49 || env.STRIPE_PRICE_BUNDLE || 'price_1UmqA5RGqcS2hSAMKi6WYZlI')
      : (env.STRIPE_PRICE_DEEP_19  || env.STRIPE_PRICE_DEEP   || 'price_1UmqA4RGqcS2hSAMs8CE8avb');

  const origin = new URL(request.url).origin;
  const form = new URLSearchParams({
    mode: 'payment',
    success_url: `${origin}/report?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url:  `${origin}/`,
    'line_items[0][price]':    priceId,
    'line_items[0][quantity]': '1',
    'metadata[audit_id]':      auditId,
    'metadata[tier]':          tier,
    'metadata[project_name]':  projectName,
  });

  let stripeRes, stripeJson;
  try {
    stripeRes  = await fetch('https://api.stripe.com/v1/checkout/sessions', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${stripeKey}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
    });
    stripeJson = await stripeRes.json();
  } catch (err) {
    return jsonResponse({ ok: false, error: String(err) }, 502);
  }

  if (!stripeRes.ok || stripeJson.error) {
    return jsonResponse({ ok: false, error: stripeJson.error?.message || 'Stripe error' }, 502);
  }

  const sessionId   = stripeJson.id;
  const checkoutUrl = stripeJson.url;

  return jsonResponse({
    ok: true,
    auditId,
    sessionId,
    checkoutUrl,
    request: { tier, projectName },
  });
}

async function handleReport(request, env) {
  const url       = new URL(request.url);
  const sessionId = url.searchParams.get('session_id');
  const rid       = url.searchParams.get('report_id');

  // ── Direct report_id lookup (post-redeem or cached) ──────────────────────
  if (rid) {
    const cached = await kvGet(env, `report:${rid}`);
    if (!cached) return jsonResponse({ ok: false, error: 'Report not found' }, 404);
    const data = JSON.parse(cached);
    return htmlResponse(
      renderReportPage(data.report, data.markdown, data.sarif, {
        reportId: rid,
        packKey:  data.packKey || '',
      })
    );
  }

  if (!sessionId) return jsonResponse({ ok: false, error: 'Missing session_id or report_id' }, 400);

  // ── Check if we already generated a report for this session ──────────────
  const existingRaw = await kvGet(env, `report_by_session:${sessionId}`);
  if (existingRaw) {
    const existing = JSON.parse(existingRaw);
    const cached   = await kvGet(env, `report:${existing.reportId}`);
    if (cached) {
      const data = JSON.parse(cached);
      return htmlResponse(
        renderReportPage(data.report, data.markdown, data.sarif, {
          reportId: existing.reportId,
          packKey:  existing.packKey || '',
        })
      );
    }
  }

  // ── Verify payment via Stripe ─────────────────────────────────────────────
  let stripe;
  try {
    stripe = await stripeSession(sessionId, env);
  } catch (err) {
    return jsonResponse({ ok: false, error: 'Stripe lookup failed' }, 502);
  }

  if (stripe.payment_status !== 'paid') {
    return new Response('Payment required', { status: 402, headers: securityHeaders(TEXT_HEADERS) });
  }

  const auditId     = stripe?.metadata?.audit_id || '';
  const tier        = stripe?.metadata?.tier      || 'deep_19';
  const projectName = stripe?.metadata?.project_name || '';

  // ── Load pending snapshot from KV ────────────────────────────────────────
  const pendingRaw = auditId
    ? (await kvGet(env, `audit:${auditId}`)) || (await kvGet(env, `pending:${auditId}`))
    : null;
  const pending = pendingRaw
    ? JSON.parse(pendingRaw)
    : { payload: '', projectName, tier };

  // ── Run deep audit (static + optional Azure AI, 12 s timeout) ────────────
  const report   = await runDeepAudit(pending.payload, pending.projectName || projectName, env);
  const markdown = toMarkdown(report);
  const sarif    = toSarif(report);

  // ── Issue bundle credit pack if bundle_49 ─────────────────────────────────
  const packKey = tier === 'bundle_49'
    ? `ts_pack_${crypto.randomUUID().replace(/-/g, '')}`
    : '';
  if (packKey) {
    await kvPut(env, `pack:${packKey}`, JSON.stringify({
      credits:   4,
      auditId,
      createdAt: new Date().toISOString(),
    }));
  }

  // ── Persist report ────────────────────────────────────────────────────────
  const generatedReportId = `report_${crypto.randomUUID().replace(/-/g, '')}`;
  const reportPayload = {
    report, markdown, sarif,
    createdAt: new Date().toISOString(),
    packKey,
    sessionId,
  };
  await kvPut(env, `report:${generatedReportId}`, JSON.stringify(reportPayload));
  await kvPut(env, `report_by_session:${sessionId}`, JSON.stringify({
    reportId: generatedReportId,
    packKey,
  }));

  return htmlResponse(
    renderReportPage(report, markdown, sarif, {
      reportId: generatedReportId,
      packKey,
      sessionId,
    })
  );
}

async function handleRedeem(request, env) {
  const body = await readJsonBody(request);
  if (body.tooLarge) return jsonResponse({ ok: false, error: 'Payload too large' }, 413);

  const packKey = body.json?.packKey || '';
  if (!packKey) return jsonResponse({ ok: false, error: 'Missing packKey' }, 400);

  const entryRaw = await kvGet(env, `pack:${packKey}`);
  if (!entryRaw) return jsonResponse({ ok: false, error: 'Invalid pack key' }, 400);

  const entry = JSON.parse(entryRaw);
  if ((entry.credits || 0) <= 0) {
    return jsonResponse({ ok: false, error: 'No credits remaining' }, 402);
  }

  entry.credits -= 1;
  await kvPut(env, `pack:${packKey}`, JSON.stringify(entry));

  const payload     = body.json?.payload || body.text || '';
  const projectName = body.json?.projectName || '';
  const report      = await runDeepAudit(payload, projectName, env);
  const markdown    = toMarkdown(report);
  const sarif       = toSarif(report);

  const newReportId = `report_${crypto.randomUUID().replace(/-/g, '')}`;
  await kvPut(env, `report:${newReportId}`, JSON.stringify({
    report, markdown, sarif,
    createdAt: new Date().toISOString(),
    packKey,
  }));

  return jsonResponse({
    ok: true,
    reportId:         newReportId,
    reportUrl:        `/report?report_id=${newReportId}`,
    redirectUrl:      `/report?report_id=${newReportId}`,
    remainingCredits: entry.credits,
  });
}

// ─── Main router ──────────────────────────────────────────────────────────────
export async function handleRequest(request, env = {}, ctx = undefined) {
  const url = new URL(request.url);
  try {
    // Static assets
    if (request.method === 'GET' && url.pathname === '/robots.txt') {
      return textResponse('User-agent: *\nAllow: /\nSitemap: ' + url.origin + '/sitemap.xml\n');
    }
    if (request.method === 'GET' && url.pathname === '/sitemap.xml') {
      return xmlResponse(renderSitemap(url.origin));
    }

    // Landing page — rendered by the rich dark-mode ui.js
    if (request.method === 'GET' && url.pathname === '/') {
      return htmlResponse(renderHomePage());
    }

    // Health check
    if (request.method === 'GET' && url.pathname === '/api/health') {
      return jsonResponse({ ok: true, service: 'toolshield-audit', version: '1.1.0', rules: 25 });
    }

    // Scan
    if (request.method === 'POST' && url.pathname === '/api/scan') {
      return handleScan(request);
    }

    // Checkout
    if (request.method === 'POST' && url.pathname === '/api/checkout') {
      return handleCheckout(request, env);
    }

    // Report (GET /report?session_id=... or ?report_id=...)
    if (request.method === 'GET' && (url.pathname === '/report' || url.pathname === '/api/report')) {
      return handleReport(request, env);
    }

    // Redeem bundle credit
    if (request.method === 'POST' && url.pathname === '/api/redeem') {
      return handleRedeem(request, env);
    }

    return new Response('Not Found', { status: 404, headers: securityHeaders(TEXT_HEADERS) });
  } catch (err) {
    return jsonResponse({ ok: false, error: 'Internal error' }, 500);
  }
}

// ─── Cloudflare Workers default export ───────────────────────────────────────
export default { async fetch(request, env, ctx) {
  return handleRequest(request, env, ctx);
} };
