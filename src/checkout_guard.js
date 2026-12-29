const SYNTHETIC_TARGET_RE = /\b(smoke|probe|forensic[-_ ]?test|e2e|zero[-_ ]?dollar|dry[-_ ]?run|canary|healthcheck)\b/i;
const SYNTHETIC_UA_CLI_RE = /^(curl|python-urllib|python-requests|go-http-client|httpie|wget|node-fetch|undici|axios|postmanruntime)\b/i;
const SYNTHETIC_UA_BOT_RE = /(bot|crawler|spider|headless|playwright|puppeteer|uptime|checkly|datadog|pingdom|smithery|glama|pulsemcp|mcp-inspector)/i;

export function getCheckoutClientIp(request) {
  if (!request?.headers?.get) return 'unknown';
  const forwarded = String(request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || '').trim();
  return forwarded.split(',')[0].trim().slice(0, 128) || 'unknown';
}

export function hasExplicitSyntheticFlag(request, payloadObj = {}) {
  return request?.headers?.get?.('x-toolshield-synthetic') === '1' || payloadObj?.synthetic === true;
}

export function isSyntheticCheckoutRequest(request, payloadObj = {}) {
  const hdr = String(request?.headers?.get?.('x-toolshield-synthetic') || '').trim().toLowerCase();
  if (hdr === '1' || hdr === 'true') return true;
  if (payloadObj && typeof payloadObj === 'object' && payloadObj.synthetic === true) return true;
  const target = String(payloadObj?.target || '');
  const projectName = String(payloadObj?.projectName || payloadObj?.project_name || '');
  if (SYNTHETIC_TARGET_RE.test(target) || SYNTHETIC_TARGET_RE.test(projectName)) return true;
  const ua = String(request?.headers?.get?.('user-agent') || '').trim();
  if (!ua) return false;
  if (SYNTHETIC_UA_CLI_RE.test(ua) || SYNTHETIC_UA_BOT_RE.test(ua)) return true;
  return false;
}

export function isUsableCheckoutUrl(value) {
  if (typeof value !== 'string') return false;
  try { return new URL(value).protocol === 'https:'; } catch { return false; }
}

export async function rateLimitCheckoutIp(request, env, scope, limit = 6, windowSec = 300) {
  const ip = getCheckoutClientIp(request);
  if (!ip || ip === 'unknown' || !env?.AUDIT_KV?.get || !env?.AUDIT_KV?.put) {
    return { limited: false, count: 0 };
  }
  const key = `rate:${scope}:${ip}`;
  let cur = 0;
  try {
    cur = Number(await env.AUDIT_KV.get(key) || '0');
  } catch {
    return { limited: false, count: 0 };
  }
  const next = (Number.isFinite(cur) ? cur : 0) + 1;
  try {
    await env.AUDIT_KV.put(key, String(next), { expirationTtl: windowSec });
  } catch {
    return { limited: false, count: next };
  }
  return { limited: next > limit, count: next };
}
