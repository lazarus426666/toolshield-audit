import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { handleRequest } from '../src/worker.js';

function createKv() {
  const store = new Map();
  return {
    store,
    async get(k) { return store.has(k) ? store.get(k) : null; },
    async put(k, v) { store.set(k, String(v)); },
    async delete(k) { store.delete(k); },
    async list() { return { keys: [...store.keys()].map((name) => ({ name })), list_complete: true }; },
  };
}

function makeEnv(extra = {}) {
  return {
    AUDIT_KV: createKv(),
    STRIPE_RESTRICTED_KEY: 'test-key',
    STRIPE_PRICE_ENTRY_2: 'price_entry_2',
    STRIPE_PRICE_SINGLE_9: 'price_single_9',
    STRIPE_PRICE_DEEP_19: 'price_deep_19',
    STRIPE_PRICE_BUNDLE_49: 'price_bundle_49',
    ...extra,
  };
}

function mockStripeFetch(captured) {
  const orig = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith('https://api.stripe.com/v1/checkout/sessions')) {
      const params = new URLSearchParams(String(init.body || ''));
      captured.push({ url: u, params });
      const n = captured.length;
      return new Response(JSON.stringify({ id: `cs_test_${String(n).padStart(24, '0')}`, url: `https://checkout.stripe.com/c/pay/cs_test_${n}` }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return orig(url, init);
  };
  return () => { globalThis.fetch = orig; };
}

function makeCtx() {
  const pending = [];
  return {
    pending,
    waitUntil(p) { pending.push(p); },
    async flush() { await Promise.all(pending); },
  };
}

test('POST /api/checkout marks synthetic header, smoke target, and CLI UA separately in KV', async () => {
  const captured = [];
  const restore = mockStripeFetch(captured);
  try {
    const env = makeEnv();
    const ctx = makeCtx();

    const r1 = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/api/checkout', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-toolshield-synthetic': '1', 'user-agent': 'Mozilla/5.0' },
      body: JSON.stringify({ tier: 'single_9', target: 'my-real-repo' }),
    }), env, ctx);
    assert.equal(r1.status, 200);

    const r2 = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/api/checkout', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'Mozilla/5.0' },
      body: JSON.stringify({ tier: 'single_9', target: 'live-smoke' }),
    }), env, ctx);
    assert.equal(r2.status, 200);

    const r3 = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/api/checkout', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'curl/8.0.1' },
      body: JSON.stringify({ tier: 'single_9', target: 'normal-app' }),
    }), env, ctx);
    assert.equal(r3.status, 200);

    await ctx.flush();
    assert.equal(captured.length, 3);
    for (const c of captured) {
      assert.equal(c.params.get('metadata[synthetic]'), 'true');
    }

    assert.equal(await env.AUDIT_KV.get('stats:synthetic_checkout_starts'), '3');
    assert.equal(await env.AUDIT_KV.get('stats:synthetic_checkouts'), '3');
    assert.equal(await env.AUDIT_KV.get('stats:checkout_starts'), null);
    assert.equal(await env.AUDIT_KV.get('stats:checkouts'), null);

    const statsRes = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/api/stats'), env, ctx);
    const stats = await statsRes.json();
    assert.equal(stats.synthetic_checkout_starts, 3);
    assert.equal(stats.synthetic_checkouts, 3);
    assert.equal(stats.checkout_starts, 0);
    assert.equal(stats.checkouts, 0);
    assert.equal(stats.checkout_rate_limited, 0);
  } finally {
    restore();
  }
});

test('POST /api/checkout treats normal browser request as real checkout', async () => {
  const captured = [];
  const restore = mockStripeFetch(captured);
  try {
    const env = makeEnv();
    const ctx = makeCtx();
    const res = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/api/checkout', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0' },
      body: JSON.stringify({ tier: 'single_9', target: 'acme/mcp-server' }),
    }), env, ctx);
    assert.equal(res.status, 200);
    await ctx.flush();
    assert.equal(captured.length, 1);
    assert.equal(captured[0].params.get('metadata[synthetic]'), null);
    assert.equal(await env.AUDIT_KV.get('stats:checkout_starts'), '1');
    assert.equal(await env.AUDIT_KV.get('stats:checkouts'), '1');
    assert.equal(await env.AUDIT_KV.get('stats:synthetic_checkout_starts'), null);
  } finally {
    restore();
  }
});

test('POST /api/checkout rate-limits per IP after 6 requests', async () => {
  const captured = [];
  const restore = mockStripeFetch(captured);
  try {
    const env = makeEnv();
    const ctx = makeCtx();
    for (let i = 0; i < 6; i++) {
      const r = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/api/checkout', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.10', 'user-agent': 'Mozilla/5.0' },
        body: JSON.stringify({ tier: 'single_9', target: 'real-app' }),
      }), env, ctx);
      assert.equal(r.status, 200);
    }
    const r7 = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/api/checkout', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.10', 'user-agent': 'Mozilla/5.0' },
      body: JSON.stringify({ tier: 'single_9', target: 'real-app' }),
    }), env, ctx);
    await ctx.flush();
    assert.equal(r7.status, 429);
    const body = await r7.json();
    assert.equal(body.ok, false);
    assert.match(body.error, /Too many requests/i);
    assert.equal(captured.length, 6);
    assert.equal(await env.AUDIT_KV.get('stats:checkout_starts'), '6');
    assert.equal(await env.AUDIT_KV.get('stats:checkout_rate_limited'), '1');
  } finally {
    restore();
  }
});

test('MCP get_pro_checkout_link separates crawler/synthetic traffic and rate-limits after 4 calls', async () => {
  const captured = [];
  const restore = mockStripeFetch(captured);
  try {
    const env = makeEnv();
    const ctx = makeCtx();
    for (let i = 0; i < 4; i++) {
      const r = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/mcp', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.7', 'user-agent': 'python-urllib/3.12' },
        body: JSON.stringify({ jsonrpc: '2.0', id: i + 1, method: 'tools/call', params: { name: 'get_pro_checkout_link', arguments: { tier: 'single_9' } } }),
      }), env, ctx);
      assert.equal(r.status, 200);
    }
    const r5 = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.7', 'user-agent': 'python-urllib/3.12' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'get_pro_checkout_link', arguments: { tier: 'single_9' } } }),
    }), env, ctx);
    await ctx.flush();
    assert.equal(r5.status, 429);
    const errJson = await r5.json();
    assert.equal(errJson.error.code, -32029);
    assert.equal(errJson.error.message, 'Rate limit exceeded for checkout creation.');
    assert.equal(captured.length, 4);
    for (const c of captured) assert.equal(c.params.get('metadata[synthetic]'), 'true');
    assert.equal(await env.AUDIT_KV.get('stats:synthetic_checkout_starts'), '4');
    assert.equal(await env.AUDIT_KV.get('stats:checkout_starts'), null);
    assert.equal(await env.AUDIT_KV.get('stats:checkout_rate_limited'), '1');
  } finally {
    restore();
  }
});

test('README.md contains zero buy.stripe.com links and links to /pricing', () => {
  const readme = fs.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.equal(readme.includes('buy.stripe.com'), false);
  assert.equal(readme.includes('https://app.toolshield-audit.workers.dev/pricing'), true);
});

for (const channel of ['web', 'mcp']) {
  test(`${channel} funnel separates attempts from usable Stripe sessions and excludes synthetic traffic`, async (t) => {
    const env = makeEnv();
    const ctx = makeCtx();
    let stripeReply;
    const originalFetch = globalThis.fetch;
    t.after(() => { globalThis.fetch = originalFetch; });
    globalThis.fetch = async (url, init) => {
      assert.equal(url, 'https://api.stripe.com/v1/checkout/sessions');
      assert.equal(init.method, 'POST');
      return new Response(JSON.stringify(stripeReply.body), { status: stripeReply.status });
    };
    const send = async (synthetic = false) => {
      const args = { tier: 'single_9', synthetic };
      const body = channel === 'web' ? args : { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'get_pro_checkout_link', arguments: args } };
      const res = await handleRequest(new Request(`https://x/${channel === 'web' ? 'api/checkout' : 'mcp'}`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
      }), env, ctx);
      await ctx.flush();
      return res;
    };
    const attempt = `stats:funnel_checkout_attempt_${channel}`;
    const created = `stats:funnel_stripe_session_created_${channel}`;
    stripeReply = { status: 200, body: { id: 'cs_test_funnel1234', url: 'https://checkout.stripe.com/c/pay/test' } };
    assert.equal((await send(true)).status, 200);
    assert.equal(await env.AUDIT_KV.get(attempt), null);
    assert.equal(await env.AUDIT_KV.get(created), null);

    assert.equal((await send()).status, 200);
    stripeReply = { status: 502, body: { error: { message: 'mock failure' } } };
    assert.ok((await send()).status >= 400);
    for (const url of [undefined, 'not a URL', 'javascript:void(0)']) {
      stripeReply = { status: 200, body: { id: 'cs_test_funnel1235', url } };
      await send();
    }
    assert.equal(await env.AUDIT_KV.get(attempt), '5');
    assert.equal(await env.AUDIT_KV.get(created), '1');
    const { stats } = await (await handleRequest(new Request('https://x/api/pro/funnel', {
      headers: { 'x-funnel-key': 'local-fixture' },
    }), { ...env, FUNNEL_ADMIN_KEY: 'local-fixture' })).json();
    assert.equal(stats[attempt.slice(6)], 5);
    assert.equal(stats[created.slice(6)], 1);
  });
}
