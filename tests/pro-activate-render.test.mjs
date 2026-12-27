// Regression guard for the post-payment success render (C209).
// Background: `activateProSession` used to do `data=await r.json()` with no
// try/catch and then `updateProState(data)`, which silently returns when
// `data.api_key` is missing. A 200 response without `api_key` therefore left
// the buyer on a blank success page: no key, no error.
// These tests exercise the rendered inline script in a fake DOM so the
// success path is actually executed rather than merely grepped.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { handleRequest } from '../src/worker.js';

const PRO_SESSION = 'cs_test_valid12345678';

async function renderHome() {
  const res = await handleRequest(new Request('https://app.example/'));
  return res.text();
}

// The pro-activation inline script is the one that defines activateProSession.
function extractActivateScript(html) {
  const idx = html.indexOf('activateProSession');
  assert.notEqual(idx, -1, 'activateProSession not found in rendered HTML');
  const start = html.lastIndexOf('<script>', idx);
  assert.notEqual(start, -1, 'enclosing <script> open tag not found');
  const end = html.indexOf('</script>', idx);
  assert.notEqual(end, -1, 'enclosing </script> close tag not found');
  return html.slice(start + '<script>'.length, end);
}

function makeEnv({ fetchImpl, storageDisabled = false, session = PRO_SESSION }) {
  const el = () => {
    const listeners = {};
    return {
      textContent: '',
      innerHTML: '',
      value: '',
      style: { display: '' },
      classList: { add: () => {} },
      addEventListener: (type, handler) => { listeners[type] = handler; },
      click: () => listeners.click(),
    };
  };
  const ids = [
    'proKeyValue', 'proMeta', 'proActivation', 'proVerified', 'proRecoverSession',
    'proRecoverStatus', 'recoverProKey', 'copyProKey', 'proTarget', 'proAuditStatus',
    'proPayload', 'proScanType', 'runProDeepAudit',
  ];
  const stubs = Object.fromEntries(ids.map((id) => [id, el()]));
  stubs.proVerified.style.display = 'none';

  const store = new Map();
  const unavailable = () => { throw new Error('storage disabled'); };
  const localStorage = storageDisabled ? {
    getItem: unavailable,
    setItem: unavailable,
    removeItem: unavailable,
  } : {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };

  const location = { href: `https://app.example/${session ? `?pro_session=${session}` : ''}#pro`, hash: '#pro' };

  const document = {
    getElementById: (id) => stubs[id] || el(),
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: () => el(),
    addEventListener: () => {},
    body: el(),
  };

  const ctx = vm.createContext({
    document,
    localStorage,
    location,
    fetch: fetchImpl,
    URL,
    URLSearchParams,
    navigator: { clipboard: { writeText: async () => {} } },
    // activateProSession sleeps 1500ms between up to 5 attempts on 402/5xx.
    // Compress that backoff so the vm test observes the FINAL rendered error
    // instead of asserting mid-retry.
    setTimeout: (fn, ms, ...args) => (ms >= 1000 ? (queueMicrotask(() => fn(...args)), 0) : setTimeout(fn, ms, ...args)),
    clearTimeout,
    Promise,
    JSON,
    encodeURIComponent,
    console,
  });

  return { ctx, stubs };
}

async function runScript(html, env) {
  const script = extractActivateScript(html);
  vm.runInContext(script, env.ctx, { timeout: 5000 });
  // activate() is fire-and-forget; let its microtasks settle.
  await new Promise((r) => setTimeout(r, 30));
}

test('post-payment render: a paid 200 response renders the API key and reveals proVerified', async () => {
  const html = await renderHome();
  const env = makeEnv({
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        ok: true,
        api_key: 'ts_live_render_abc123',
        tier: 'single_9',
        credits_remaining: 5,
      }),
    }),
  });

  await runScript(html, env);

  assert.equal(env.stubs.proKeyValue.textContent, 'ts_live_render_abc123');
  assert.notEqual(env.stubs.proVerified.style.display, 'none');
});

test('post-payment render: blocked storage still displays the key and authenticates Run my audit', async () => {
  const html = await renderHome();
  const key = 'ts_pro_test_key_123';
  const calls = [];
  const env = makeEnv({
    storageDisabled: true,
    fetchImpl: async (url, options) => {
      calls.push([url, options]);
      return { ok: true, status: 200, json: async () => ({ api_key: key }) };
    },
  });

  await runScript(html, env);

  assert.equal(calls[0]?.[0], `/api/pro/activate?session_id=${PRO_SESSION}`);
  assert.equal(env.stubs.proKeyValue.textContent, key);
  assert.equal(env.stubs.proVerified.style.display, 'block');
  await env.stubs.runProDeepAudit.click();
  const [url, request] = calls[1];
  assert.equal(url, '/api/pro/deep-audit');
  assert.equal(JSON.parse(request.body).api_key, key);
  assert.equal(env.stubs.proAuditStatus.textContent, 'Deep audit complete.');
});

test('Pro recovery: Recover Key works with blocked storage and a pasted session ID', async () => {
  const html = await renderHome();
  const key = 'ts_pro_test_key_123';
  const calls = [];
  const env = makeEnv({
    storageDisabled: true,
    session: null,
    fetchImpl: async (url) => {
      calls.push(url);
      return { ok: true, status: 200, json: async () => ({ api_key: key }) };
    },
  });
  await runScript(html, env);
  assert.deepEqual(calls, []);

  env.stubs.proRecoverSession.value = PRO_SESSION;
  await assert.doesNotReject(() => env.stubs.recoverProKey.click());

  assert.deepEqual(calls, [`/api/pro/activate?session_id=${PRO_SESSION}`]);
  assert.equal(env.stubs.proKeyValue.textContent, key);
  assert.equal(env.stubs.proRecoverStatus.textContent, 'Your Pro key was restored below.');
});

test('post-payment render: 200 with no api_key fails LOUD instead of showing a blank page', async () => {
  const html = await renderHome();
  const env = makeEnv({
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, tier: 'single_9' }),
    }),
  });

  await runScript(html, env);

  // The whole point of the fix: the buyer sees an explicit message.
  assert.match(
    env.stubs.proActivation.textContent,
    /no API key was returned/i,
    `expected a loud message, got: ${JSON.stringify(env.stubs.proActivation.textContent)}`,
  );
});

test('post-payment render: a non-JSON 200 body yields a descriptive error, not a raw SyntaxError', async () => {
  const html = await renderHome();
  const env = makeEnv({
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => {
        throw new SyntaxError('Unexpected token < in JSON at position 0');
      },
    }),
  });

  await runScript(html, env);

  assert.match(
    env.stubs.proActivation.textContent,
    /Invalid server response from activation endpoint/,
    `expected descriptive parse error, got: ${JSON.stringify(env.stubs.proActivation.textContent)}`,
  );
});

test('post-payment render: an unpaid 402 still reports the not-paid message (no regression)', async () => {
  const html = await renderHome();
  let calls = 0;
  const env = makeEnv({
    fetchImpl: async () => {
      calls += 1;
      return {
        ok: false,
        status: 402,
        json: async () => ({ ok: false, error: 'Payment not completed — this was not a paid purchase.' }),
      };
    },
  });

  await runScript(html, env);

  assert.ok(calls >= 1, 'activate endpoint was never called');
  assert.match(env.stubs.proActivation.textContent, /not a paid purchase/i);
  assert.equal(env.stubs.proKeyValue.textContent, '');
});

test('post-payment panel leads with a primary Run my audit link to the audit runner', async () => {
  const html = await renderHome();
  const panel = html.match(/id="proVerified"[^>]*>[\s\S]*?<div class="actions">([\s\S]*?)<\/div>/)?.[1];
  assert.match(panel || '', /^<a class="cta" href="#pro-audit-runner">Run my audit<\/a><button class="secondary"[^>]*id="copyProKey"/);
  assert.match(html, /id="pro-audit-runner"[^>]*><h3>Deep Audit Runner/);
});
