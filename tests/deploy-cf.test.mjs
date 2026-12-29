import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { deployWithValidatedPrices, validateTierPrice } from '../scripts/deploy-cf.mjs';

const cfg = {
  worker_name: 'test-worker',
  kv_namespace_id: 'test-kv',
  stripe_price_entry_2: 'price_Entry',
  stripe_price_single_9: 'price_Single',
  stripe_price_deep: 'price_Deep',
  stripe_price_bundle: 'price_Bundle'
};
const expectedPrices = {
  price_Entry: 200, price_Single: 900, price_Deep: 1900, price_Bundle: 4900
};
// The format check requires a live prefix; this synthetic key is only used with mock fetch.
const fakeKeyBody = 'SyntheticFixture';
const livePrefix = ['rk', 'live', ''].join('_');
const env = {
  STRIPE_RESTRICTED_KEY: livePrefix + fakeKeyBody,
  CLOUDFLARE_API_TOKEN: 'mock-cf-token',
  CLOUDFLARE_ACCOUNT_ID: 'mock-cf-account'
};

function makeFetch(entryResponse = (price) => Response.json(price)) {
  const lookups = [];
  const uploads = [];
  const validated = [];
  const fetchImpl = async (url, options) => {
    if (new URL(url).hostname === 'api.cloudflare.com') {
      uploads.push({ url, options, validated: [...validated] });
      return Response.json({ success: true });
    }
    lookups.push({ url, options });
    const id = url.split('/').at(-1);
    const price = {
      id, unit_amount: expectedPrices[id], active: true, livemode: true,
      currency: 'usd', type: 'one_time', recurring: null
    };
    const response = id === 'price_Entry' ? entryResponse(price) : Response.json(price);
    return {
      status: response.status,
      json: async () => {
        const body = await response.json();
        validated.push(id);
        return body;
      }
    };
  };
  return { fetchImpl, lookups, uploads };
}

test('exports the single-tier validator with exact ID and integer cents checks', () => {
  const tier = { text: 'price_Entry', unitAmount: 200 };
  const price = { id: tier.text, active: true, livemode: true, currency: 'usd', type: 'one_time', unit_amount: 200 };
  assert.deepEqual(validateTierPrice(price, tier), []);
  assert.deepEqual(validateTierPrice({ ...price, id: 'price_Other', unit_amount: '200' }, tier),
    ['price ID does not match binding', 'expected unit_amount of 200 cents']);
});

test('checks each configured Stripe price before uploading the same four bindings', async () => {
  const { fetchImpl, lookups, uploads } = makeFetch();
  await deployWithValidatedPrices(cfg, { env, fetchImpl });
  assert.deepEqual(lookups.map(({ url, options }) => [url, options.method, options.headers.Authorization]),
    Object.keys(expectedPrices).map(id => [`https://api.stripe.com/v1/prices/${id}`, 'GET', `Bearer ${env.STRIPE_RESTRICTED_KEY}`]));
  assert.equal(uploads.length, 1);
  const [{ options, validated }] = uploads;
  assert.deepEqual(validated.sort(), Object.keys(expectedPrices).sort());
  assert.equal(options.method, 'PUT');
  const metadata = JSON.parse(options.body.get('metadata'));
  assert.deepEqual(metadata.bindings.find(({ name }) => name === 'FREE_SCAN_LIMITER'), {
    name: 'FREE_SCAN_LIMITER', type: 'ratelimit', namespace_id: '630001', simple: { limit: 20, period: 60 }
  });
  assert.deepEqual(Object.fromEntries(metadata.bindings.filter(({ name }) => name.startsWith('STRIPE_PRICE_'))
    .map(({ name, text }) => [name, text])), {
    STRIPE_PRICE_ENTRY_2: 'price_Entry', STRIPE_PRICE_SINGLE_9: 'price_Single',
    STRIPE_PRICE_DEEP_19: 'price_Deep', STRIPE_PRICE_BUNDLE_49: 'price_Bundle'
  });
});

for (const [label, respond, reason] of [
  ['zero amount', price => Response.json({ ...price, unit_amount: 0 }), /200 cents/],
  ['mismatched ID', price => Response.json({ ...price, id: 'price_Other' }), /price ID does not match binding/],
  ['wrong type', price => Response.json({ ...price, type: 'recurring' }), /expected one_time price type/],
  ['wrong amount', price => Response.json({ ...price, unit_amount: 900 }), /200 cents/],
  ['inactive price', price => Response.json({ ...price, active: false }), /expected active price/],
  ['test-mode price', price => Response.json({ ...price, livemode: false }), /expected live-mode price/],
  ['wrong currency', price => Response.json({ ...price, currency: 'eur' }), /expected USD currency/],
  ['missing price', () => Response.json({}, { status: 404 }), /HTTP 404/],
  ['recurring config', price => Response.json({ ...price, recurring: {} }), /no recurring configuration/],
  ['HTTP 403', () => Response.json({ error: env.STRIPE_RESTRICTED_KEY }, { status: 403 }), /HTTP 403/],
  ['HTTP 201', price => Response.json(price, { status: 201 }), /HTTP 201/],
  ['malformed JSON', () => new Response('not JSON'), /invalid JSON/],
  ['network error', () => { throw new Error(env.STRIPE_RESTRICTED_KEY); }, /request failed/]
]) {
  test(`blocks Cloudflare upload on ${label}`, async () => {
    const { fetchImpl, uploads } = makeFetch(respond);
    await assert.rejects(deployWithValidatedPrices(cfg, { env, fetchImpl }), ({ message }) => {
      assert.match(message, /STRIPE_PRICE_ENTRY_2 \(price_Entry\)/);
      assert.match(message, reason);
      assert.ok(!message.includes(env.STRIPE_RESTRICTED_KEY));
      return true;
    });
    assert.equal(uploads.length, 0);
  });
}

test('blocks all requests if the Stripe key is missing', async () => {
  const { fetchImpl, uploads, lookups } = makeFetch();
  await assert.rejects(deployWithValidatedPrices(cfg, { env: { ...env, STRIPE_RESTRICTED_KEY: '' }, fetchImpl }),
    /STRIPE_PRICE_ENTRY_2 \(price_Entry\).*STRIPE_RESTRICTED_KEY is not set/);
  assert.equal(lookups.length + uploads.length, 0);
});


test('rejects malformed, test-mode and unrestricted keys before any requests', async () => {
  const { fetchImpl, uploads, lookups } = makeFetch();
  for (const key of ['mock-stripe-restricted-key-for-tests', livePrefix, 'rk_test_' + fakeKeyBody, 'sk_live_' + fakeKeyBody, 123]) {
    await assert.rejects(deployWithValidatedPrices(cfg, { env: { ...env, STRIPE_RESTRICTED_KEY: key }, fetchImpl }),
      ({ message }) => {
        assert.match(message, /STRIPE_RESTRICTED_KEY must be a live Stripe restricted key/);
        if (key !== livePrefix) assert.ok(!message.includes(String(key)));
        return true;
      });
  }
  assert.equal(lookups.length + uploads.length, 0);
});

test('check-only mode performs four Stripe lookups without Cloudflare credentials or requests', async () => {
  const { fetchImpl, lookups, uploads } = makeFetch();
  await deployWithValidatedPrices(cfg, {
    env: { STRIPE_RESTRICTED_KEY: env.STRIPE_RESTRICTED_KEY }, fetchImpl, checkOnly: true
  });
  assert.equal(lookups.length, 4);
  assert.equal(uploads.length, 0);
});

test('offline override bypasses Stripe with a mock upload but still requires valid local bindings', async () => {
  const { fetchImpl, lookups, uploads } = makeFetch();
  const options = { env: { ...env, STRIPE_RESTRICTED_KEY: '', TOOLSHIELD_SKIP_PRICE_CHECK: '1' }, fetchImpl };
  await deployWithValidatedPrices(cfg, options);
  assert.equal(lookups.length, 0);
  assert.equal(uploads.length, 1);
  await assert.rejects(deployWithValidatedPrices({ ...cfg, stripe_price_entry_2: '' }, options),
    /Missing required deployment pricing key for STRIPE_PRICE_ENTRY_2/);
  await assert.rejects(deployWithValidatedPrices(cfg, { ...options, checkOnly: true }), /cannot be used with --check-prices/);
  assert.equal(lookups.length, 0);
  assert.equal(uploads.length, 1);
});


test('offline override cannot use the real fetch', async () => {
  await assert.rejects(deployWithValidatedPrices(cfg, { env: { ...env, TOOLSHIELD_SKIP_PRICE_CHECK: '1' } }),
    /only for offline unit tests with an injected mock fetch/);
});

for (const [label, args, extraEnv, diagnostic] of [
  ['offline override', [], { TOOLSHIELD_SKIP_PRICE_CHECK: '1' }, /only for offline unit tests/],
  ['former bypass flag', ['--skip-stripe-price-check'], {}, /Usage:/]
]) {
  test(`deploy CLI exits nonzero for ${label}`, () => {
    const script = fileURLToPath(new URL('../scripts/deploy-cf.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [script, ...args], {
      encoding: 'utf8', env: { TOOLSHIELD_DEPLOY_CONFIG: '/nonexistent-toolshield-config.json', ...extraEnv }
    });
    assert.ifError(result.error);
    assert.equal(result.status, 1);
    assert.match(result.stderr, diagnostic);
  });
}
