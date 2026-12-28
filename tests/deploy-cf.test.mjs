import test from 'node:test';
import assert from 'node:assert/strict';
import { deployWithValidatedPrices } from '../scripts/deploy-cf.mjs';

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
const env = {
  STRIPE_RESTRICTED_KEY: 'mock-stripe-key',
  CLOUDFLARE_API_TOKEN: 'mock-cf-token',
  CLOUDFLARE_ACCOUNT_ID: 'mock-cf-account',
  TOOLSHIELD_SKIP_STRIPE_PRICE_CHECK: '1' // A stale bypass setting must have no effect.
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

test('checks each configured Stripe price before uploading the same four bindings', async () => {
  const { fetchImpl, lookups, uploads } = makeFetch();
  await deployWithValidatedPrices(cfg, { env, fetchImpl });
  assert.deepEqual(lookups.map(({ url, options }) => [url, options.method, options.headers.Authorization]),
    Object.keys(expectedPrices).map(id => [`https://api.stripe.com/v1/prices/${id}`, 'GET', 'Bearer mock-stripe-key']));
  assert.equal(uploads.length, 1);
  const [{ options, validated }] = uploads;
  assert.deepEqual(validated.sort(), Object.keys(expectedPrices).sort());
  assert.equal(options.method, 'PUT');
  const metadata = JSON.parse(options.body.get('metadata'));
  assert.deepEqual(Object.fromEntries(metadata.bindings.filter(({ name }) => name.startsWith('STRIPE_PRICE_'))
    .map(({ name, text }) => [name, text])), {
    STRIPE_PRICE_ENTRY_2: 'price_Entry', STRIPE_PRICE_SINGLE_9: 'price_Single',
    STRIPE_PRICE_DEEP_19: 'price_Deep', STRIPE_PRICE_BUNDLE_49: 'price_Bundle'
  });
});

for (const [label, respond, reason] of [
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


test('check-only mode performs four Stripe lookups without Cloudflare credentials or requests', async () => {
  const { fetchImpl, lookups, uploads } = makeFetch();
  await deployWithValidatedPrices(cfg, {
    env: { STRIPE_RESTRICTED_KEY: env.STRIPE_RESTRICTED_KEY }, fetchImpl, checkOnly: true
  });
  assert.equal(lookups.length, 4);
  assert.equal(uploads.length, 0);
});

test('explicit skip bypasses Stripe but still requires valid local bindings', async () => {
  const { fetchImpl, lookups, uploads } = makeFetch();
  const options = { env: { ...env, STRIPE_RESTRICTED_KEY: '' }, fetchImpl, skipStripePriceCheck: true };
  await deployWithValidatedPrices(cfg, options);
  assert.equal(lookups.length, 0);
  assert.equal(uploads.length, 1);
  await assert.rejects(deployWithValidatedPrices({ ...cfg, stripe_price_entry_2: '' }, options),
    /Missing required deployment pricing key for STRIPE_PRICE_ENTRY_2/);
  await assert.rejects(deployWithValidatedPrices(cfg, { ...options, checkOnly: true }), /cannot be combined/);
  assert.equal(lookups.length, 0);
  assert.equal(uploads.length, 1);
});
