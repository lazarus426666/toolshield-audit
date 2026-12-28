import test from 'node:test';
import assert from 'node:assert/strict';

import { PRICE_BINDING_SPECS, resolveDeployPriceBindings, validateTierPrices } from '../scripts/deploy-price-config.mjs';

const ENTRY = 'price_Entry';
const SINGLE = 'price_Single';
const DEEP = 'price_Deep';
const BUNDLE = 'price_Bundle';

function mapBindings(cfg) {
  return Object.fromEntries(resolveDeployPriceBindings(cfg).map(({ name, text }) => [name, text]));
}

test('resolves legacy keys when suffixed keys are absent', () => {
  assert.deepEqual(mapBindings({
    stripe_price_entry_2: ` ${ENTRY} `,
    stripe_price_single: SINGLE,
    stripe_price_deep: DEEP,
    stripe_price_bundle: BUNDLE
  }), {
    STRIPE_PRICE_ENTRY_2: ENTRY,
    STRIPE_PRICE_SINGLE_9: SINGLE,
    STRIPE_PRICE_DEEP_19: DEEP,
    STRIPE_PRICE_BUNDLE_49: BUNDLE
  });
});

test('prefers matching suffixed and legacy duplicates without error', () => {
  assert.deepEqual(mapBindings({
    stripe_price_entry_2: ` ${ENTRY} `,
    stripe_price_single_9: SINGLE,
    stripe_price_single: SINGLE,
    stripe_price_deep_19: DEEP,
    stripe_price_deep: DEEP,
    stripe_price_bundle_49: BUNDLE,
    stripe_price_bundle: BUNDLE
  }), {
    STRIPE_PRICE_ENTRY_2: ENTRY,
    STRIPE_PRICE_SINGLE_9: SINGLE,
    STRIPE_PRICE_DEEP_19: DEEP,
    STRIPE_PRICE_BUNDLE_49: BUNDLE
  });
});

test('resolves suffixed keys when provided alone', () => {
  assert.deepEqual(mapBindings({
    stripe_price_entry_2: ` ${ENTRY} `,
    stripe_price_single_9: SINGLE,
    stripe_price_deep_19: DEEP,
    stripe_price_bundle_49: BUNDLE
  }), {
    STRIPE_PRICE_ENTRY_2: ENTRY,
    STRIPE_PRICE_SINGLE_9: SINGLE,
    STRIPE_PRICE_DEEP_19: DEEP,
    STRIPE_PRICE_BUNDLE_49: BUNDLE
  });
});

test('rejects conflicting duplicate values', () => {
  assert.throws(() => resolveDeployPriceBindings({
    stripe_price_entry_2: ENTRY,
    stripe_price_single_9: SINGLE,
    stripe_price_single: 'price_Conflict',
    stripe_price_deep_19: DEEP,
    stripe_price_bundle_49: BUNDLE
  }), /Conflicting deployment pricing keys for STRIPE_PRICE_SINGLE_9/);
});

test('rejects missing price keys', () => {
  assert.throws(() => resolveDeployPriceBindings({
    stripe_price_entry_2: ENTRY,
    stripe_price_single_9: SINGLE,
    stripe_price_bundle_49: BUNDLE
  }), /Missing required deployment pricing key for STRIPE_PRICE_DEEP_19/);
});

test('rejects invalid price identifiers', () => {
  assert.throws(() => resolveDeployPriceBindings({
    stripe_price_entry_2: ENTRY,
    stripe_price_single_9: SINGLE,
    stripe_price_deep_19: 'prod_not_a_price',
    stripe_price_bundle_49: BUNDLE
  }), /Invalid deployment pricing value for STRIPE_PRICE_DEEP_19/);
});

const cfg = {
  stripe_price_entry_2: ENTRY,
  stripe_price_single_9: SINGLE,
  stripe_price_deep_19: DEEP,
  stripe_price_bundle_49: BUNDLE
};

test('requires a nonblank entry tier price ID', () => {
  for (const value of [undefined, ' \t ']) {
    assert.throws(() => resolveDeployPriceBindings({ ...cfg, stripe_price_entry_2: value }),
      /Missing required deployment pricing key for STRIPE_PRICE_ENTRY_2/);
  }
});

test('rejects duplicate Stripe price IDs across tiers after trimming', () => {
  assert.throws(() => resolveDeployPriceBindings({ ...cfg, stripe_price_single_9: ` ${ENTRY} ` }),
    /Duplicate Stripe price ID for STRIPE_PRICE_ENTRY_2 and STRIPE_PRICE_SINGLE_9/);
});

const expectedTiers = resolveDeployPriceBindings(cfg)
  .map((binding, i) => ({ ...binding, unitAmount: PRICE_BINDING_SPECS[i].unitAmount }));
const validPrices = [200, 900, 1900, 4900].map((unit_amount, i) => ({
  id: [ENTRY, SINGLE, DEEP, BUNDLE][i], active: true, livemode: true, currency: 'usd', unit_amount, type: 'one_time'
}));

test('accepts all four active, live USD one-time prices at their advertised amounts', () => {
  assert.deepEqual(validateTierPrices(validPrices, expectedTiers),
    expectedTiers.map(({ name }) => ({ name, errors: [] })));
});

for (const [label, change, message] of [
  ['inactive', { active: false }, 'expected active price'],
  ['test-mode', { livemode: false }, 'expected live-mode price'],
  ['wrong currency', { currency: 'eur' }, 'expected USD currency'],
  ['zero amount', { unit_amount: 0 }, 'expected unit_amount of 200 cents'],
  ['wrong nonzero amount', { unit_amount: 900 }, 'expected unit_amount of 200 cents'],
  ['recurring', { type: 'recurring' }, 'expected one_time price type'],
  ['missing type', { type: undefined }, 'expected one_time price type'],
  ['mismatched ID', { id: SINGLE }, 'price ID does not match binding']
]) {
  test(`rejects a Stripe price with ${label}`, () => {
    const prices = [{ ...validPrices[0], ...change }, ...validPrices.slice(1)];
    const failures = validateTierPrices(prices, expectedTiers).filter(({ errors }) => errors.length);
    assert.deepEqual(failures, [{ name: 'STRIPE_PRICE_ENTRY_2', errors: [message] }]);
  });
}

test('rejects an unavailable Stripe price', () => {
  const failures = validateTierPrices([undefined, ...validPrices.slice(1)], expectedTiers)
    .filter(({ errors }) => errors.length);
  assert.deepEqual(failures, [{ name: 'STRIPE_PRICE_ENTRY_2', errors: ['Stripe price unavailable'] }]);
});
