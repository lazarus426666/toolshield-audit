import test from 'node:test';
import assert from 'node:assert/strict';

import { resolveDeployPriceBindings } from '../scripts/deploy-price-config.mjs';

const SINGLE = 'price_1Un7UARGqcS2hSAME9QWZVWd';
const DEEP = 'price_1UmqA4RGqcS2hSAMs8CE8avb';
const BUNDLE = 'price_1UmqA5RGqcS2hSAMKi6WYZlI';

function mapBindings(cfg) {
  return Object.fromEntries(resolveDeployPriceBindings(cfg).map(({ name, text }) => [name, text]));
}

test('resolves legacy keys when suffixed keys are absent', () => {
  assert.deepEqual(mapBindings({
    stripe_price_single: SINGLE,
    stripe_price_deep: DEEP,
    stripe_price_bundle: BUNDLE
  }), {
    STRIPE_PRICE_SINGLE_9: SINGLE,
    STRIPE_PRICE_DEEP_19: DEEP,
    STRIPE_PRICE_BUNDLE_49: BUNDLE
  });
});

test('prefers matching suffixed and legacy duplicates without error', () => {
  assert.deepEqual(mapBindings({
    stripe_price_single_9: SINGLE,
    stripe_price_single: SINGLE,
    stripe_price_deep_19: DEEP,
    stripe_price_deep: DEEP,
    stripe_price_bundle_49: BUNDLE,
    stripe_price_bundle: BUNDLE
  }), {
    STRIPE_PRICE_SINGLE_9: SINGLE,
    STRIPE_PRICE_DEEP_19: DEEP,
    STRIPE_PRICE_BUNDLE_49: BUNDLE
  });
});

test('resolves suffixed keys when provided alone', () => {
  assert.deepEqual(mapBindings({
    stripe_price_single_9: SINGLE,
    stripe_price_deep_19: DEEP,
    stripe_price_bundle_49: BUNDLE
  }), {
    STRIPE_PRICE_SINGLE_9: SINGLE,
    STRIPE_PRICE_DEEP_19: DEEP,
    STRIPE_PRICE_BUNDLE_49: BUNDLE
  });
});

test('rejects conflicting duplicate values', () => {
  assert.throws(() => resolveDeployPriceBindings({
    stripe_price_single_9: SINGLE,
    stripe_price_single: 'price_conflict_single',
    stripe_price_deep_19: DEEP,
    stripe_price_bundle_49: BUNDLE
  }), /Conflicting deployment pricing keys for STRIPE_PRICE_SINGLE_9/);
});

test('rejects missing price keys', () => {
  assert.throws(() => resolveDeployPriceBindings({
    stripe_price_single_9: SINGLE,
    stripe_price_bundle_49: BUNDLE
  }), /Missing required deployment pricing key for STRIPE_PRICE_DEEP_19/);
});

test('rejects invalid price identifiers', () => {
  assert.throws(() => resolveDeployPriceBindings({
    stripe_price_single_9: SINGLE,
    stripe_price_deep_19: 'prod_not_a_price',
    stripe_price_bundle_49: BUNDLE
  }), /Invalid deployment pricing value for STRIPE_PRICE_DEEP_19/);
});
