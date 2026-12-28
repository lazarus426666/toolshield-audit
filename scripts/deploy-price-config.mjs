import { readFile } from 'node:fs/promises';

export const PRICE_BINDING_SPECS = [
  { binding: 'STRIPE_PRICE_ENTRY_2', keys: ['stripe_price_entry_2'], unitAmount: 200 },
  { binding: 'STRIPE_PRICE_SINGLE_9', keys: ['stripe_price_single_9', 'stripe_price_single'], unitAmount: 900 },
  { binding: 'STRIPE_PRICE_DEEP_19', keys: ['stripe_price_deep_19', 'stripe_price_deep'], unitAmount: 1900 },
  { binding: 'STRIPE_PRICE_BUNDLE_49', keys: ['stripe_price_bundle_49', 'stripe_price_bundle'], unitAmount: 4900 }
];

const PRICE_ID_RE = /^price_[A-Za-z0-9]+$/;

function normalizeConfigValue(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function resolveOneBinding(spec, cfg) {
  const present = spec.keys
    .map((key) => ({ key, value: normalizeConfigValue(cfg?.[key]) }))
    .filter(({ value }) => value);
  if (present.length === 0) {
    throw new Error(`Missing required deployment pricing key for ${spec.binding}; expected one of: ${spec.keys.join(', ')}`);
  }
  const distinct = [...new Set(present.map(({ value }) => value))];
  if (distinct.length > 1) {
    throw new Error(`Conflicting deployment pricing keys for ${spec.binding}: ${present.map(({ key }) => key).join(', ')}`);
  }
  const [resolved] = distinct;
  if (!PRICE_ID_RE.test(resolved)) {
    throw new Error(`Invalid deployment pricing value for ${spec.binding} from ${present.map(({ key }) => key).join('/')} (expected Stripe price id)`);
  }
  return { name: spec.binding, type: 'plain_text', text: resolved };
}

export function resolveDeployPriceBindings(cfg) {
  const bindings = PRICE_BINDING_SPECS.map((spec) => resolveOneBinding(spec, cfg));
  const seen = new Map();
  for (const { name, text } of bindings) {
    if (seen.has(text)) throw new Error(`Duplicate Stripe price ID for ${seen.get(text)} and ${name}`);
    seen.set(text, name);
  }
  return bindings;
}

// All advertised tiers use Checkout payment mode. Return only safe diagnostics.
export function validateTierPrice(price, { text, unitAmount }) {
  if (!price) return ['Stripe price unavailable'];
  const errors = [];
  if (price.id !== text) errors.push('price ID does not match binding');
  if (price.active !== true) errors.push('expected active price');
  if (price.livemode !== true) errors.push('expected live-mode price');
  if (price.currency !== 'usd') errors.push('expected USD currency');
  if (price.unit_amount !== unitAmount) errors.push(`expected unit_amount of ${unitAmount} cents`);
  if (price.type !== 'one_time') errors.push('expected one_time price type');
  if (price.recurring != null) errors.push('expected no recurring configuration');
  return errors;
}

// Prices and expected tiers are in binding order.
export function validateTierPrices(prices, expectedTiers) {
  return expectedTiers.map((tier, i) => ({ name: tier.name, errors: validateTierPrice(prices[i], tier) }));
}

export async function loadDeployConfig(path) {
  return JSON.parse(await readFile(path, 'utf8'));
}
