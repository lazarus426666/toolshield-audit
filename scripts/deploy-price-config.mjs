import { readFile } from 'node:fs/promises';

const PRICE_BINDING_SPECS = [
  { binding: 'STRIPE_PRICE_SINGLE_9', keys: ['stripe_price_single_9', 'stripe_price_single'] },
  { binding: 'STRIPE_PRICE_DEEP_19', keys: ['stripe_price_deep_19', 'stripe_price_deep'] },
  { binding: 'STRIPE_PRICE_BUNDLE_49', keys: ['stripe_price_bundle_49', 'stripe_price_bundle'] }
];

const OPTIONAL_PRICE_BINDING_SPECS = [
  { binding: 'STRIPE_PRICE_ENTRY_2', keys: ['stripe_price_entry_2'] }
];

const PRICE_ID_RE = /^price_[A-Za-z0-9]+$/;

function normalizeConfigValue(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function resolveOneBinding(spec, cfg, required) {
  const present = spec.keys
    .map((key) => ({ key, value: normalizeConfigValue(cfg?.[key]) }))
    .filter(({ value }) => value);
  if (present.length === 0) {
    if (!required) return null;
    throw new Error(`Missing required deployment pricing key for ${spec.binding}; expected one of: ${spec.keys.join(', ')}`);
  }
  const distinct = [...new Set(present.map(({ value }) => value))];
  if (distinct.length > 1) {
    throw new Error(`Conflicting deployment pricing keys for ${spec.binding}: ${present.map(({ key, value }) => `${key}=${value}`).join(', ')}`);
    }
  const [resolved] = distinct;
  if (!PRICE_ID_RE.test(resolved)) {
    throw new Error(`Invalid deployment pricing value for ${spec.binding} from ${present.map(({ key }) => key).join('/')} (expected Stripe price id)`);
    }
  return { name: spec.binding, type: 'plain_text', text: resolved };
}

export function resolveDeployPriceBindings(cfg) {
  const bindings = [];
  for (const spec of PRICE_BINDING_SPECS) bindings.push(resolveOneBinding(spec, cfg, true));
  for (const spec of OPTIONAL_PRICE_BINDING_SPECS) {
    const binding = resolveOneBinding(spec, cfg, false);
    if (binding) bindings.push(binding);
  }
  return bindings;
}

export async function loadDeployConfig(path) {
  return JSON.parse(await readFile(path, 'utf8'));
}
