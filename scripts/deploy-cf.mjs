import { readFile, readdir } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { loadDeployConfig, PRICE_BINDING_SPECS, resolveDeployPriceBindings, validateTierPrices } from './deploy-price-config.mjs';

import { FREE_SCAN_RATE_LIMIT } from '../src/free_scan_config.js';

export { validateTierPrice } from './deploy-price-config.mjs';

const OFFLINE_SKIP = 'TOOLSHIELD_SKIP_PRICE_CHECK';

async function checkStripePrices(bindings, rawKey, fetchImpl) {
  const key = typeof rawKey === 'string' ? rawKey.trim() : '';
  if (rawKey == null || (typeof rawKey === 'string' && !key)) {
    const tiers = bindings.map(({ name, text }) => `${name} (${text})`).join(', ');
    throw new Error(`Cannot validate ${tiers}: STRIPE_RESTRICTED_KEY is not set`);
  }

  if (!/^rk_live_[A-Za-z0-9]+$/.test(key)) {
    throw new Error('Cannot validate Stripe prices: STRIPE_RESTRICTED_KEY must be a live Stripe restricted key (rk_live_ prefix)');
  }

  const expectedTiers = bindings.map((binding, i) => ({ ...binding, unitAmount: PRICE_BINDING_SPECS[i].unitAmount }));
  const lookups = await Promise.all(expectedTiers.map(async ({ text }) => {
    try {
      const res = await fetchImpl(`https://api.stripe.com/v1/prices/${encodeURIComponent(text)}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${key}` },
        redirect: 'error',
        signal: AbortSignal.timeout(10000)
      });
      if (res.status !== 200) return { error: `Stripe lookup failed (HTTP ${res.status})` };
      const price = await res.json();
      if (price?.error) return { error: 'Stripe returned an API error' };
      return { price };
    } catch {
      return { error: 'Stripe request failed or returned invalid JSON' };
    }
  }));

  const rows = validateTierPrices(lookups.map(({ price }) => price), expectedTiers)
    .map(({ name, errors }, i) => ({
      Tier: name,
      Price: expectedTiers[i].text,
      Result: errors.length ? 'FAIL' : 'PASS',
      Details: lookups[i].error || errors.join('; ') || `USD ${(expectedTiers[i].unitAmount / 100).toFixed(2)}`
    }));
  console.table(rows);
  const failures = rows.filter(({ Result }) => Result === 'FAIL');
  if (failures.length) {
    throw new Error(`Stripe price validation failed; aborting deployment: ${failures
      .map(({ Tier, Price, Details }) => `${Tier} (${Price}): ${Details}`).join('; ')}`);
  }
  console.log('Stripe price validation passed for all four bindings');
}

export async function deployWithValidatedPrices(cfg, {
  env = process.env, fetchImpl = globalThis.fetch, checkOnly = false
} = {}) {
  const skipStripePriceCheck = env[OFFLINE_SKIP] === '1';
  // Only an offline test of the imported function may substitute a mock upload.
  if (skipStripePriceCheck && (checkOnly || typeof fetchImpl !== 'function' || fetchImpl === globalThis.fetch)) {
    throw new Error(`${OFFLINE_SKIP}=1 is only for offline unit tests with an injected mock fetch and cannot be used with --check-prices`);
  }
  const priceBindings = resolveDeployPriceBindings(cfg);
  if (skipStripePriceCheck) {
    console.warn(`WARNING: Skipping Stripe price validation for offline unit tests (${OFFLINE_SKIP}=1)`);
  } else {
    await checkStripePrices(priceBindings, env.STRIPE_RESTRICTED_KEY, fetchImpl);
  }
  if (!checkOnly) await deploy(cfg, priceBindings, env, fetchImpl);
}

async function main() {
  const args = process.argv.slice(2);
  const checkOnly = args[0] === '--check-prices';
  if (args.length > 1 || (args.length === 1 && !checkOnly)) {
    throw new Error('Usage: node scripts/deploy-cf.mjs [--check-prices]');
  }
  if (process.env[OFFLINE_SKIP] === '1') {
    throw new Error(`${OFFLINE_SKIP}=1 is only for offline unit tests; unset it before running the deploy script`);
  }
  const cfgPath = process.env.TOOLSHIELD_DEPLOY_CONFIG || '/srv/workspace/TOOLSHIELD_DEPLOY.json';
  let cfg;
  try {
    cfg = await loadDeployConfig(cfgPath);
  } catch {
    throw new Error('Cannot read deploy config or parse it as JSON');
  }
  await deployWithValidatedPrices(cfg, { checkOnly });
}

async function deploy(cfg, priceBindings, env, fetchImpl) {
  const token = env.CLOUDFLARE_API_TOKEN;
  const accountId = env.CLOUDFLARE_ACCOUNT_ID;
  if (!token || !accountId) throw new Error('CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID are required');

  const srcDir = new URL('../src/', import.meta.url);
  const entries = (await readdir(srcDir, { withFileTypes: true })).filter((d) => d.isFile() && d.name.endsWith('.js'));
  const modules = {};
  for (const ent of entries) modules[`src/${ent.name}`] = await readFile(new URL(ent.name, srcDir), 'utf8');

  const plainTextBindings = [
    ...priceBindings,
    { name: 'PUBLIC_BASE_URL', type: 'plain_text', text: cfg.public_base_url || 'https://app.toolshield-audit.workers.dev' },
    { name: 'AZURE_MODEL', type: 'plain_text', text: cfg.azure_model || 'gpt-5.4-mini' }
  ];

  const metadata = {
    main_module: 'src/worker.js',
    compatibility_date: '2024-01-01',
    compatibility_flags: [],
    bindings: [
      { name: 'AUDIT_KV', type: 'kv_namespace', namespace_id: cfg.kv_namespace_id },
      FREE_SCAN_RATE_LIMIT,
      ...plainTextBindings
    ],
    keep_bindings: ['secret_text'],
    keep_vars: true
  };

  const form = new FormData();
  form.append('metadata', JSON.stringify(metadata));
  for (const [name, content] of Object.entries(modules)) form.append(name, new Blob([content], { type: 'application/javascript+module' }), name);

  let res;
  try {
    res = await fetchImpl(`https://api.cloudflare.com/client/v4/accounts/${accountId}/workers/scripts/${cfg.worker_name}`, {
      method: 'PUT', headers: { Authorization: `Bearer ${token}` }, body: form, redirect: 'error'
    });
  } catch {
    throw new Error('Cloudflare module upload request failed');
  }
  if (!res.ok) throw new Error(`Cloudflare module upload failed (HTTP ${res.status})`);
  const json = await res.json().catch(() => null);
  if (json?.success !== true) throw new Error('Cloudflare did not confirm module upload');
  console.log(`✓ Uploaded ${Object.keys(modules).length} modules to ${cfg.worker_name}`);
  console.log(`  Bindings: AUDIT_KV (kv_namespace) + FREE_SCAN_LIMITER (ratelimit) + ${plainTextBindings.map((b) => b.name).join(', ')} (plain_text)`);
  console.log('  keep_bindings: ["secret_text"]');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    await main();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
