import { readFile, readdir } from 'node:fs/promises';
import { loadDeployConfig, PRICE_BINDING_SPECS, resolveDeployPriceBindings, validateTierPrices } from './deploy-price-config.mjs';

async function checkStripePrices(bindings) {
  const key = process.env.STRIPE_RESTRICTED_KEY?.trim();
  if (!key) throw new Error('STRIPE_RESTRICTED_KEY is required for Stripe price validation (TOOLSHIELD_SKIP_STRIPE_PRICE_CHECK=1 bypasses validation for offline dev deploys)');

  const expectedTiers = bindings.map((binding, i) => ({ ...binding, unitAmount: PRICE_BINDING_SPECS[i].unitAmount }));
  const lookups = await Promise.all(expectedTiers.map(async ({ text }) => {
    try {
      const res = await fetch(`https://api.stripe.com/v1/prices/${encodeURIComponent(text)}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${key}` },
        redirect: 'error',
        signal: AbortSignal.timeout(10000)
      });
      if (!res.ok) return { error: `Stripe lookup failed (HTTP ${res.status})` };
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
      Result: errors.length ? 'FAIL' : 'PASS',
      Details: lookups[i].error || errors.join('; ') || `USD ${(expectedTiers[i].unitAmount / 100).toFixed(2)}`
    }));
  console.table(rows);
  if (rows.some(({ Result }) => Result === 'FAIL')) throw new Error('Stripe price validation failed; aborting deployment');
}

const args = process.argv.slice(2);
const checkOnly = args.length === 1 && args[0] === '--check-prices';
if (args.length && !checkOnly) throw new Error('Usage: node scripts/deploy-cf.mjs [--check-prices]');

const cfgPath = process.env.TOOLSHIELD_DEPLOY_CONFIG || '/srv/workspace/TOOLSHIELD_DEPLOY.json';
const cfg = await loadDeployConfig(cfgPath);
const priceBindings = resolveDeployPriceBindings(cfg);
if (!checkOnly && process.env.TOOLSHIELD_SKIP_STRIPE_PRICE_CHECK === '1') {
  console.warn('WARNING: Skipping Stripe price validation (TOOLSHIELD_SKIP_STRIPE_PRICE_CHECK=1)');
} else {
  await checkStripePrices(priceBindings);
}
if (!checkOnly) await deploy(cfg, priceBindings);

async function deploy(cfg, priceBindings) {
  const token = process.env.CLOUDFLARE_API_TOKEN;
  const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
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
      ...plainTextBindings
    ],
    keep_bindings: ['secret_text'],
    keep_vars: true
  };

  const form = new FormData();
  form.append('metadata', JSON.stringify(metadata));
  for (const [name, content] of Object.entries(modules)) form.append(name, new Blob([content], { type: 'application/javascript+module' }), name);

  const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${accountId}/workers/scripts/${cfg.worker_name}`, { method: 'PUT', headers: { Authorization: `Bearer ${token}` }, body: form });
  const json = await res.json();
  if (!res.ok || json.success === false) throw new Error(JSON.stringify(json));
  console.log(`✓ Uploaded ${Object.keys(modules).length} modules to ${cfg.worker_name}`);
  console.log(`  Bindings: AUDIT_KV (kv_namespace) + ${plainTextBindings.map((b) => b.name).join(', ')} (plain_text)`);
  console.log('  keep_bindings: ["secret_text"]');
}
