import { readFile, readdir } from 'node:fs/promises';
import { resolveDeployPriceBindings } from './deploy-price-config.mjs';

const cfgPath = process.env.TOOLSHIELD_DEPLOY_CONFIG || new URL('../TOOLSHIELD_DEPLOY.json', import.meta.url);
const cfg = JSON.parse(await readFile(cfgPath, 'utf8'));
const token = process.env.CLOUDFLARE_API_TOKEN;
const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
if (!token || !accountId) throw new Error('CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID are required');

const srcDir = new URL('../src/', import.meta.url);
const entries = (await readdir(srcDir, { withFileTypes: true })).filter((d) => d.isFile() && d.name.endsWith('.js'));
const modules = {};
for (const ent of entries) modules[`src/${ent.name}`] = await readFile(new URL(ent.name, srcDir), 'utf8');

const plainTextBindings = [
  ...resolveDeployPriceBindings(cfg),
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
