import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';
class KV { constructor(){this.m=new Map();} async get(k){return this.m.get(k)??null;} async put(k,v){this.m.set(k,v);} async delete(k){this.m.delete(k);} async list(){return {keys:[...this.m.keys()].map(name=>({name}))};} }
function env(){return {AUDIT_KV:new KV(),STRIPE_RESTRICTED_KEY:'rk_test',STRIPE_PRICE_SINGLE_9:'p1',STRIPE_PRICE_DEEP_19:'p2',STRIPE_PRICE_BUNDLE_49:'p3',AZURE_MODEL:'gpt-5.4-mini',PUBLIC_BASE_URL:'https://app.toolshield-audit.workers.dev'};}
const G='https://glama.ai/mcp/connectors/io.github.lazarus426666/toolshield-audit';
test('GET /glama returns 200 html with Glama link', async () => {
  const r = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/glama'), env());
  assert.equal(r.status, 200);
  assert.ok((r.headers.get('content-type')||'').includes('text/html'));
  const b = await r.text(); assert.ok(b.includes(G)); assert.ok(b.includes('Glama'));
});
test('GET / homepage contains Glama link', async () => {
  const r = await handleRequest(new Request('https://app.toolshield-audit.workers.dev/'), env());
  assert.equal(r.status, 200);
  const b = await r.text(); assert.ok(b.includes(G));
});
