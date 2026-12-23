import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

class KV { constructor(){ this.m=new Map(); } async get(k){ return this.m.get(k) ?? null; } async put(k,v){ this.m.set(k,v); } }
function makeEnv(){ return { AUDIT_KV:new KV(), STRIPE_RESTRICTED_KEY:'rk_test' }; }

test('home page embeds Pro session recovery localStorage keys and recover input', async () => {
  const res = await handleRequest(new Request('https://x/'), makeEnv());
  const html = await res.text();
  assert.match(html, /ts_pro_session/);
  assert.match(html, /ts_pro_api_key/);
  assert.match(html, /Already paid\? Paste your checkout session id to recover your key/);
  assert.match(html, /id=\"proRecoverSession\"/);
});

test('home page keeps pro_session activation flow in served inline JS', async () => {
  const res = await handleRequest(new Request('https://x/'), makeEnv());
  const html = await res.text();
  assert.match(html, /pro_session/);
  assert.match(html, /\/api\/pro\/activate\?session_id=/);
  assert.match(html, /recoverProKey/);
});
