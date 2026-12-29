import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

class KV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.get(k) ?? null; }
  async put(k, v) { this.m.set(k, v); }
}

function makeEnv() {
  return { AUDIT_KV: new KV() };
}

const scanPayload = JSON.stringify({ tools: [] });

test('POST free scan with email writes lowercased lead key and increments leads + free_scans', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/api/free-scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ payload: scanPayload, email: 'Founder@Example.COM' })
  }), env);
  assert.equal(res.status, 200);
  const leadRaw = await env.AUDIT_KV.get('lead:founder@example.com');
  assert.ok(leadRaw);
  const lead = JSON.parse(leadRaw);
  assert.equal(lead.email, 'founder@example.com');
  assert.equal(lead.source, 'free_scan');
  assert.equal(lead.scan_type, 'mcp');
  assert.match(lead.createdAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(await env.AUDIT_KV.get('stats:leads'), '1');
  assert.equal(await env.AUDIT_KV.get('stats:free_scans'), '1');
});

test('POST free scan without email writes no lead key and still returns 200', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/api/free-scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ payload: scanPayload })
  }), env);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(await env.AUDIT_KV.get('lead:'), null);
  assert.equal(await env.AUDIT_KV.get('lead:undefined'), null);
});

test('POST free scan with invalid email does not write lead key', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/api/free-scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ payload: scanPayload, email: 'not-an-email' })
  }), env);
  assert.equal(res.status, 200);
  assert.equal(await env.AUDIT_KV.get('lead:not-an-email'), null);
});

test('POST free scan with legacy customer_email writes lead key', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/api/free-scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ payload: scanPayload, customer_email: 'Legacy@Example.com' })
  }), env);
  assert.equal(res.status, 200);
  const leadRaw = await env.AUDIT_KV.get('lead:legacy@example.com');
  assert.ok(leadRaw);
  const lead = JSON.parse(leadRaw);
  assert.equal(lead.email, 'legacy@example.com');
  assert.equal(lead.source, 'free_scan');
  assert.equal(lead.scan_type, 'mcp');
  assert.match(lead.createdAt, /^\d{4}-\d{2}-\d{2}T/);
});

test('GET / increments stats:homepage_views when ctx.waitUntil is provided', async () => {
  const env = makeEnv();
  const pending = [];
  const ctx = { waitUntil(p) { pending.push(Promise.resolve(p)); } };
  const res = await handleRequest(new Request('https://x/'), env, ctx);
  assert.equal(res.status, 200);
  await Promise.all(pending);
  assert.equal(await env.AUDIT_KV.get('stats:homepage_views'), '1');
});


test('free scan email input is not required', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/'), env);
  const html = await res.text();
  assert.match(html, /<input\b(?![^>]*\brequired\b)[^>]*\bid="free-scan-email"[^>]*>/);
});

test('free scan email label says optional', async () => {
  const env = makeEnv();
  const res = await handleRequest(new Request('https://x/'), env);
  const html = await res.text();
  assert.match(html, /<label[^>]*for="free-scan-email"[^>]*>Work email \(optional\) — for follow-up on your report and fixes<\/label>/);
  assert.match(html, /<label[^>]*for="free-scan-email"[^>]*>[^<]*\(optional\)/i);
});
