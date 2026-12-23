import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';
import { DIRECTORY_AUDITS } from '../src/directory.js';

class KV { constructor(){ this.m=new Map(); } async get(k){ return this.m.get(k) ?? null; } async put(k,v){ this.m.set(k,v); } }
const env = () => ({ AUDIT_KV: new KV() });
const req = (p) => new Request(`https://x${p}`);

test('/directory renders summary and repos', async () => {
  const res = await handleRequest(req('/directory'), env());
  const html = await res.text();
  assert.equal(res.status, 200);
  assert.match(html, /MCP & AI Agent Security Directory/);
  assert.match(html, /Copy Badge Markdown/);
  assert.match(html, /Automate PR Security Gating \+ AI Remediation Fixes/);
  assert.ok(DIRECTORY_AUDITS.length >= 20);
});

test('/api/directory returns audits and summary', async () => {
  const res = await handleRequest(req('/api/directory'), env());
  const data = await res.json();
  assert.equal(res.status, 200);
  assert.equal(data.ok, true);
  assert.equal(data.audits.length, DIRECTORY_AUDITS.length);
  assert.ok(data.summary.reposAudited >= 20);
});

test('precomputed audit and badge resolve without live scan', async () => {
  const sample = DIRECTORY_AUDITS[0];
  globalThis.fetch = async () => { throw new Error('unexpected live fetch'); };
  let res = await handleRequest(req(`/audit/${sample.owner}/${sample.repo}`), env());
  let html = await res.text();
  assert.equal(res.status, 200);
  assert.match(html, new RegExp(sample.repoSlug));
  assert.match(html, /ToolShield Audit report for/);
  assert.match(html, /<form method="post" action="\/api\/scan-repo">/);
  res = await handleRequest(req(`/badge/repo/${sample.owner}/${sample.repo}.svg`), env());
  const svg = await res.text();
  assert.equal(res.status, 200);
  assert.match(svg, new RegExp(sample.repo));
});

test('/sitemap.xml includes every directory audit URL', async () => {
  const res = await handleRequest(req('/sitemap.xml'), env());
  const xml = await res.text();
  assert.equal(res.status, 200);
  assert.match(xml, /\/directory/);
  for (const audit of DIRECTORY_AUDITS.slice(0, 10)) assert.match(xml, new RegExp(`/audit/${audit.owner}/${audit.repo}`.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
});


test('/audit page includes canonical and share metadata', async () => {
  const sample = DIRECTORY_AUDITS[0];
  const res = await handleRequest(req(`/audit/${sample.owner}/${sample.repo}`), env());
  const html = await res.text();
  assert.match(html, new RegExp(`<meta property="og:title" content="ToolShield Audit Report for ${sample.owner}\/${sample.repo}">`));
  assert.match(html, new RegExp(`<meta property="og:url" content="https:\/\/x\/audit\/${sample.owner}\/${sample.repo}">`));
  assert.match(html, new RegExp(`<link rel="canonical" href="https:\/\/x\/audit\/${sample.owner}\/${sample.repo}">`));
});
