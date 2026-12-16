import { DIRECTORY_AUDITS, DIRECTORY_GENERATED_AT } from './directory-data.js';

const APP_URL = 'https://app.toolshield-audit.workers.dev';
const esc = (s) => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');

export { DIRECTORY_AUDITS };
export const DIRECTORY_REPOS = DIRECTORY_AUDITS.map(({ owner, repo }) => ({ owner, repo }));

export function getDirectorySummary() {
  const grades = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  let total = 0;
  const surfaces = new Set();
  for (const audit of DIRECTORY_AUDITS) {
    total += audit.score;
    grades[audit.grade] = (grades[audit.grade] || 0) + 1;
    for (const s of audit.scannedSurfaces || []) surfaces.add(s);
  }
  return {
    reposAudited: DIRECTORY_AUDITS.length,
    averageScore: DIRECTORY_AUDITS.length ? Math.round(total / DIRECTORY_AUDITS.length) : 0,
    gradeDistribution: grades,
    deterministicRulesCount: 24 + 20 + 22,
    surfaces: [...surfaces],
    generatedAt: DIRECTORY_GENERATED_AT
  };
}

export function getDirectoryApiPayload(origin) {
  return { ok: true, summary: getDirectorySummary(), generatedAt: DIRECTORY_GENERATED_AT, audits: DIRECTORY_AUDITS.map((a) => ({ ...a, absoluteAuditUrl: `${origin}/audit/${a.owner}/${a.repo}`, absoluteBadgeUrl: `${origin}/badge/repo/${a.owner}/${a.repo}.svg` })) };
}

export function findDirectoryAudit(owner, repo) {
  return DIRECTORY_AUDITS.find((a) => a.owner === owner && a.repo === repo) || null;
}

export function renderDirectoryPage(origin) {
  const canonical = `${origin}/directory`;
  const summary = getDirectorySummary();
  const itemList = DIRECTORY_AUDITS.map((a, i) => ({ '@type': 'ListItem', position: i + 1, url: `${origin}/audit/${a.owner}/${a.repo}`, name: a.repoSlug }));
  const jsonLd = JSON.stringify({ '@context': 'https://schema.org', '@type': 'CollectionPage', name: 'MCP & AI Agent Security Directory — Automated Static Security Audits', url: canonical, mainEntity: { '@type': 'ItemList', itemListElement: itemList } });
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MCP & AI Agent Security Directory · ToolShield Audit</title><meta name="description" content="Automated static security snapshots for real public MCP server and AI agent repositories."><link rel="canonical" href="${canonical}"><meta property="og:title" content="MCP & AI Agent Security Directory"><meta property="og:description" content="Automated static security audits for public MCP and AI agent repos."><meta property="og:type" content="website"><meta property="og:url" content="${canonical}"><script type="application/ld+json">${jsonLd}</script><style>body{margin:0;font-family:Inter,system-ui,sans-serif;background:#0b1020;color:#edf2ff}a{color:#9cc2ff;text-decoration:none}header,main{max-width:1200px;margin:auto;padding:24px}nav{display:flex;gap:16px;align-items:center;justify-content:space-between}.nav-links{display:flex;gap:16px}.hero,.banner,.stats,.table-wrap{background:#121935;border:1px solid #243157;border-radius:18px;padding:20px}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}.stat b{display:block;font-size:28px}.filters{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}.filters input,.filters select{background:#0b1020;color:#edf2ff;border:1px solid #34446f;border-radius:10px;padding:10px 12px}.banner{display:flex;justify-content:space-between;gap:12px;align-items:center;margin:20px 0;background:linear-gradient(90deg,#152248,#1e2e65)}table{width:100%;border-collapse:collapse}th,td{padding:12px;border-bottom:1px solid #223055;text-align:left;font-size:14px}.grade{display:inline-block;min-width:28px;text-align:center;padding:4px 8px;border-radius:999px;background:#223055}.copy{background:#1d4ed8;color:#fff;border:0;border-radius:10px;padding:8px 10px;cursor:pointer}.muted{color:#a9b6d3}.sev{white-space:nowrap}.surf{display:inline-block;padding:2px 8px;border-radius:999px;background:#1a2445;margin:2px}</style></head><body><header><nav><div><a href="/">ToolShield Audit</a></div><div class="nav-links"><a href="/directory">Directory</a><a href="/rules">Rules</a><a href="/docker">Docker</a><a href="/#pro">Pro</a></div></nav></header><main><section class="hero"><h1>MCP & AI Agent Security Directory — Automated Static Security Audits</h1><p>Programmatic SEO MCP Security Audit Directory</p><p class="muted">Real public GitHub files only. Deterministic scanner output only. Each result is an automated static security snapshot with live re-scan support.</p></section><section class="stats"><div class="stat"><span>Repos audited</span><b>${summary.reposAudited}</b></div><div class="stat"><span>Average score</span><b>${summary.averageScore}</b></div><div class="stat"><span>Grade distribution</span><b>${Object.entries(summary.gradeDistribution).map(([k,v])=>`${k}:${v}`).join(' ')}</b></div><div class="stat"><span>Deterministic rules</span><b>${summary.deterministicRulesCount}</b></div></section><section class="banner"><div><strong>Maintainer or Engineering Team? Automate PR Security Gating + AI Remediation Fixes — $19 Pro CI/CD API Key (25 Deep AI Audits)</strong></div><div><a href="/#pro">Upgrade</a></div></section><section class="filters"><input id="search" placeholder="Search repos, owners, surfaces"><select id="grade"><option value="all">All grades</option><option>A</option><option>B</option><option>C</option><option>D</option><option>F</option></select><select id="surface"><option value="all">All surfaces</option><option value="mcp">MCP</option><option value="rules">Rules</option><option value="actions">Actions</option><option value="docker">Docker</option></select></section><section class="table-wrap"><table><thead><tr><th>Repo</th><th>Grade</th><th>Score</th><th>Scanned Surfaces</th><th>Findings</th><th>Badge</th></tr></thead><tbody id="rows">${DIRECTORY_AUDITS.map((a)=>`<tr data-search="${esc(`${a.repoSlug} ${(a.scannedSurfaces||[]).join(' ')}`.toLowerCase())}" data-grade="${esc(a.grade)}" data-surface="${esc((a.scannedSurfaces||[]).join(' '))}"><td><a href="/audit/${a.owner}/${a.repo}">${esc(a.repoSlug)}</a><div class="muted">${esc(a.snapshotLabel)}</div></td><td><span class="grade">${esc(a.grade)}</span></td><td>${a.score}</td><td>${(a.scannedSurfaces||[]).map((s)=>`<span class="surf">${esc(s)}</span>`).join('')}</td><td class="sev">C:${a.severityCounts.critical} H:${a.severityCounts.high} M:${a.severityCounts.medium} L:${a.severityCounts.low}</td><td><button class="copy" data-md="${esc(a.badgeMarkdown)}">Copy Badge Markdown</button></td></tr>`).join('')}</tbody></table></section><p class="muted">Generated ${esc(DIRECTORY_GENERATED_AT)} · snapshots are static and deterministic</p><script>const q=document.getElementById('search'),g=document.getElementById('grade'),s=document.getElementById('surface');const rows=[...document.querySelectorAll('#rows tr')];function run(){const qq=q.value.toLowerCase().trim(),gg=g.value,ss=s.value;for(const r of rows){const okQ=!qq||r.dataset.search.includes(qq);const okG=gg==='all'||r.dataset.grade===gg;const okS=ss==='all'||r.dataset.surface.includes(ss);r.hidden=!(okQ&&okG&&okS)}}q.addEventListener('input',run);g.addEventListener('change',run);s.addEventListener('change',run);document.querySelectorAll('.copy').forEach((b)=>b.addEventListener('click',()=>navigator.clipboard.writeText(b.dataset.md)));</script></main></body></html>`;
}
