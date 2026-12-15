export const VERSION = "1.5.1";

function escapeHtml(value) {
  return String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function escapeXml(value) {
  return escapeHtml(value);
}

function shell({ title, description, path = '/', body }) {
  const canonical = `https://app.toolshield-audit.workers.dev${path}`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title><meta name="description" content="${escapeHtml(description)}"><link rel="canonical" href="${escapeHtml(canonical)}"><meta name="robots" content="index,follow"><style>:root{color-scheme:dark;--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;--muted:#8b949e;--blue:#1f6feb;--green:#22c55e;--lime:#84cc16;--amber:#f59e0b;--red:#ef4444}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.6 system-ui,sans-serif}a{color:#58a6ff;text-decoration:none}a:hover{text-decoration:underline}.wrap{max-width:1160px;margin:0 auto;padding:24px}.nav{display:flex;flex-wrap:wrap;gap:16px;align-items:center;padding:8px 0 28px}.brand{margin-right:auto;font-weight:700;color:var(--text)}.card{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:22px}.grid{display:grid;gap:24px}.hero{grid-template-columns:1.2fr .8fr}.two{grid-template-columns:repeat(2,minmax(0,1fr))}.actions{display:flex;gap:12px;flex-wrap:wrap}.btn{display:inline-flex;align-items:center;justify-content:center;padding:12px 18px;border-radius:10px;border:1px solid var(--blue);background:var(--blue);color:#fff;font-weight:600;cursor:pointer}.btn.alt{background:transparent;border-color:var(--line);color:var(--text)}textarea,pre{width:100%;border-radius:12px;border:1px solid var(--line);background:#0b0f14;color:var(--text);padding:14px}textarea{min-height:320px;font:14px/1.5 ui-monospace,monospace}pre,code{font:13px/1.5 ui-monospace,monospace;white-space:pre-wrap;word-break:break-word}.muted{color:var(--muted)}.pill{display:inline-block;padding:8px 14px;border-radius:999px;font-weight:700}.good{background:rgba(34,197,94,.14);color:#86efac}.warn{background:rgba(245,158,11,.14);color:#fcd34d}.bad{background:rgba(239,68,68,.14);color:#fca5a5}.finding{border-left:4px solid var(--red);padding-left:12px;margin:12px 0}.table{width:100%;border-collapse:collapse}.table th,.table td{padding:12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}@media(max-width:900px){.hero,.two{grid-template-columns:1fr}}</style></head><body><div class="wrap"><nav class="nav"><a class="brand" href="/">ToolShield Audit</a><a href="/">Home</a><a href="/rules">Rules</a><a href="/actions">Actions</a><a href="/guides/mcp-tool-poisoning">Guide: MCP</a><a href="/guides/cursorrules-security">Guide: Rules</a><a href="/guides/github-actions-supply-chain">Guide: Actions</a></nav>${body}</div></body></html>`;
}

const SAMPLE = `name: ci
on:
  pull_request_target:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: tj-actions/changed-files@v44
      - name: Dangerous echo
        run: echo "${'${{ github.event.issue.title }}'}" | bash`;

export function renderActionsPage() {
  const cli = `curl -s https://app.toolshield-audit.workers.dev/api/scan-actions \
  -H 'content-type: application/json' \
  -d @- <<'JSON'
{
  "yaml": ${JSON.stringify(SAMPLE)},
  "filename": ".github/workflows/ci.yml"
}
JSON`;
  return shell({ title: 'GitHub Actions Supply-Chain & Pinning Auditor', description: 'Audit GitHub Actions workflows for pull_request_target abuse, mutable actions, and script injection.', path: '/actions', body: `<section class="grid hero"><div class="card"><h1>GitHub Actions Supply-Chain &amp; Pinning Auditor</h1><p class="muted">Scan workflows for <code>pull_request_target</code>, <code>tj-actions/changed-files</code>, unpinned <code>@v4</code> refs, and <code>${escapeHtml('${{ github.event.issue.title }}')}</code> injection.</p><div class="actions"><a class="btn" href="#scan">Start live scan</a><a class="btn alt" href="/guides/github-actions-supply-chain">Read the guide</a></div></div><div class="card"><h2>Deep AI Fix &amp; Unified Patch</h2><p class="muted">Create a remediation report with unified patch guidance.</p><div class="actions"><button class="btn" data-tier="deep_19" data-scan-type="actions">$19 Deep AI Fix</button><button class="btn alt" data-tier="bundle_49" data-scan-type="actions">$49 Team 5-Pack</button></div></div></section><section id="scan" class="grid two" style="margin-top:24px"><div class="card"><h2>Sample vulnerable workflow</h2><textarea id="workflow-input">${escapeHtml(SAMPLE)}</textarea><div class="actions"><button id="scan-actions" class="btn">Live scan workflow</button><button id="copy-sample" class="btn alt">Copy sample</button></div></div><div class="card"><h2>Live results</h2><div id="results" class="muted">Run the scan to see score, grade, and findings.</div></div></section><section class="grid two" style="margin-top:24px"><div class="card"><h2>CLI snippet</h2><pre id="cli-snippet">${escapeHtml(cli)}</pre><button class="btn alt copy-target" data-target="cli-snippet">Copy CLI</button></div><div class="card"><h2>Action snippet</h2><pre id="action-snippet">- name: Audit workflow risk
  run: |
    curl -s https://app.toolshield-audit.workers.dev/api/scan-actions \
      -H 'content-type: application/json' \
      -d '{"yaml":"...","filename":".github/workflows/ci.yml"}'</pre><button class="btn alt copy-target" data-target="action-snippet">Copy step</button></div></section><script>const q=(s)=>document.querySelector(s);async function copy(t){try{await navigator.clipboard.writeText(t)}catch{}}q('#copy-sample').onclick=()=>copy(q('#workflow-input').value);document.querySelectorAll('.copy-target').forEach((b)=>b.onclick=()=>copy(document.getElementById(b.dataset.target).textContent));q('#scan-actions').onclick=async()=>{const out=q('#results');out.textContent='Scanning...';const res=await fetch('/api/scan-actions',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({yaml:q('#workflow-input').value,filename:'.github/workflows/ci.yml'})});const data=await res.json();const findings=Array.isArray(data.findings)?data.findings:[];out.innerHTML='<p><strong>Score:</strong> '+data.score+'/100 <strong>Grade:</strong> '+data.grade+'</p>'+(findings.length?findings.map((f)=>'<div class="finding"><strong>'+f.ruleId+'</strong> '+f.severity+'<br>'+(f.message||f.title)+'</div>').join(''):'<p>No findings.</p>')};document.querySelectorAll('[data-tier]').forEach((b)=>b.onclick=async()=>{const res=await fetch('/api/checkout',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({tier:b.dataset.tier,scan_type:b.dataset.scanType,payload:q('#workflow-input').value,projectName:'github-actions-workflow'})});const data=await res.json();if(data.checkoutUrl) location.href=data.checkoutUrl;});</script>` });
}

export function renderActionsGuidePage() {
  return shell({ title: 'GitHub Actions supply-chain security guide', description: 'Hardening guide for SHA pinning, pull_request_target safety, and least-privilege permissions.', path: '/guides/github-actions-supply-chain', body: `<article class="card"><h1>GitHub Actions supply-chain security guide</h1><p class="muted">Learn how to pin <code>tj-actions/changed-files</code>, avoid mutable refs, stop <code>pull_request_target</code> script injection, and restrict <code>permissions:</code>.</p><h2>Pin actions to a commit SHA</h2><p>Mutable refs such as <code>@v4</code> can drift. Pin third-party actions to a full 40-character commit SHA.</p><pre>uses: tj-actions/changed-files@&lt;full_commit_sha&gt;</pre><h2>Do not trust <code>pull_request_target</code> input</h2><p>This trigger runs with base-repository context. Never splice untrusted issue titles, comments, or PR metadata directly into shell commands.</p><pre>run: echo "$TITLE"
env:
  TITLE: \${{ github.event.issue.title }}</pre><h2>Use least privilege</h2><pre>permissions:
  contents: read
  pull-requests: read</pre><p><a href="/actions">Run the GitHub Actions auditor</a>.</p></article>` });
}

function gradeClass(grade) {
  return ['A', 'B'].includes(grade) ? 'good' : grade === 'C' ? 'warn' : 'bad';
}

export function renderRepoAuditPage({ owner, repo, score, grade, findings, scannedFiles, cached }) {
  const badge = `[![ToolShield Score](https://app.toolshield-audit.workers.dev/badge/repo/${owner}/${repo}.svg)](https://app.toolshield-audit.workers.dev/audit/${owner}/${repo})`;
  const rows = (findings || []).length ? findings.map((f) => `<tr><td>${escapeHtml(f.ruleId || '')}</td><td>${escapeHtml(f.severity || '')}</td><td>${escapeHtml(f.file || f.filename || '')}</td><td>${escapeHtml(f.message || f.title || '')}</td><td>${escapeHtml(f.recommendation || '')}</td></tr>`).join('') : '<tr><td colspan="5">No findings.</td></tr>';
  return shell({ title: `Repo audit: ${owner}/${repo}`, description: `Security scorecard for ${owner}/${repo}.`, path: `/audit/${owner}/${repo}`, body: `<section class="grid hero"><div class="card"><h1>${escapeHtml(owner)}/${escapeHtml(repo)}</h1><p class="muted">Security Scorecard across allowlisted repo files and workflow files.</p><p><span class="pill ${gradeClass(grade)}">Grade ${escapeHtml(grade)} ${escapeHtml(score)}/100</span>${cached ? ' <span class="muted">cached</span>' : ''}</p></div><div class="card"><h2>Deep AI Fix &amp; Unified Patch</h2><div class="actions"><button class="btn" data-tier="deep_19" data-owner="${escapeHtml(owner)}" data-repo="${escapeHtml(repo)}">$19 Deep AI Fix</button><button class="btn alt" data-tier="bundle_49" data-owner="${escapeHtml(owner)}" data-repo="${escapeHtml(repo)}">$49 Team 5-Pack</button></div></div></section><section class="grid two" style="margin-top:24px"><div class="card"><h2>README badge</h2><pre id="badge-snippet">${escapeHtml(badge)}</pre><button id="copy-badge" class="btn alt">Copy badge snippet</button></div><div class="card"><h2>Files scanned</h2><ul>${(scannedFiles || []).map((f) => `<li><code>${escapeHtml(f)}</code></li>`).join('') || '<li>None</li>'}</ul></div></section><section class="card" style="margin-top:24px"><h2>Findings</h2><table class="table"><thead><tr><th>Rule</th><th>Severity</th><th>File</th><th>Finding</th><th>Recommendation</th></tr></thead><tbody>${rows}</tbody></table></section><script>async function copy(t){try{await navigator.clipboard.writeText(t)}catch{}}document.getElementById('copy-badge').onclick=()=>copy(document.getElementById('badge-snippet').textContent);document.querySelectorAll('[data-tier]').forEach((b)=>b.onclick=async()=>{const res=await fetch('/api/checkout',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({tier:b.dataset.tier,scan_type:'repo',payload:b.dataset.owner+'/'+b.dataset.repo,projectName:b.dataset.owner+'/'+b.dataset.repo})});const data=await res.json();if(data.checkoutUrl) location.href=data.checkoutUrl;});</script>` });
}

export function renderBadgeSvg({ score, grade, label = 'ToolShield' }) {
  const safeLabel = escapeXml(label);
  const safeGrade = escapeXml(String(grade || 'A'));
  const scoreText = `${safeGrade} ${Number(score || 0)}/100`;
  const color = Number(score) >= 90 ? '#22c55e' : Number(score) >= 80 ? '#84cc16' : Number(score) >= 70 ? '#f59e0b' : '#ef4444';
  const left = Math.max(82, safeLabel.length * 7 + 20);
  const right = Math.max(74, scoreText.length * 7 + 20);
  const width = left + right;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="20" role="img" aria-label="${safeLabel}: ${scoreText}"><linearGradient id="b" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".08"/><stop offset="1" stop-opacity=".08"/></linearGradient><clipPath id="r"><rect width="${width}" height="20" rx="3" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="${left}" height="20" fill="#1f2937"/><rect x="${left}" width="${right}" height="20" fill="${color}"/><rect width="${width}" height="20" fill="url(#b)"/></g><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="${left / 2}" y="15">${safeLabel}</text><text x="${left + right / 2}" y="15">${scoreText}</text></g></svg>`;
}
