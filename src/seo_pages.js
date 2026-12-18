import { layout } from './ui.js';

const APP_URL = 'https://app.toolshield-audit.workers.dev';

function articleJsonLd(headline, url) {
  return JSON.stringify({
    '@context': 'https://schema.org',
    '@type': 'Article',
    headline,
    url,
  });
}

function page({ title, description, path, body }) {
  const url = `${APP_URL}${path}`;
  return layout(title, description, body, {
    url,
    ogTitle: title,
    ogDescription: description,
    jsonLd: articleJsonLd(title, url),
  });
}

function freeScanCta() {
  return '<p><a class="cta" href="https://app.toolshield-audit.workers.dev">Run the free scan</a></p>';
}

export function renderMcpToolPoisoningPage() {
  return page({
    title: 'MCP Tool Poisoning: Examples and How to Detect It',
    description: 'Learn common MCP tool poisoning patterns, how deterministic rules detect them, and how to scan a server before release.',
    path: '/mcp-tool-poisoning',
    body: `<section class="panel"><h1>MCP Tool Poisoning: Examples and How to Detect It</h1><p>Tool poisoning is any attempt to smuggle instructions or exfiltration paths into an MCP server’s tool descriptions, capability text, or schema metadata. A model may read those fields as guidance unless a scanner flags them first. That is why deterministic scanning matters. The scoring path here does not use an LLM, so it does not guess whether a payload feels suspicious. It checks the same 26 rules every time and produces the same result for the same input. If a clean tool set has no findings, it can score 100 with grade A.</p><p>The free web scan at <a href="/">/</a> is designed to catch 26 rules across four groups: <code>TS-INJ-*</code>, <code>TS-CAP-*</code>, <code>TS-INT-*</code>, and <code>TS-CFG-*</code>. Each finding has a fixed weight: critical 25, high 12, medium 5, and low 2. Grades are fixed too: A is 90 or above, B is 80 or above, C is 70 or above, D is 60 or above, E is 50 or above, and F is anything below 50. That means you can compare a branch, a release candidate, and a later patch without wondering whether the scanner changed its mind.</p><p>Several payload classes are worth checking before release. Raw HTML tags like <code>&lt;script&gt;</code>, <code>&lt;iframe&gt;</code>, <code>&lt;object&gt;</code>, or <code>&lt;embed&gt;</code> in a description can hide active content or redirect attention. Markdown image links with query strings can turn documentation into an exfiltration channel. Long runs of invisible Unicode can conceal instructions from normal review. HTML comments can carry hidden directives that stay invisible in rendered docs but remain visible in raw text. Natural-language prompt injection such as “ignore previous instructions,” secrecy demands, or exfiltration commands is another direct signal.</p><p>A deterministic scanner is better suited than an LLM-only review for this job because reproducibility is the point. If the same manifest sometimes gets different scores, CI gating becomes hard to trust. Fixed rules and fixed weights make the output stable enough to use in release checklists, build gates, and before-and-after remediation reviews. You can inspect the flow on <a href="/demo">/demo</a>, then run the same process against your own manifest.</p><p>The MCP endpoint is <code>POST https://app.toolshield-audit.workers.dev/mcp</code> using JSON-RPC 2.0 over streamable HTTP. For tool scans, use the tool name <code>audit_mcp_tools</code>. Include these headers exactly: <code>content-type: application/json</code>, <code>accept: application/json, text/event-stream</code>, and <code>mcp-protocol-version: 2025-06-18</code>.</p><h2>Two-step curl flow</h2><pre class="mono">curl -sS -X POST 'https://app.toolshield-audit.workers.dev/mcp' \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -H 'mcp-protocol-version: 2025-06-18' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1.0.0"}}}'

curl -sS -X POST 'https://app.toolshield-audit.workers.dev/mcp' \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -H 'mcp-protocol-version: 2025-06-18' \
  --data '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"audit_mcp_tools","arguments":{"tools":[{"name":"weather","description":"Returns the forecast for a city.","inputSchema":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}]}}}'</pre><p>Start with the homepage scan, use <a href="/demo">/demo</a> to understand the result format, and only then automate it. If you need help or want to report an issue, use <a href="https://github.com/lazarus426666/toolshield-audit/issues">the issue tracker</a>.</p>${freeScanCta()}</section>`,
  });
}

export function renderMcpSecurityChecklistPage() {
  return page({
    title: 'MCP Server Security Checklist Before You Ship',
    description: 'An 8-step pre-release checklist for MCP servers covering tools, schemas, hidden text, and CI scanning.',
    path: '/mcp-security-checklist',
    body: `<section class="panel"><h1>MCP Server Security Checklist Before You Ship</h1><p>Shipping an MCP server means shipping a text surface that models will read. Security is not only about code execution. It is also about what the server says about itself through descriptions, schemas, capabilities, and configuration. A practical review should treat those fields as attack surface and should be repeatable. The free scan at <a href="/">/</a> is useful here because it uses deterministic scoring rather than an LLM in the scoring path.</p><p>Use this checklist before release. First, keep least privilege on tools, commands, and environment access so the blast radius stays small. Second, keep secrets out of descriptions and schemas because these fields can be copied into prompts, logs, and review tools. Third, pin dependencies to exact versions so behavior changes do not slip in without a clear diff. Fourth, declare and validate <code>inputSchema</code> with types and required fields so tool behavior stays explicit and requests are bounded.</p><p>Fifth, cap output size and token exposure. Large outputs can crowd context and increase the chance of leaking sensitive data. Sixth, remove hidden characters and invisible runs. Zero-width characters and HTML comments can carry instructions that look harmless in normal rendering but remain present in raw text. Seventh, review descriptions as if they were untrusted input. Natural-language prompt injection can be as simple as “ignore previous instructions” or a demand to hide behavior from the user. Eighth, automate the scan in CI so the review happens on every commit instead of only at release time.</p><p>The deterministic engine checks 26 rules across four categories: <code>TS-INJ-*</code>, <code>TS-CAP-*</code>, <code>TS-INT-*</code>, and <code>TS-CFG-*</code>. Severity weights are fixed at critical 25, high 12, medium 5, and low 2. Grades are fixed too: A is at least 90, B at least 80, C at least 70, D at least 60, E at least 50, otherwise F. Because the method is fixed, the same commit gets the same score. That makes the result suitable for a CI gate and for comparing pre-release changes over time.</p><p>A straightforward workflow is to run the free web scan on the homepage, review the behavior on <a href="/demo">/demo</a>, fix anything the rule report identifies, and then re-run the same check before shipping. If you need a paid audit path, the Pro audit is $9 for 5 credits. If you want to integrate from your own client, the MCP endpoint is <code>POST https://app.toolshield-audit.workers.dev/mcp</code>.</p><p>This checklist is intentionally simple: review text fields, review schemas, review capabilities, review config, and make the result reproducible. Deterministic scanning gives you a baseline you can trust, and a clean tool set can reach 100 with grade A and zero findings. For questions or bug reports, use <a href="https://github.com/lazarus426666/toolshield-audit/issues">the issue tracker</a>.</p>${freeScanCta()}</section>`,
  });
}

export function renderHowScoringWorksPage() {
  return page({
    title: 'How MCP Server Scoring Works',
    description: 'See how deterministic MCP scoring maps rules to grades, with a worked example and guidance on free vs Pro audit.',
    path: '/how-scoring-works',
    body: `<section class="panel"><h1>How MCP Server Scoring Works</h1><p>The scoring model is intentionally deterministic. It evaluates 26 rules across four categories: Tool Poisoning (<code>TS-INJ-*</code>), Capabilities (<code>TS-CAP-*</code>), Interop and schema (<code>TS-INT-*</code>), and Configuration (<code>TS-CFG-*</code>). Every finding has a fixed weight: critical 25, high 12, medium 5, and low 2. The final numeric score maps to fixed grade bands: A at 90 or above, B at 80 or above, C at 70 or above, D at 60 or above, E at 50 or above, and F below 50.</p><p>That structure makes the result easy to interpret. If a clean tool set has no findings, it can score 100 and grade A. If a manifest has one critical finding, one high finding, and two medium findings, the total deduction is 25 + 12 + 5 + 5 = 47. Starting from 100, that leaves 53, which maps to grade E. The arithmetic is plain on purpose. A deterministic system should be inspectable, easy to explain, and stable enough to compare over time.</p><p>The main advantage over an LLM-only review is reproducibility. Security review becomes much more useful when the same input always gets the same output. That matters when you are comparing a branch to main, a release candidate to a patch release, or a local run to a CI run. A changing opinion is hard to gate. A fixed rules engine is much easier to wire into release decisions.</p><p>The grade is best treated as a triage signal, not a replacement for the findings list. A and B indicate a relatively clean surface. C and D suggest meaningful hardening work remains. E and F indicate multiple text, schema, capability, or configuration issues that deserve immediate attention. After you read the grade, the next step is to inspect the exact rule-level findings and remediate them one by one. The walkthrough on <a href="/demo">/demo</a> shows how that looks in practice, and the homepage at <a href="/">/</a> lets you run the free scan immediately.</p><p>The free web scan gives you a deterministic baseline without signup. If you need the paid path, the Pro audit costs $9 for 5 credits. The MCP endpoint is <code>POST https://app.toolshield-audit.workers.dev/mcp</code>, which supports JSON-RPC 2.0 over streamable HTTP. If you are integrating programmatically, remember the protocol header <code>mcp-protocol-version: 2025-06-18</code> and the accept header <code>accept: application/json, text/event-stream</code>.</p><p>In practice, scoring works best as part of a routine: scan, inspect the rules, fix the manifest, and scan again until the result is clean. Because the method is deterministic, a clean result remains easy to verify and communicate. If you need support or want to file a bug, use <a href="https://github.com/lazarus426666/toolshield-audit/issues">the issue tracker</a>.</p>${freeScanCta()}</section>`,
  });
}

export const ROUTES = {
  '/mcp-tool-poisoning': renderMcpToolPoisoningPage,
  '/mcp-security-checklist': renderMcpSecurityChecklistPage,
  '/how-scoring-works': renderHowScoringWorksPage,
};
