# ToolShield Audit
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-lazarus426666-toolshield-audit-33010ae8/badge.svg)](https://www.tensorblock.co/mcp/servers/github-lazarus426666-toolshield-audit-33010ae8)


npm install -g toolshield-audit   # or: npx toolshield-audit ./mcp.json
Live web scanner (free): https://app.toolshield-audit.workers.dev/ · Pro pricing: https://app.toolshield-audit.workers.dev/pricing

[![npm version](https://img.shields.io/npm/v/toolshield-audit)](https://www.npmjs.com/package/toolshield-audit)
[![Listed in Awesome MCP Servers](https://sagargupta.online/awesome-mcp-servers/badge.svg)](https://github.com/Sagargupta16/awesome-mcp-servers)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](./LICENSE)
[![Live Web Scanner](https://img.shields.io/badge/live-web%20scanner-https%3A%2F%2Fapp.toolshield-audit.workers.dev-brightgreen)](https://app.toolshield-audit.workers.dev)
[![Glama](https://glama.ai/mcp/servers/lazarus426666/toolshield-audit/badges/score.svg)](https://glama.ai/mcp/servers/lazarus426666/toolshield-audit)
[![TensorBlock MCP Registry](https://mcp-index.tensorblock.co/v1/servers/github-lazarus426666-toolshield-audit-33010ae8/badge.svg)](https://mcp-index.tensorblock.co/v1/servers/github-lazarus426666-toolshield-audit-33010ae8)

Free live scanner (no signup): https://app.toolshield-audit.workers.dev/#free-scan
When to use: if you have an MCP tool manifest (mcp.json), agent rules file, GitHub Actions workflow, Dockerfile, or public repo you want checked, call the MCP server at https://app.toolshield-audit.workers.dev/mcp — the initialize response lists the call order.

| Free scanner | Pro audit |
| --- | --- |
| $0, no signup | $2 = 1 audit, $9 = 5 audits, $19 = 25, $49 = 100 |
| hosted static scan or local CLI scan | LLM-written analysis of findings |
| score, A–F grade, and findings | deeper analysis and remediation pack: markdown report, SARIF, suggested patch, CI workflow |
| none | API key issued after Stripe payment |

Paid plans: https://app.toolshield-audit.workers.dev/pricing

ToolShield Audit provides deterministic MCP tool scanning, AI rules scanning, one-click public GitHub repo scanning, and a live remote MCP server. Free access includes the live web scanner, CLI checks, GitHub repo audits, and the MCP endpoints listed below. Paid Pro access is for API key checkout flows and the /api/pro endpoints.

## Quickstart

```bash
npx toolshield-audit ./manifest.json
npx github:lazarus426666/toolshield-audit --mcp
```

Remote MCP URL:

```text
https://app.toolshield-audit.workers.dev/mcp
```

One-line config snippet:

```json
{"mcpServers":{"toolshield-audit":{"url":"https://app.toolshield-audit.workers.dev/mcp"}}}
```

```json
{"mcpServers":{"toolshield-audit":{"command":"npx","args":["-y","toolshield-audit","--mcp"]}}}
```

### Local and hosted MCP tools

- **Local stdio** (`npx -y toolshield-audit --mcp`, protocol `2024-11-05`): `audit_mcp_manifest` and `audit_mcp_file`, with no MCP annotations. Scans run locally. Confirm the path before calling `audit_mcp_file`; it can read any path the process can read.
- **Hosted `/mcp`**: `audit_mcp_tools`, `audit_agent_rules`, `audit_github_actions`, `audit_github_repo`, `audit_dockerfile`, `get_pro_checkout_link`, `pro_deep_audit`, and `claim_pro_key`. `/mcp/rules` and `/mcp/actions` each expose their corresponding scanner and `audit_github_repo`; `/mcp/docker` only exposes `audit_dockerfile`. The five scans do not modify their targets. Submitted content or public repository identifiers go to the Cloudflare Worker. Repository scans fetch supported public files from `raw.githubusercontent.com` and `api.github.com`.
- **Paid operations** are not read-only. Get explicit approval before creating a Stripe Checkout session, claiming and storing a Pro key, or spending a credit and sending the target and scan results (including findings and any source excerpts) to Azure OpenAI via `azureChat` (default model: `gpt-5.4-mini`). The client must obtain that approval; the server does not prompt for it. Without a key or paid session, `pro_deep_audit` creates a default $9 checkout. Hosted MCP checkout creation is limited to 4 requests per 5 minutes per IP.

Exit codes / SARIF: see "CLI" above. Free web scanner: https://app.toolshield-audit.workers.dev/ · Pro pricing: https://app.toolshield-audit.workers.dev/pricing

## Safety rating on Glama

See the [Glama MCP server directory](https://glama.ai/mcp/servers/lazarus426666/toolshield-audit).
ToolShield is listed there with a B rating.
The directory page provides the public server listing and badge.
Use it as a quick external reference alongside the project docs.

## GitHub Repo Scanner

Start here: open the live scanner at https://app.toolshield-audit.workers.dev and run a quick scan from the web UI, or use the CLI against a local manifest if you already have one.

To scan a public repo, use the hosted MCP tool `audit_github_repo` or call `POST /api/scan-repo` with:

```json
{"repo":"owner/repo"}
```

It validates `owner/repo`, fetches only allowlisted files from `raw.githubusercontent.com`, and returns a unified report compatible with checkout flows.

## Live Web Scanner

Open the live scanner at:

https://app.toolshield-audit.workers.dev

Try the [hosted AI rules scanner](https://app.toolshield-audit.workers.dev/rules) or see [Pro API pricing](#pro-cicd-api-keys).

[Compare all four tools](https://lazarus426666.github.io/)


## v1.14.31 endpoints
- `/actions`
- `/guides/github-actions-security` and `/guides/github-actions-supply-chain`
- `/api/scan-actions`
- `/mcp`, `/mcp/rules`, `/mcp/actions`
- `/audit/:owner/:repo`
- `/badge/repo/:owner/:repo.svg`

- `/api/pro/activate`
- `/api/pro/status`
- `/api/pro/audit`

## Pro CI/CD API Keys

**Pro audits from $2** (1, 5, 25, or 100 one-time audit credits — no subscription): [View pricing & checkout](https://app.toolshield-audit.workers.dev/pricing)

Paid Pro checkout uses `POST /api/checkout` with `tier: "entry_2"`, `tier: "single_9"` (default), `tier: "deep_19"`, or `tier: "bundle_49"` to buy a Pro API key.

| tier | Pro audits per pack | USD total | USD per audit if fully used |
| --- | ---: | ---: | ---: |
| `entry_2` | 1 | $2 | $2.00 |
| `single_9` | 5 | $9 | $1.80 |
| `deep_19` | 25 | $19 | $0.76 |
| `bundle_49` | 100 | $49 | $0.49 |

For 25 audits, one $19 pack costs $26 less than five $9 packs.

Then activate it with `GET /api/pro/activate?session_id=...`. Lost your key? POST session_id to /api/pro/recover (or use /pro/recover). Agents can also call the `claim_pro_key` MCP tool with the `session_id` from the checkout success URL to fetch the Pro API key programmatically, and the `#pro` panel now includes an Already paid? recovery box for pasting that session id if the redirect tab was lost. Activated keys can call `/api/pro/status` and `/api/pro/audit` for deterministic scans, AI remediation, and CI gating.

## Pro audit API

Use `Authorization: Bearer ts_live_...` on every Pro request.

```bash
curl -X POST https://app.toolshield-audit.workers.dev/api/pro/audit \
  -H "Authorization: Bearer ts_live_YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tools":[{"name":"weather","description":"Returns the forecast for a city","inputSchema":{"type":"object","properties":{"city":{"type":"string"}}}}]}' \
  -A "Mozilla/5.0"
```

Accepted request body shapes: `{"tools":[...]}`, `{"payload":{"tools":[...]}}`, and `{"server":{"tools":[...]}}`.
Field aliases accepted inside each tool include `name|toolName|title`, `description|desc`, and `inputSchema|input_schema|schema|jsonSchema`.
If `tools` is empty, `/api/pro/audit` returns HTTP 400 and does not spend a credit.
Python `urllib` clients should send a `Mozilla/5.0` User-Agent to avoid Cloudflare error 1010 on `workers.dev`.
Check remaining credits with `GET /api/pro/status` using the same Bearer key.

## Worker deployment price check

Use `node scripts/deploy-cf.mjs` to deploy the Worker with the Stripe price guard.
To validate the configured tier bindings without uploading anything, run
`node scripts/deploy-cf.mjs --check-prices` with a live `STRIPE_RESTRICTED_KEY`
that has read access to Prices. Direct `wrangler deploy` does not run this guard.

`TOOLSHIELD_SKIP_PRICE_CHECK=1` is only for offline unit tests that import
`deployWithValidatedPrices` and inject a mock `fetch`. The deploy CLI rejects
this setting; leave it unset for real validation and deployments.
