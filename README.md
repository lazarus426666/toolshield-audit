# ToolShield Audit

[![Release v1.13.0](https://img.shields.io/badge/release-v1.13.0-blue)](https://github.com/lazarus426666/toolshield-audit/releases/tag/v1.13.0)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](./LICENSE)
[![Live Web Scanner](https://img.shields.io/badge/live-web%20scanner-https%3A%2F%2Fapp.toolshield-audit.workers.dev-brightgreen)](https://app.toolshield-audit.workers.dev)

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

## GitHub Repo Scanner

Start here: open the live scanner at https://app.toolshield-audit.workers.dev and run a quick scan from the web UI, or use the CLI against a local manifest if you already have one.

Use the web UI quick-scan bar or call `POST /api/scan-repo` with:

```json
{"repo":"owner/repo"}
```

It validates `owner/repo`, fetches only allowlisted files from `raw.githubusercontent.com`, and returns a unified report compatible with checkout flows.

## Live Web Scanner

Open the live scanner at:

https://app.toolshield-audit.workers.dev

If you want the hosted AI rules scanner next, open https://app.toolshield-audit.workers.dev/rules. If you want paid checkout details next, jump to the Pro pricing section below.

## v1.13.0 endpoints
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

Paid Pro checkout uses `POST /api/checkout` with `tier: "single_9"`, `tier: "deep_19"`, or `tier: "bundle_49"` to buy a Pro API key. Pricing is 5 Pro audits for $9, 25 Pro audits for $19, or 100 Pro audits for $49. If fully used, that works out to about $1.80 per audit for the $9 pack, $0.76 per audit for the $19 pack, and $0.49 per audit for the $49 pack. Example: if you expect to run 25 audits, the $19 pack covers all 25 at about $0.76 each, while buying five $9 packs to reach 25 audits would cost $45 total. Then activate it with `GET /api/pro/activate?session_id=...`. Activated keys can call `/api/pro/status` and `/api/pro/audit` for deterministic scans, AI remediation, and CI gating.
