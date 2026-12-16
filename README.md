# ToolShield Audit

[![Release v1.8.0](https://img.shields.io/badge/release-v1.8.0-blue)](https://github.com/lazarus426666/toolshield-audit/releases/tag/v1.8.0)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](./LICENSE)
[![Live Web Scanner](https://img.shields.io/badge/live-web%20scanner-https%3A%2F%2Fapp.toolshield-audit.workers.dev-brightgreen)](https://app.toolshield-audit.workers.dev)

ToolShield Audit provides deterministic MCP tool scanning, AI rules scanning, one-click public GitHub repo scanning, and a live remote MCP server.

## Quickstart

```bash
npx github:lazarus426666/toolshield-audit ./manifest.json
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

Use the web UI quick-scan bar or call `POST /api/scan-repo` with:

```json
{"repo":"owner/repo"}
```

It validates `owner/repo`, fetches only allowlisted files from `raw.githubusercontent.com`, and returns a unified report compatible with checkout flows.

## Live Web Scanner

Open the live scanner at:

https://app.toolshield-audit.workers.dev

## v1.8.0 endpoints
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

Use `POST /api/checkout` with `tier: "single_9"`, `tier: "deep_19"`, or `tier: "bundle_49"` to buy a Pro API key, then activate it with `GET /api/pro/activate?session_id=...`. Activated keys can call `/api/pro/status` and `/api/pro/audit` for deterministic scans, AI remediation, and CI gating.
