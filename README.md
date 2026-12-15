# ToolShield Audit

[![Release v1.4.0](https://img.shields.io/badge/release-v1.4.0-blue)](https://github.com/lazarus426666/toolshield-audit/releases/tag/v1.4.0)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](./LICENSE)
[![Live Web Scanner](https://img.shields.io/badge/live-web%20scanner-https%3A%2F%2Fapp.toolshield-audit.workers.dev-brightgreen)](https://app.toolshield-audit.workers.dev/audit/lazarus426666/toolshield-audit)

ToolShield Audit provides deterministic MCP tool scanning, AI rules scanning, one-click public GitHub repo scanning, and a live remote MCP server.

## Remote MCP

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


## v1.5.0 endpoints
- `/actions`
- `/guides/github-actions-security` and `/guides/github-actions-supply-chain`
- `/api/scan-actions`
- `/mcp`, `/mcp/rules`, `/mcp/actions`
- `/audit/:owner/:repo`
- `/badge/repo/:owner/:repo.svg`
