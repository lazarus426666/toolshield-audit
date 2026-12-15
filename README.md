# ToolShield Audit

[![Release v1.3.0](https://img.shields.io/badge/release-v1.3.0-blue)](https://github.com/lazarus426666/toolshield-audit/releases/tag/v1.3.0)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](./LICENSE)
[![Live Web Scanner](https://img.shields.io/badge/live-web%20scanner-https%3A%2F%2Fapp.toolshield-audit.workers.dev-brightgreen)](https://app.toolshield-audit.workers.dev)

ToolShield Audit now highlights MCP auditing, the new AI Rules Scanner (`/rules`), and Security Guides for common agent-rule and prompt-injection risks.

## GitHub Action

Use the action to scan a file and upload SARIF to GitHub Code Scanning:

```yaml
name: ToolShield Audit
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run ToolShield Audit
        uses: lazarus426666/toolshield-audit@v1.3.0
        with:
          file: path/to/manifest.json
          fail-on: high
          format: sarif
          sarif-file: toolshield.sarif
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: toolshield.sarif
```

## CLI

```bash
node bin/toolshield-audit.mjs path/to/manifest.json --format markdown
node bin/toolshield-audit.mjs path/to/manifest.json --format json
node bin/toolshield-audit.mjs path/to/manifest.json --format sarif
node bin/toolshield-audit.mjs path/to/manifest.json --fail-on critical
```

Install globally:

```bash
npm i -g toolshield-audit
```

## MCP Server

Start the Model Context Protocol server over stdio:

```bash
toolshield-audit --mcp
```

### Claude Desktop

```bash
claude mcp add toolshield-audit -- toolshield-audit --mcp
```

### mcpServers JSON

```json
{
  "mcpServers": {
    "toolshield-audit": {
      "command": "toolshield-audit",
      "args": ["--mcp"]
    }
  }
}
```

Supported MCP tools:

- `audit_mcp_manifest`
- `audit_mcp_file`

## Live Web Scanner

Open the live scanner at:

https://app.toolshield-audit.workers.dev

It includes a free paste-and-scan UI, the AI Rules Scanner, and Security Guides.
