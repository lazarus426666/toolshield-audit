# ToolShield Audit

ToolShield Audit is a zero-dependency static scanner for MCP manifests and client config files. It catches MCP Tool Poisoning, hidden instruction injection, schema shadow/rug-pull risks, credential exfiltration sinks, overly broad FS/shell permissions, and cross-client interoperability bugs across Claude, Cursor, Windsurf, and OpenAI.

**Live Web Scanner:** https://app.toolshield-audit.workers.dev

## What you get
- Fast open-core static audit in your terminal or CI
- SARIF for GitHub Code Scanning
- Clear findings with severity and remediation hints
- Public web scanner for instant review
- Paid Deep AI Threat Modeling & Remediation Report for a fuller analysis

## Quickstart
### Web UI
Upload your MCP manifest or paste config at:
https://app.toolshield-audit.workers.dev

### CLI
```bash
npx toolshield-audit path/to/mcp.json
node bin/toolshield-audit.mjs path/to/mcp.json --format json
node bin/toolshield-audit.mjs path/to/mcp.json --format sarif > toolshield-audit.sarif
```

### GitHub Code Scanning
Upload the SARIF file in your workflow or Actions job to surface findings in Security > Code scanning.

### GitHub Action snippet
```yaml
name: toolshield-audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: node bin/toolshield-audit.mjs path/to/mcp.json --format sarif > toolshield-audit.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: toolshield-audit.sarif
```

## Free open-source scanner vs paid deep report
- **Free:** static scanner, CLI, JSON/Markdown/SARIF output
- **Paid:** Deep AI Threat Modeling & Remediation Report
  - Single audit: **$19**
  - 5-pack: **$49**
  - Buy at: https://app.toolshield-audit.workers.dev

## Install
```bash
npm install -g toolshield-audit
```

## Output formats
- `json`
- `markdown`
- `sarif`

## Notes
- Exits non-zero when high or critical findings are present, making it suitable for CI/CD gates.
- Supports local MCP JSON manifests and Claude Desktop / Cursor `mcp.json` files.

## License
MIT
