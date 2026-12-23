# ToolShield Audit

ToolShield Audit — MCP security scanner (audits MCP tool manifests / server configs for risky capabilities, prompt-injection surfaces, over-broad scopes).

## Install

Requires Node.js >=18.

Run:

```bash
npx -y toolshield-audit --mcp
```

No API key is needed for the free tools.

## MCP client config

```json
{"mcpServers":{"toolshield-audit":{"command":"npx","args":["-y","toolshield-audit","--mcp"]}}}
```

## Tools exposed

- `audit_mcp_manifest` — Audit an MCP manifest passed as an object or JSON string.
- `audit_mcp_file` — Audit a local JSON manifest file by file path.

For CLI scans, use:

```bash
npx toolshield-audit audit <file-or-url>
```

For CLI output formats, use `--format json` or `--format sarif`.

## Optional Pro upgrade

Deep audits and CI gating: https://app.toolshield-audit.workers.dev/#pro

## Verification

1. Run:

   ```bash
   npx -y toolshield-audit --version
   ```

   Expect: `1.14.32`

2. Start the MCP server and call `tools/list`.

   Expect the two tools:
   - `audit_mcp_manifest`
   - `audit_mcp_file`
