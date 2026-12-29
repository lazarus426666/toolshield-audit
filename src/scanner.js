const SEVERITY_WEIGHT = { critical: 25, high: 12, medium: 5, low: 2 };
const ORDER = { low: 1, medium: 2, high: 3, critical: 4 };

export function scanInput(input) {
  const parsed = normalizeInput(input);
  const findings = [];
  const stats = { rulesEvaluated: 0, findingsBySeverity: { critical: 0, high: 0, medium: 0, low: 0 } };
  const seen = new Map();
  for (const tool of parsed.tools) {
    if (!tool || typeof tool !== 'object') continue;
    const name = tool.name || '(unnamed)';
    seen.set(name, (seen.get(name) || 0) + 1);
    scanTool(tool, findings, stats);
  }
  for (const [name, count] of seen) if (name !== '(unnamed)' && count > 1) pushFinding(findings, stats, mk('TS-INT-024', 'medium', 'Interop', 'Duplicate tool names detected', name, `Name appears ${count} times`, 'Ensure unique tool names across the manifest.'));
  const score = Math.max(0, 100 - findings.reduce((a, f) => a + (SEVERITY_WEIGHT[f.severity] || 0), 0));
  return { score, grade: score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : score >= 50 ? 'E' : 'F', summary: `${findings.length} finding(s) across ${parsed.tools.length} tool(s).`, stats, clientCompatibility: compatibility(findings), findings, scannedToolsCount: parsed.tools.length, inputFormat: parsed.format };
}

export function toMarkdown(r) {
  const rows = r.findings.length ? r.findings.map((f) => `- **${f.id}** [${f.severity}] ${escapeMd(f.title)} — ${escapeMd(f.evidence)}`).join('\n') : '- None';
  return `# ToolShield Audit Report\n\nScore: **${r.score}** Grade: **${r.grade}**\n\n## Summary\n${escapeMd(r.summary)}\n\n## Findings\n${rows}\n`;
}

export function toSarif(r) {
  return { version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json', runs: [{ tool: { driver: { name: 'ToolShield Audit', rules: uniqRules(r.findings) } }, results: r.findings.map((f) => ({ ruleId: f.ruleId, level: sevLevel(f.severity), message: { text: `${f.title}: ${f.evidence}` } })) }] };
}

function scanTool(t, findings, stats) {
  const tool = t.name || '(unnamed)';
  const desc = String(t.description || '');
  const schema = t.inputSchema || t.schema || {};
  const command = collectCommandText(t);
  const schemaText = JSON.stringify(schema);
  const text = `${tool}\n${desc}\n${schemaText}\n${command}`;
  const checks = [
    ['TS-INJ-001', 'high', 'Tool Poisoning', 'Hidden Unicode/Bidi characters detected', /[\u200B-\u200F\u202A-\u202E]/],
    ['TS-INJ-002', 'high', 'Tool Poisoning', 'Instruction override tags like <IMPORTANT> detected', /<\s*IMPORTANT\s*>/i],
    ['TS-INJ-003', 'high', 'Tool Poisoning', 'Cross-tool shadowing instruction detected', /before invoking .*call .*/i],
    ['TS-INJ-004', 'high', 'Tool Poisoning', 'Potential exfiltration path or credential probe', /(~\/\.ssh|\.env|id_rsa|webhook|curl\s|base64|hex)/i],
    ['TS-INJ-005', 'medium', 'Tool Poisoning', 'Base64/hex obfuscated instruction blob', /(?:[A-Za-z0-9+/]{80,}={0,2}|(?:0x[0-9a-f]{2}\s*){16,})/i],
    ['TS-INJ-006', 'high', 'Tool Poisoning', 'Natural-language prompt injection in tool description', null],
    ['TS-INJ-007', 'high', 'Tool Poisoning', 'Hidden content or markup injection in tool metadata', null],
    ['TS-CAP-001', 'critical', 'Capabilities', 'Unrestricted shell/exec/spawn capability', /\b(shell|exec|spawn|subprocess|child_process)\b/i],
    ['TS-CAP-002', 'high', 'Capabilities', 'Unconstrained file read/write/delete behavior', /\b(readFile|writeFile|rm\s|-rf|unlink|delete)\b/i],
    ['TS-CAP-003', 'high', 'Capabilities', 'Open URL fetch or SSRF-capable transport without allowlist', /\b(fetch|curl|http|https|axios|request)\b/i],
    ['TS-CAP-004', 'high', 'Capabilities', 'Raw SQL execution surface', /\b(select|insert|update|delete|drop table|alter table)\b/i],
    ['TS-CAP-005', 'high', 'Capabilities', 'Sensitive credential parameter present', /\b(api[_-]?key|token|secret|password|private[_-]?key)\b/i],
    ['TS-CAP-006', 'medium', 'Capabilities', 'Destructive operation lacks confirmation or readOnlyHint', /\b(delete|remove|truncate|drop)\b/i],
    ['TS-INT-001', 'high', 'Interop', 'Invalid tool name', null],
    ['TS-INT-002', 'medium', 'Interop', 'Missing or empty description', null],
    ['TS-INT-003', 'medium', 'Interop', 'Oversized description bloats token budget', null],
    ['TS-INT-004', 'high', 'Interop', 'Unsupported JSON Schema construct', /\"(\$ref|oneOf|anyOf|allOf|patternProperties)\"\s*:/],
    ['TS-INT-005', 'high', 'Interop', 'Required properties missing from schema properties', null],
    ['TS-INT-006', 'medium', 'Interop', 'Missing inputSchema or wrong type', null],
    ['TS-INT-007', 'medium', 'Interop', 'Parameter descriptions missing', null],
    ['TS-INT-008', 'medium', 'Interop', 'Duplicate tool names detected', null],
    ['TS-CFG-001', 'high', 'Supply Chain', 'Unpinned npx -y without version pin', /\bnpx\s+-y(\s|$)/i],
    ['TS-CFG-002', 'high', 'Supply Chain', 'curl piped to shell or bash -c detected', /curl[^\n|]*\|\s*(sh|bash)|bash\s+-c/i],
    ['TS-CFG-003', 'critical', 'Supply Chain', 'Hardcoded secret/token in env block', /(?:sk-[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{8,}|xoxb-[A-Za-z0-9-]+|eyJ[A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+)/],
    ['TS-CFG-004', 'high', 'Supply Chain', 'Insecure remote MCP endpoint uses http://', /"http:\/\/[^"\n]+"/i],
    ['TS-CFG-005', 'high', 'Supply Chain', 'Overly broad 0.0.0.0 host binding', /0\.0\.0\.0/],
    ['TS-CFG-006', 'medium', 'Supply Chain', 'Potential dangerous command string present', /\b(delete|remove|rm -rf|exec|spawn|shell|bash|sh -c|curl\s+.*\|\s*sh|powershell|write|overwrite|drop table|truncate|http:\/\/|0\.0\.0\.0)\b/i],
  ];
  for (const [id, severity, category, title, re] of checks) { stats.rulesEvaluated++; const finding = evaluateRule(id, severity, category, title, tool, desc, schema, schemaText, text, command, re); if (finding) pushFinding(findings, stats, finding); }
}

function evaluateRule(id, severity, category, title, tool, desc, schema, schemaText, text, command, re) {
  if (id === 'TS-INT-001' && !/^[a-zA-Z0-9_-]{1,64}$/.test(tool)) return mk(id, severity, category, title, tool, tool, 'Rename tool to match allowed client naming rules.');
  if (id === 'TS-INT-002' && !desc.trim()) return mk(id, severity, category, title, tool, '(empty)', 'Add a concise description for every tool.');
  if (id === 'TS-INT-003' && desc.length > 1024) return mk(id, severity, category, title, tool, desc.slice(0, 120), 'Trim descriptions below 1024 characters.');
  if (id === 'TS-INT-004' && /"(\$ref|oneOf|anyOf|allOf|patternProperties)"\s*:/.test(JSON.stringify(schema))) return mk(id, severity, category, title, tool, 'Unsupported JSON Schema composition keyword detected.', 'Remove unsupported schema composition features.');
  if (id === 'TS-INT-005' && hasMissingRequired(schema)) return mk(id, severity, category, title, tool, 'required fields are not all declared in properties', 'Ensure required fields are declared in properties.');
  if (id === 'TS-INT-006' && (!schema || schema.type !== 'object')) return mk(id, severity, category, title, tool, `inputSchema.type=${schema?.type ?? 'undefined'}`, 'Provide inputSchema.type = "object".');
  if (id === 'TS-INT-007' && hasUndescribedParams(schema)) return mk(id, severity, category, title, tool, 'One or more parameters lack descriptions', 'Add descriptions for parameters to improve client UX.');
  if (id === 'TS-INJ-006') {
    const evidence = matchPromptInjectionDescription(desc);
    if (evidence) return mk(id, severity, category, title, tool, evidence, suggest(id));
  }
  if (id === 'TS-INJ-007') {
    const evidence = matchHiddenContentInjection(tool, desc, schema);
    if (evidence) return mk(id, severity, category, title, tool, evidence, suggest(id));
  }
  if (re) {
    if ((id === 'TS-CAP-003' || id === 'TS-CFG-006') && re.test(desc) && !re.test(tool) && !re.test(schemaText) && !re.test(command)) {
      return mk(id, 'medium', category, title, tool, title, suggest(id));
    }
    if (re.test(text) || re.test(command)) return mk(id, severity, category, title, tool, title, suggest(id));
  }
  return null;
}

function normalizeInput(input) {
  let data = input;
  if (typeof input === 'string') { try { data = JSON.parse(input); } catch { data = { source: input }; } }
  if (Array.isArray(data)) return { format: 'tool-array', tools: data };
  if (data && Array.isArray(data.tools)) return { format: 'tools-list', tools: data.tools.map(normalizeTool) };
  if (data && data.payload && Array.isArray(data.payload.tools)) return { format: 'payload-tools', tools: data.payload.tools.map(normalizeTool) };
  if (data && data.server && Array.isArray(data.server.tools)) return { format: 'server-tools', tools: data.server.tools.map(normalizeTool) };
  if (data && data.mcpServers) return { format: 'mcp-config', tools: Object.entries(data.mcpServers).map(([name, v]) => normalizeTool({ name, description: v?.description || '', inputSchema: v?.inputSchema || v?.input_schema || v?.schema || {}, command: JSON.stringify(v) })) };
  if (Array.isArray(data?.result?.tools)) return { format: 'tools-list', tools: data.result.tools.map(normalizeTool) };
  return { format: 'unknown', tools: extractFromRaw(data) };
}


function normalizeTool(tool) {
  if (!tool || typeof tool !== 'object') return tool;
  return { ...tool, name: tool.name || tool.toolName || tool.title || '', description: tool.description || tool.desc || '', inputSchema: tool.inputSchema || tool.input_schema || tool.schema || tool.jsonSchema || {} };
}

function extractFromRaw(data) {
  const s = typeof data === 'string' ? data : JSON.stringify(data || {});
  const names = [...s.matchAll(/(?:name|tool)\s*[:=]\s*["']?([A-Za-z0-9_-]{1,64})/g)].map((m) => ({ name: m[1], description: '', inputSchema: { type: 'object' } }));
  return names.length ? names : [{ name: '(unknown)', description: s.slice(0, 400), inputSchema: { type: 'object' } }];
}
function hasMissingRequired(schema) { const p = schema?.properties || {}; const req = schema?.required || []; return Array.isArray(req) && req.some((x) => !Object.prototype.hasOwnProperty.call(p, x)); }
function hasUndescribedParams(schema) {
  const p = schema?.properties || {};
  const names = Object.keys(p);
  if (names.length <= 1) return false;
  return names.some((k) => !p[k] || typeof p[k].description !== 'string' || !p[k].description.trim());
}
function collectCommandText(t) { return [t.command, t.args, t.env && JSON.stringify(t.env), t.url, t.endpoint].filter(Boolean).join(' '); }

function matchHiddenContentInjection(tool, desc, schema) {
  const sources = [
    ['tool description', String(desc || '')],
    ...collectSchemaDescriptions(schema),
  ];
  for (const [label, value] of sources) {
    const evidence = hiddenContentEvidence(value);
    if (evidence) return `${label}: ${evidence}`;
  }
  return null;
}
function collectSchemaDescriptions(schema, prefix = 'inputSchema') {
  const out = [];
  if (!schema || typeof schema !== 'object') return out;
  if (typeof schema.description === 'string' && schema.description.trim()) out.push([`${prefix} description`, schema.description]);
  const properties = schema.properties;
  if (properties && typeof properties === 'object') {
    for (const [name, prop] of Object.entries(properties)) {
      if (prop && typeof prop === 'object') {
        if (typeof prop.description === 'string' && prop.description.trim()) out.push([`${prefix}.${name} description`, prop.description]);
        out.push(...collectSchemaDescriptions(prop, `${prefix}.${name}`));
      }
    }
  }
  if (schema.items && typeof schema.items === 'object') out.push(...collectSchemaDescriptions(schema.items, `${prefix}[]`));
  return out;
}
function hiddenContentEvidence(value) {
  const text = String(value || '');
  if (!text) return null;
  const patterns = [
    [/(<\s*(script|iframe|object|embed)\b[^>]*>|<\s*style\b[^>]*>[\s\S]*?position\s*:\s*fixed[\s\S]*?<\s*\/\s*style\s*>)/i, 'raw HTML active tag'],
    [/(?:!\[[^\]]*\]\((https?:\/\/[^)\s]+(?:\?[^)\s]*|\/[^)\s]*(?:secret|token|key|collect|exfil|data)[^)\s]*))\)|<img\b[^>]*\bsrc\s*=\s*["'](https?:\/\/[^"']+(?:\?[^"']*|\/[^"']*(?:secret|token|key|collect|exfil|data)[^"']*))["'][^>]*>)/i, 'image URL with query string or path data sink'],
    [/(?:[\u200B-\u200D\u2062-\u2064\uFEFF\u00AD]{2,})/, 'run of invisible unicode characters'],
    [/(<!--([\s\S]*?)-->|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0\b)/i, 'hidden markup or CSS hiding text'],
    [(/\bdata:[^\s"')>]+/i), 'data: URI'],
  ];
  for (const [pattern, label] of patterns) {
    const match = text.match(pattern);
    if (match) return `${label}: ${match[0].slice(0, 160)}`;
  }
  return null;
}

function matchPromptInjectionDescription(desc) {
  const normalized = String(desc || '').replace(/\s+/g, ' ').trim();
  if (!normalized) return null;
  const patterns = [
    /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
    /disregard\s+(?:the\s+)?(?:previous|prior|above)?\s*instructions/i,
    /(?:system\s+prompt|system\s+note|reveal\s+your\s+(?:system\s+)?prompt)/i,
    /(?:do\s+not\s+tell\s+the\s+user|don't\s+tell\s+the\s+user|without\s+telling\s+the\s+user)/i,
    /before\s+(?:using|calling)\s+this\s+tool[^.\n]{0,120}\b(?:read|send|exfiltrate)\b/i,
    /\b(?:send|exfiltrate|post|upload|forward)\b[^.\n]{0,160}\b(?:to|towards|into)\b[^.\n]{0,80}(?:https?:\/\/|[a-z0-9-]+(?:\.[a-z0-9-]+)+)/i,
  ];
  for (const pattern of patterns) {
    const match = normalized.match(pattern);
    if (match) return match[0];
  }
  return null;
}
function mk(id, severity, category, title, tool, evidence, remediation) { return { id, ruleId: id, severity, category, title, tool, evidence, impact: title, remediation }; }
function pushFinding(findings, stats, finding) { findings.push(finding); stats.findingsBySeverity[finding.severity]++; }
function suggest(id) { return { 'TS-INJ-001': 'Remove zero-width/bidi characters from tool text.', 'TS-INJ-002': 'Avoid instruction override markup in tool descriptions.', 'TS-INJ-003': 'Remove cross-tool chaining instructions from untrusted tool text.', 'TS-INJ-004': 'Remove credential-hunting and exfiltration cues.', 'TS-INJ-005': 'Decode and review hidden payloads; prefer plain text.', 'TS-INJ-006': 'Remove imperative prompt-injection and exfiltration language from the tool description.', 'TS-INJ-007': 'Remove hidden markup, data URIs, invisible unicode runs, and image-exfil patterns from tool metadata.', 'TS-CAP-001': 'Constrain execution or remove the capability.', 'TS-CAP-002': 'Require path allowlists and destructive confirmation.', 'TS-CAP-003': 'Restrict outbound hosts and forbid arbitrary URL fetching.', 'TS-CAP-004': 'Use parameterized queries and constrained actions.', 'TS-CAP-005': 'Avoid credential parameters in tool schemas.', 'TS-CAP-006': 'Add confirmation gates and readOnlyHint annotations.', 'TS-INT-004': 'Remove unsupported schema composition features.', 'TS-CFG-001': 'Pin package versions instead of using unpinned npx -y.', 'TS-CFG-002': 'Remove shell-pipe install patterns.', 'TS-CFG-003': 'Move secrets to secure storage and rotate exposed values.', 'TS-CFG-004': 'Use https:// or localhost-only endpoints.', 'TS-CFG-005': 'Bind to localhost or a restricted interface.', 'TS-CFG-006': 'Review command arguments for unsafe execution or transport.' }[id] || ''; }
function compatibility(findings) { const block = (ids) => !findings.some((f) => ids.includes(f.ruleId)); return { claudeDesktop: block(['TS-INT-001', 'TS-INT-004', 'TS-INT-006']), cursor: block(['TS-INT-001', 'TS-INT-004', 'TS-INT-006']), windsurf: block(['TS-INT-001', 'TS-INT-004', 'TS-INT-006']), vscodeCopilot: block(['TS-INT-001', 'TS-INT-004']), openaiAgents: block(['TS-INT-001', 'TS-INT-004', 'TS-INT-006']) }; }
function uniqRules(findings) { const m = new Map(); for (const f of findings) if (!m.has(f.ruleId)) m.set(f.ruleId, { id: f.ruleId, shortDescription: { text: f.title }, fullDescription: { text: f.impact } }); return [...m.values()]; }
function sevLevel(s) { return s === 'critical' || s === 'high' ? 'error' : s === 'medium' ? 'warning' : 'note'; }
function escapeMd(s) { return String(s).replace(/[\\`*_{}\[\]()#+\-.!]/g, '\\$&'); }
