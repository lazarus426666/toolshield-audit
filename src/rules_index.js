import { VERSION } from './version.js';
import { RULES as AGENT_RULES } from './rules_engine.js';
import { RULES as ACTION_RULES } from './actions_engine.js';

function mapAgentRule(rule) {
  return {
    id: rule.id,
    title: rule.title,
    severity: rule.severity,
    category: rule.category,
  };
}

function mapActionRule(rule) {
  return {
    id: rule.id,
    title: rule.title,
    severity: rule.severity,
    tags: ['github-actions'],
    remediation: rule.recommendation,
  };
}

export function buildRulesIndex() {
  const rules = [...AGENT_RULES.map(mapAgentRule), ...ACTION_RULES.map(mapActionRule)];
  return {
    name: 'toolshield-audit',
    version: VERSION,
    generated_rules: rules.length,
    rules,
  };
}
