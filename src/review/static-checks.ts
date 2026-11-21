import { parse } from 'acorn';
import type { Node } from 'acorn';
import { full } from 'acorn-walk';
import { ReviewError } from '../errors.js';
import type { DeploymentConfig } from './target.js';
import type { Finding } from './contracts.js';
import { locallyBoundCalls } from './javascript-scope.js';

type SyntaxNode = Node & {
  name?: string; value?: unknown; callee?: SyntaxNode; arguments?: SyntaxNode[];
  id?: SyntaxNode; params?: SyntaxNode[]; param?: SyntaxNode;
  local?: SyntaxNode; properties?: SyntaxNode[]; elements?: (SyntaxNode | null)[];
  left?: SyntaxNode; argument?: SyntaxNode; expressions?: SyntaxNode[];
};

function finding(id: string, cwe: string, severity: Finding['severity'], evidence: Record<string, unknown>, remediation: string): Finding {
  return { id, aliases: [cwe], kind: 'static_rule', confidence: 'risk_indicator', severity,
    severity_basis: 'Severity of the observed risky construct; exploitability and input provenance are not established.',
    evidence: [{ ...evidence, rule_version: id.startsWith('JS-') ? '2' : '1', reference: `https://cwe.mitre.org/data/definitions/${cwe.slice(4)}.html` }], remediation };
}

export function checkJavaScript(code: string): Finding[] {
  let tree: Node;
  try { tree = parse(code, { ecmaVersion: 2024, sourceType: 'script', locations: true }); }
  catch { throw new ReviewError('unsupported_syntax', 'Supply valid JavaScript in script syntax (ECMAScript 2024). TypeScript, JSX and ES module syntax are not supported by this rule set.', 422); }
  const bound = locallyBoundCalls(tree);
  const findings: Finding[] = [];
  full(tree, (raw) => {
    const node = raw as SyntaxNode;
    if (!['CallExpression', 'NewExpression'].includes(node.type) || node.callee?.type !== 'Identifier') return;
    const name = node.callee.name;
    if (!name || !['eval', 'Function'].includes(name) || bound.has(node)) return;
    if (name === 'eval' && node.type !== 'CallExpression') return;
    const args = node.arguments ?? [];
    const body = name === 'eval' ? args[0] : args[args.length - 1];
    if (!body || body.type === 'Literal' || (body.type === 'TemplateLiteral' && !body.expressions?.length)) return;
    const line = node.loc!.start.line; const column = node.loc!.start.column + 1;
    findings.push(finding(`${name === 'eval' ? 'JS-DYNAMIC-EVAL' : 'JS-DYNAMIC-FUNCTION'}:${line}:${column}`, 'CWE-95', 'high', {
      rule_id: name === 'eval' ? 'JS-DYNAMIC-EVAL' : 'JS-DYNAMIC-FUNCTION', line, column,
      observed: `Unshadowed ${name} receives a non-literal code expression.`,
      limitation: 'This is a review indicator, not proof of attacker-controlled data. No code was run and no full data-flow analysis was performed.',
    }, 'Replace dynamic code execution with a parser or explicit allowlisted operations. Trace whether untrusted input can reach this expression.'));
  });
  return findings;
}

export function checkDeploymentConfig(config: DeploymentConfig): Finding[] {
  const findings: Finding[] = [];
  if (config.tls?.rejectUnauthorized === false) findings.push(finding('CONFIG-TLS-VERIFY', 'CWE-295', 'high', {
    rule_id: 'CONFIG-TLS-VERIFY', config_path: 'tls.rejectUnauthorized', observed: false,
    limitation: 'Applies if this normalized setting controls the actual TLS client; deployment wiring is not independently checked.',
  }, 'Enable certificate verification and configure the intended trusted CA instead of accepting arbitrary certificates.'));
  if (config.environment === 'production' && config.debug === true) findings.push(finding('CONFIG-PRODUCTION-DEBUG', 'CWE-489', 'medium', {
    rule_id: 'CONFIG-PRODUCTION-DEBUG', config_path: 'debug', observed: true,
    limitation: 'Debug mode may expose internals; this check does not prove sensitive data is present or reachable.',
  }, 'Disable production debug behavior and inspect logging/error responses for sensitive information.'));
  return findings;
}
