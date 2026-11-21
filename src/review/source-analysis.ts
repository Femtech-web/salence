import { parse } from '@babel/parser';
import traverse from '@babel/traverse';
import type { NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import { ReviewError } from '../errors.js';
import type { Finding } from './contracts.js';

// A separate, explicit module/TypeScript profile preserves the tested legacy
// script rules. No compiler host, module resolution, emit or execution is used.
export function checkSource(code: string, language: 'javascript' | 'typescript'): Finding[] {
  const findings: Finding[] = [];
  try {
    const tree = parse(code, { sourceType: 'unambiguous', plugins: language === 'typescript' ? ['typescript'] : [], errorRecovery: false, attachComment: false });
    let nodes = 0;
    traverse(tree, {
      enter(path) {
        if (++nodes > 10000 || path.getAncestry().length > 100) throw new Error('budget');
        if (path.isWithStatement()) throw new Error('dynamic scope');
      },
      'CallExpression|NewExpression'(path) {
        const call = path.node;
        if (!t.isCallExpression(call) && !t.isNewExpression(call)) return;
        const callee = path.get('callee') as NodePath;
        let rule: string | undefined;
        let cwe = 'CWE-95';
        let argument = path.get('arguments.0') as NodePath | undefined;
        if (callee.isIdentifier() && ['eval', 'Function'].includes(callee.node.name) && !callee.scope.getBinding(callee.node.name)) {
          if (callee.node.name === 'eval' && t.isNewExpression(call)) return;
          rule = callee.node.name === 'eval' ? 'SOURCE-DYNAMIC-EVAL' : 'SOURCE-DYNAMIC-FUNCTION';
          if (callee.node.name === 'Function') argument = path.get(`arguments.${call.arguments.length - 1}`) as NodePath;
        } else if (shellImport(callee)) { rule = 'SOURCE-DYNAMIC-SHELL'; cwe = 'CWE-78'; }
        if (!rule || !argument?.node || constantString(argument, new Set(), 0)) return;
        const line = call.loc!.start.line; const column = call.loc!.start.column + 1;
        findings.push({ id: `${rule}:${line}:${column}`, aliases: [cwe], kind: 'static_rule', confidence: 'risk_indicator', severity: 'high',
          severity_basis: 'Dynamic expression reaches a recognized code/shell execution sink. This is a review indicator, not demonstrated exploitability.',
          evidence: [{ rule_id: rule, rule_version: '1', line, column,
            observed: rule === 'SOURCE-DYNAMIC-SHELL' ? 'Dynamic command passed to an unchanged node:child_process exec/execSync ES import binding.' : 'Dynamic code passed to an unshadowed eval/Function binding.',
            input_trace: parameterTrace(argument, new Set(), 0) ? 'Request-shaped parameter member reaches this argument through a direct expression or unchanged local initializer.' : 'Input origin is not established.',
            limitation: 'Bounded single-file syntax/binding analysis; no interprocedural analysis, sanitizer proof, runtime import identity, property mutation or exploit execution.',
            reference: `https://cwe.mitre.org/data/definitions/${cwe.slice(4)}.html` }],
          remediation: cwe === 'CWE-78' ? 'Avoid shell command construction. Use a fixed executable with validated argument arrays and no shell; review the source and authorization of each argument.' : 'Replace dynamic code execution with parsing and explicitly allowlisted operations; review the origin of the input.',
        });
        if (findings.length > 100) throw new Error('finding budget');
      },
    });
  } catch { throw new ReviewError('unsupported_source', 'Source must parse as bounded JavaScript/TypeScript without JSX, dynamic with scope or syntax recovery (20000 characters, 10000 AST nodes, depth 100 and at most 100 indicators).', 422); }
  return findings;
}

function shellImport(callee: NodePath): boolean {
  let local: NodePath = callee; let imported: string | undefined;
  if (callee.isMemberExpression() && !callee.node.computed && t.isIdentifier(callee.node.property)) {
    imported = callee.node.property.name; local = callee.get('object');
  }
  if (!local.isIdentifier()) return false;
  const binding = local.scope.getBinding(local.node.name);
  if (!binding?.constant) return false;
  const declaration = binding.path.parentPath;
  if (!declaration?.isImportDeclaration() || !['child_process', 'node:child_process'].includes(declaration.node.source.value) || declaration.node.importKind === 'type') return false;
  if (binding.path.isImportSpecifier()) {
    if (binding.path.node.importKind === 'type') return false;
    const name = binding.path.node.imported;
    return imported === undefined && ['exec', 'execSync'].includes(t.isIdentifier(name) ? name.name : name.value);
  }
  return (binding.path.isImportNamespaceSpecifier() || binding.path.isImportDefaultSpecifier()) && ['exec', 'execSync'].includes(imported ?? '');
}

// Only immutable literal initializers count as constant. No arbitrary evaluation.
function constantString(path: NodePath, seen: Set<t.Node>, depth: number): boolean {
  if (depth > 8 || seen.has(path.node)) return false;
  seen.add(path.node);
  if (path.isStringLiteral()) return true;
  if (path.isTemplateLiteral()) return path.node.expressions.length === 0;
  if (path.isTSAsExpression() || path.isTSNonNullExpression() || path.isTSSatisfiesExpression()) return constantString(path.get('expression'), seen, depth + 1);
  if (path.isIdentifier()) {
    const binding = path.scope.getBinding(path.node.name);
    if (binding?.constant && binding.path.isVariableDeclarator() && binding.path.node.start! < path.node.start!) {
      const init = binding.path.get('init');
      if (init.node) return constantString(init as NodePath, seen, depth + 1);
    }
  }
  return false;
}

function parameterTrace(path: NodePath, seen: Set<t.Node>, depth: number): boolean {
  if (depth > 8 || !path.node || seen.has(path.node)) return false;
  seen.add(path.node);
  if (path.isTSAsExpression() || path.isTSNonNullExpression() || path.isTSSatisfiesExpression()) return parameterTrace(path.get('expression'), seen, depth + 1);
  if (path.isMemberExpression()) {
    const object = path.get('object');
    if (!path.node.computed && t.isIdentifier(path.node.property) && ['query', 'body', 'params', 'headers'].includes(path.node.property.name) && object.isIdentifier() && ['req', 'request'].includes(object.node.name) && object.scope.getBinding(object.node.name)?.kind === 'param') return true;
    return parameterTrace(object, seen, depth + 1);
  }
  if (path.isIdentifier()) {
    const binding = path.scope.getBinding(path.node.name);
    if (binding?.constant && binding.path.isVariableDeclarator() && binding.path.node.start! < path.node.start! && binding.path.getFunctionParent() === path.getFunctionParent()) {
      const init = binding.path.get('init');
      return !!init.node && parameterTrace(init as NodePath, seen, depth + 1);
    }
  }
  if (path.isBinaryExpression()) return parameterTrace(path.get('left'), seen, depth + 1) || parameterTrace(path.get('right'), seen, depth + 1);
  if (path.isTemplateLiteral()) return path.get('expressions').some((part) => parameterTrace(part, seen, depth + 1));
  return false;
}
