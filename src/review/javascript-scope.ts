import type { Node } from 'acorn';
import { fullAncestor } from 'acorn-walk';
import { ReviewError } from '../errors.js';

type SyntaxNode = Node & {
  name?: string; id?: SyntaxNode; params?: SyntaxNode[]; param?: SyntaxNode;
  body?: SyntaxNode; kind?: string; discriminant?: SyntaxNode;
  properties?: SyntaxNode[]; elements?: (SyntaxNode | null)[];
  value?: SyntaxNode; left?: SyntaxNode; argument?: SyntaxNode;
};
type Scope = { node: SyntaxNode; bindings: Set<string>; variable: boolean };
const functions = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);

function bindingNames(node: SyntaxNode | undefined): string[] {
  if (!node) return [];
  if (node.type === 'Identifier') return node.name ? [node.name] : [];
  if (node.type === 'AssignmentPattern') return bindingNames(node.left);
  if (node.type === 'RestElement') return bindingNames(node.argument);
  if (node.type === 'ObjectPattern') return (node.properties ?? []).flatMap((p) => bindingNames(p.type === 'RestElement' ? p.argument : p.value));
  if (node.type === 'ArrayPattern') return (node.elements ?? []).flatMap((p) => bindingNames(p ?? undefined));
  return [];
}

// Collect declarations before checking calls so hoisted declarations and lexical
// TDZ bindings are visible. Function parameters and body vars are separate: a
// default parameter expression cannot see a var declared only in the body.
export function locallyBoundCalls(tree: Node): WeakSet<Node> {
  const scopes = new Map<Node, Scope>();
  fullAncestor(tree, (raw, _state, ancestors) => {
    const node = raw as SyntaxNode;
    const parent = ancestors.at(-2) as SyntaxNode | undefined;
    if (node.type === 'WithStatement') throw new ReviewError('unsupported_scope', 'Dynamic with scopes are not supported; no complete review is available.', 422);
    const variable = node.type === 'Program' || node.type === 'StaticBlock'
      || (node.type === 'BlockStatement' && parent && functions.has(parent.type) && parent.body === node);
    if (variable || functions.has(node.type) || ['BlockStatement', 'CatchClause', 'ForStatement', 'ForInStatement', 'ForOfStatement', 'SwitchStatement', 'ClassDeclaration', 'ClassExpression'].includes(node.type)) {
      scopes.set(node, { node, bindings: new Set(), variable: Boolean(variable) });
    }
  });
  function chain(ancestors: Node[]): Scope[] {
    return ancestors.flatMap((node, index) => {
      const scope = scopes.get(node);
      // A switch's discriminant runs outside its cases' lexical environment.
      return scope && !(node.type === 'SwitchStatement' && ancestors[index + 1] === scope.node.discriminant) ? [scope] : [];
    });
  }
  function bind(scope: Scope | undefined, names: string[]) {
    if (!scope) throw new Error('No lexical scope found.');
    for (const name of names) if (name === 'eval' || name === 'Function') scope.bindings.add(name);
  }
  fullAncestor(tree, (raw, _state, ancestors) => {
    const node = raw as SyntaxNode;
    const enclosing = chain(ancestors.slice(0, -1));
    if (functions.has(node.type)) {
      bind(scopes.get(node), (node.params ?? []).flatMap(bindingNames));
      if (node.type === 'FunctionExpression') bind(scopes.get(node), bindingNames(node.id));
      if (node.type === 'FunctionDeclaration') {
        const parent = ancestors.at(-2) as SyntaxNode | undefined;
        const grandparent = ancestors.at(-3) as SyntaxNode | undefined;
        const ordinary = parent?.type === 'Program' || (parent?.type === 'BlockStatement' && grandparent && functions.has(grandparent.type) && grandparent.body === parent);
        if (!ordinary && ['eval', 'Function'].includes(node.id?.name ?? '')) {
          // Sloppy-script Annex B block-function bindings vary from ordinary
          // lexical declarations; refuse ambiguity rather than hide global calls.
          throw new ReviewError('unsupported_scope', 'Block-level eval/Function declarations with legacy scope semantics are not supported.', 422);
        }
        bind(enclosing.at(-1), bindingNames(node.id));
      }
    } else if (node.type === 'VariableDeclarator') {
      const declaration = ancestors.at(-2) as SyntaxNode;
      const scope = declaration.kind === 'var' ? [...enclosing].reverse().find((s) => s.variable) : enclosing.at(-1);
      bind(scope, bindingNames(node.id));
    } else if (node.type === 'CatchClause') {
      bind(scopes.get(node), bindingNames(node.param));
    } else if (node.type === 'ClassDeclaration' || node.type === 'ClassExpression') {
      bind(scopes.get(node), bindingNames(node.id));
      if (node.type === 'ClassDeclaration') bind(enclosing.at(-1), bindingNames(node.id));
    }
  });
  const bound = new WeakSet<Node>();
  fullAncestor(tree, (raw, _state, ancestors) => {
    const node = raw as SyntaxNode & { callee?: SyntaxNode };
    if (['CallExpression', 'NewExpression'].includes(node.type) && node.callee?.type === 'Identifier'
      && chain(ancestors).some((scope) => scope.bindings.has(node.callee!.name!))) bound.add(node);
  });
  return bound;
}
