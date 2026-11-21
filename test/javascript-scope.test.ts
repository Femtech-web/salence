import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkJavaScript } from '../src/review/static-checks.js';
import { ReviewError } from '../src/errors.js';

const lines = (code: string) => checkJavaScript(code).map((f) => f.evidence[0]?.line);

test('unrelated parameters and sibling blocks cannot suppress global calls', () => {
  assert.deepEqual(lines('function helper(eval, Function) { eval(local); Function(local); }\neval(globalInput);\nnew Function(globalBody);'), [2, 3]);
  assert.deepEqual(lines('{ const eval = helper; eval(local); }\n{ eval(globalInput); }'), [2]);
  assert.deepEqual(lines('try { work(); } catch (Function) { Function(local); }\nFunction(globalBody);'), [2]);
});

test('var hoists to its own function while lexical declarations stay inside blocks and loops', () => {
  assert.deepEqual(lines('function local() { eval(input); if (ready) { var eval = helper; } }\neval(globalInput);'), [2]);
  assert.deepEqual(lines('for (let Function of helpers) { Function(local); }\nFunction(globalBody);'), [2]);
  assert.deepEqual(lines('for (var Function of helpers) { Function(local); }\nFunction(globalBody);'), []);
  assert.deepEqual(lines('{ eval(input); let eval = helper; }\neval(globalInput);'), [2]);
});

test('destructured/default/rest parameters and enclosing bindings shadow nested calls', () => {
  assert.deepEqual(lines('function local({ run: eval }, ...Function) { (() => eval(input))(); Function(body); }\neval(globalInput);'), [2]);
  assert.deepEqual(lines('const local = ({ run: Function } = tools) => () => Function(body);\nFunction(globalBody);'), [2]);
  assert.deepEqual(lines('function local(eval = helper, body = eval(input)) {}\neval(globalInput);'), [2]);
});

test('default parameter expressions cannot see declarations confined to the function body', () => {
  assert.deepEqual(lines('function local(value = Function(body)) { var Function = helper; Function(local); }'), [1]);
  assert.deepEqual(lines('function local(value = eval(input)) { function eval(x) { return x; } }'), [1]);
});

test('named function/class expressions do not leak their names into surrounding code', () => {
  assert.deepEqual(lines('const local = function Function() { Function(body); };\nFunction(globalBody);'), [2]);
  assert.deepEqual(lines('const local = class Function { method() { Function(body); } };\nFunction(globalBody);'), [2]);
  assert.deepEqual(lines('class Function { method() { Function(body); } }\nFunction(globalBody);'), []);
});

test('class static var scopes and switch discriminants have their proper boundaries', () => {
  assert.deepEqual(lines('class Container { static { var Function = helper; Function(local); } method() { Function(globalBody); } }'), [1]);
  assert.deepEqual(lines('switch (Function(body)) { case 1: let Function = helper; Function(local); }\nFunction(globalBody);'), [1, 2]);
});

test('dynamic with and legacy block declarations are refused instead of silently resolving names', () => {
  for (const code of ['with (tools) { eval(input); }', '{ function eval(x) { return x; } } eval(input);']) {
    assert.throws(() => checkJavaScript(code), (error) => error instanceof ReviewError && error.code === 'unsupported_scope' && error.statusCode === 422);
  }
});
