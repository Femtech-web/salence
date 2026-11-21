import test from 'node:test';
import assert from 'node:assert/strict';
import { parseReviewTarget } from '../src/review/target.js';
import { createReviewer } from '../src/review/review.js';
import { checkSource } from '../src/review/source-analysis.js';
import { checkWorkflow } from '../src/review/workflow-analysis.js';
import { redactSecrets } from '../src/local/redaction.js';
import { mkdtemp, readFile, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const entry = (name: string, version: string) => ({ version, resolved: `https://registry.npmjs.org/${name}/-/${name.split('/').at(-1)}-${version}.tgz` });
const snapshot = () => ({ lockfileVersion: 3, packages: { '': { name: 'sample', version: '1.0.0' },
  'node_modules/minimist': entry('minimist', '1.2.5'),
  'node_modules/parent/node_modules/minimist': entry('minimist', '1.2.6'),
  'node_modules/@scope/helper': entry('@scope/helper', '1.0.0'),
  'node_modules/other/node_modules/minimist': entry('minimist', '1.2.5') } });
test('lockfile preserves nested/scoped paths and multiple versions; deduplicates only source queries', async () => {
  const target = parseReviewTarget(JSON.stringify({ kind: 'npm_lockfile', lockfile: snapshot() }));
  assert.equal(target.kind, 'packages');
  if (target.kind !== 'packages') return;
  assert.equal(target.packages.length, 3); assert.equal(target.lockfile?.entries.length, 4);
  const queried: string[] = [];
  const report = await createReviewer(async (pkg) => { queried.push(`${pkg.name}@${pkg.version}`); return { advisories: [], retrieved_at: new Date().toISOString(), pages: [] }; })(JSON.stringify({ kind: 'npm_lockfile', lockfile: snapshot() }));
  assert.equal(queried.length, 3); assert.equal(report.verdict, null);
  assert.match(report.summary, /all 4 supplied installed paths/);
  assert.doesNotMatch(report.coverage.not_checked.join(' '), /transitive dependencies/);
});
test('lockfile refuses unresolved, linked, aliased, malformed and over-budget entries without any lookup', async () => {
  for (const bad of [
    { lockfileVersion: 1, packages: snapshot().packages },
    { lockfileVersion: 3, packages: { 'node_modules/a': entry('a', '1.0.0') } },
    ...[{ version: '^1' }, { version: '1.0.0', link: true }, { ...entry('a', '1.0.0'), name: 'different' }, { version: '1.0.0', resolved: 'https://evil.invalid/a.tgz' }].map((value) => ({ lockfileVersion: 3, packages: { '': {}, 'node_modules/a': value } })),
    { lockfileVersion: 3, packages: { '': {}, 'node_modules/../escape': entry('escape', '1.0.0') } },
    { lockfileVersion: 3, packages: { '': {}, ...Object.fromEntries(Array.from({ length: 21 }, (_, i) => [`node_modules/p${i}`, entry(`p${i}`, '1.0.0')])) } },
  ]) {
    let calls = 0;
    await assert.rejects(createReviewer(async () => { calls++; throw Error('must not call'); })(JSON.stringify({ kind: 'npm_lockfile', lockfile: bad })));
    assert.equal(calls, 0);
  }
});
test('lockfile fails entire review when one package lookup fails', async () => {
  let calls = 0;
  await assert.rejects(createReviewer(async () => { if (++calls === 2) throw Error('offline'); return { advisories: [], retrieved_at: new Date().toISOString(), pages: [] }; })(JSON.stringify({ kind: 'npm_lockfile', lockfile: snapshot() })));
  assert.equal(calls, 2);
});
test('actual npm-generated lockfile includes a resolved transitive version absent from root manifest', async () => {
  const lock: unknown = JSON.parse(await readFile('examples/npm-generated-lockfile.json', 'utf8'));
  const target = parseReviewTarget(JSON.stringify({ kind: 'npm_lockfile', lockfile: lock }));
  assert.equal(target.kind, 'packages');
  if (target.kind !== 'packages') return;
  assert.deepEqual(target.packages.map((p) => `${p.name}@${p.version}`), ['json5@1.0.2', 'minimist@1.2.8']);
});

test('TypeScript traces a request parameter through unchanged local aliases into an aliased ES shell import', () => {
  const results = checkSource('import { exec as run } from "node:child_process"; function handler(req: any) { const input: string = req.query.command; const command = `tool ${input}`; run(command); }', 'typescript');
  assert.equal(results.length, 1); assert.match(results[0]!.id, /SOURCE-DYNAMIC-SHELL/);
  assert.match(JSON.stringify(results[0]!.evidence), /Request-shaped parameter/);
});
test('source rules distinguish imports, local bindings, constants, type imports and argument-array APIs', () => {
  for (const code of [
    'function exec(x: string) {} exec(input);',
    'import {exec} from "other-package"; exec(input);',
    'import {execFile} from "node:child_process"; execFile("tool", [input]);',
    'import {exec} from "node:child_process"; const command = "tool --version"; exec(command);',
    'function f(Function: any) { return new Function(input); }',
    'function f(eval: any) { return eval(input); }',
    'import type {exec} from "node:child_process"; exec(input);',
  ]) assert.equal(checkSource(code, 'typescript').length, 0, code);
  assert.equal(checkSource('import * as cp from "node:child_process"; cp.execSync(input)', 'javascript').length, 1);
  assert.equal(checkSource('const f = new Function(input as string)', 'typescript').length, 1);
  assert.equal(checkSource('eval(input)', 'javascript').length, 1);
});
test('source trace stops at mutable values and other functions; malformed and JSX syntax refused', () => {
  const result = checkSource('import {exec} from "child_process"; function f(req: any) { let x = req.query.cmd; x = safe; exec(x); }', 'typescript');
  assert.equal(result.length, 1); assert.match(JSON.stringify(result[0]!.evidence), /origin is not established/);
  for (const code of ['const x: = 1', 'const x = <View />', 'with (x) { eval(y) }']) assert.throws(() => checkSource(code, 'typescript'));
});

const sha = 'a'.repeat(40);
const dangerousWorkflow = `on: pull_request_target
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm test -- \${{ github.event.pull_request.title }}
        env:
          API_TOKEN: \${{ secrets.API_TOKEN }}
`;
test('raw workflow derives five indicators from source, not caller labels', () => {
  const results = checkWorkflow(dangerousWorkflow);
  assert.equal(results.length, 5);
  assert.ok(results.every((f) => f.id.endsWith(':test')));
  assert.ok(results.every((f) => !JSON.stringify(f).includes('API_TOKEN')));
});
test('workflow honors job permission overrides, default base checkout and job isolation', () => {
  const safe = `on: pull_request_target
permissions: write-all
jobs:
  test:
    permissions: {}
    steps:
      - uses: actions/checkout@${sha}
      - run: echo done
  publish:
    permissions: read-all
    steps:
      - run: echo done
        env:
          TOKEN: \${{ secrets.TOKEN }}
`;
  assert.equal(checkWorkflow(safe).length, 0);
  assert.equal(checkWorkflow(dangerousWorkflow.replace('    runs-on:', '    permissions: {}\n    runs-on:')).some((r) => r.id.startsWith('CI-UNTRUSTED-WRITE')), false);
});
test('workflow refuses aliases, anchors, duplicate keys, multiple documents, matrices and reusable jobs', () => {
  for (const input of [
    'on: push\non: pull_request\njobs: {}',
    'on: &trigger push\njobs: {}',
    'on: *unknown\njobs: {}',
    'on: !custom push\njobs: {}',
    'on: push\n---\non: push',
    'on: push\njobs: {a: {uses: owner/repo/.github/workflows/a.yml@main}}',
    'on: push\njobs: {a: {strategy: {matrix: {os: [linux]}}, steps: [{run: echo}]}}',
  ]) assert.throws(() => checkWorkflow(input), input);
});

test('local redaction removes supported synthetic values and emits only pattern locations', () => {
  const token = 'ghp_' + 'A'.repeat(36); // Deliberately synthetic, never a live credential.
  const value = `const api_key = "${token}";\npassword: "synthetic-pass-123"\nAuthorization: Bearer abcdefghijklmnop123456\n-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----`;
  const result = redactSecrets(value);
  assert.equal(result.indicators.length, 4);
  for (const secret of [token, 'synthetic-pass-123', 'abcdefghijklmnop123456', 'SYNTHETIC']) assert.ok(!JSON.stringify(result).includes(secret));
  assert.ok(result.redacted.includes('[REDACTED]'));
  assert.ok(result.indicators.every((r) => r.confidence === 'pattern_match' && r.line > 0));
  assert.equal(redactSecrets('token: ${{ secrets.TOKEN }}\nconst api_key = process.env.API_KEY;').indicators.length, 0);
  const spaced = redactSecrets('password = "a synthetic pass phrase"');
  assert.equal(spaced.redacted, 'password = "[REDACTED]"');
  for (const key of ['AWS_SECRET_ACCESS_KEY', 'CLOUDFLARE_API_TOKEN', 'private_key']) assert.equal(redactSecrets(`${key}=synthetic-sensitive-value`).redacted, `${key}=[REDACTED]`);
  assert.throws(() => redactSecrets('x'.repeat(65537)));
  assert.throws(() => redactSecrets('binary\0data'));
});
test('preparation CLI creates a private redacted request, refuses overwrite and does not log source', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'miner-redaction-')); const input = join(dir, 'sample.ts'); const output = join(dir, 'request.json');
  const token = 'ghp_' + 'B'.repeat(36);
  await writeFile(input, `const api_key = "${token}"; eval(userInput);`);
  const run = () => spawnSync(process.execPath, ['--import', 'tsx', 'scripts/prepare-target.ts', 'typescript', input, output], { encoding: 'utf8' });
  const first = run(); assert.equal(first.status, 0, first.stderr);
  const result = await readFile(output, 'utf8');
  assert.ok(!result.includes(token)); assert.ok(!first.stdout.includes(token)); assert.ok(!first.stderr.includes(token));
  assert.equal((await stat(output)).mode & 0o777, 0o600);
  assert.equal(parseReviewTarget((JSON.parse(result) as { target: string }).target).kind, 'source_code');
  assert.equal(run().status, 1);
  assert.ok((await readFile(input, 'utf8')).includes(token));
});
