import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createReviewer } from '../src/review/review.js';
import { createOsvLookup } from '../src/advisories/osv.js';
import type { Lookup } from '../src/advisories/osv.js';
import { ReviewError } from '../src/errors.js';
import { buildApp } from '../src/http/app.js';

const noSource: Lookup = async () => { throw new Error('Code/config rules must not make source calls.'); };
const js = (code: string) => JSON.stringify({ kind: 'javascript', code });
const manifest = (dependencies: Record<string, string>, extra = {}) => JSON.stringify({ kind: 'package_json', manifest: { dependencies, ...extra } });

test('syntax-based dynamic execution checks preserve line numbers without returning submitted code', async () => {
  const report = await createReviewer(noSource)(js('\nconst input = getInput();\neval(input);\nnew Function(input);\neval(`prefix${input}`);'));
  assert.equal(report.vulnerability_count, 3);
  assert.deepEqual(report.findings.map((f) => f.evidence[0]?.line), [3,4,5]);
  assert.equal(report.findings[0]?.confidence, 'risk_indicator');
  assert.equal(report.target.kind, 'javascript');
  assert.equal(report.target.code, undefined);
  assert.ok(!JSON.stringify(report).includes('getInput()'));
});

test('benign comments, strings, literals and shadowed names are not condemned', async () => {
  const cases = [
    '// eval(input)\nconst text = "new Function(userInput)";',
    'eval("1+1"); new Function("return 1"); eval(123); eval(`constant`);',
    'function wrapper(eval) { return eval(input); }',
    'const Function = (x) => x; Function(input);',
    'const { eval } = helper; eval(input);',
    'new eval(input);',
  ];
  for (const code of cases) {
    const report = await createReviewer(noSource)(js(code));
    assert.equal(report.vulnerability_count, 0, code);
    assert.equal(report.verdict, null);
  }
});

test('malformed and unsupported source syntax cannot become a clean review', async () => {
  for (const code of ['const = ;', 'interface User { name: string }', 'import x from "x";', '   ']) {
    await assert.rejects(createReviewer(noSource)(js(code)), (e) => e instanceof ReviewError && e.statusCode === 422);
  }
});

test('normalized deployment checks distinguish risky production settings from benign settings', async () => {
  const review = createReviewer(noSource);
  const risky = await review(JSON.stringify({ kind: 'deployment_config', config: { environment: 'production', debug: true, tls: { rejectUnauthorized: false } } }));
  assert.deepEqual(risky.issues, ['CWE-295','CWE-489']);
  assert.equal(risky.vulnerability_count, 2);
  const benign = await review(JSON.stringify({ kind: 'deployment_config', config: { environment: 'development', debug: true, tls: { rejectUnauthorized: true } } }));
  assert.equal(benign.vulnerability_count, 0);
  await assert.rejects(review(JSON.stringify({ kind: 'deployment_config', config: { privateKey: 'never-allowed' } })));
});

test('a manifest rejects unresolved versions and oversized sets before any upstream call', async () => {
  let calls = 0;
  const review = createReviewer(async () => { calls++; return { advisories: [], pages: [], retrieved_at: new Date().toISOString() }; });
  for (const dependencies of [{ a: '^1.0.0' }, { a: 'latest' }, { a: 'file:../local' }, {}, Object.fromEntries(Array.from({ length: 11 }, (_,i) => [`p${i}`, '1.0.0']))]) {
    await assert.rejects(review(manifest(dependencies)), (e) => e instanceof ReviewError && e.statusCode === 422);
  }
  assert.equal(calls, 0);
});

test('manifest aliases merge across packages and preserve per-package evidence without running scripts', async () => {
  let calls = 0;
  const lookup = createOsvLookup({ fetch: async (_url, options) => {
    calls++;
    const request = JSON.parse(String(options?.body));
    return new Response(JSON.stringify({ vulns: [{
      id: `TEST-${request.package.name}`, aliases: ['CVE-2099-0001'], modified: '2026-01-01T00:00:00Z',
      affected: [{ package: request.package }],
    }] }));
  } });
  const report = await createReviewer(lookup)(manifest({ a: '1.0.0', b: '2.0.0' }, { devDependencies: { a: '1.0.0' }, scripts: { postinstall: 'never execute this' } }));
  assert.equal(calls, 2);
  assert.equal(report.vulnerability_count, 1);
  assert.equal(report.findings[0]?.evidence.length, 2);
  assert.equal(report.source.queries.length, 2);
  assert.ok(!JSON.stringify(report).includes('postinstall'));
});

test('a later dependency failure prevents an apparently complete manifest verdict', async () => {
  let calls = 0;
  const review = createReviewer(async () => {
    if (++calls === 2) throw new ReviewError('source_timeout', 'Synthetic source failure.', 503);
    return { advisories: [], pages: [], retrieved_at: new Date().toISOString() };
  });
  await assert.rejects(review(manifest({ a: '1.0.0', b: '2.0.0' })), (e) => e instanceof ReviewError && e.code === 'source_timeout');
});

test('HTTP supports structured target strings while keeping the actual Telegraph target param a string', async (t) => {
  const app = await buildApp({ lookup: noSource }); t.after(() => app.close());
  const response = await app.inject({ method: 'POST', url: '/review', payload: { target: js('eval(input);') } });
  assert.equal(response.statusCode, 200);
  assert.equal(response.json().vulnerability_count, 1);
  const invalid = await app.inject({ method: 'POST', url: '/review', payload: { target: { kind: 'javascript', code: 'eval(input)' } } });
  assert.equal(invalid.statusCode, 400);
});
