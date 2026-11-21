import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createOsvLookup } from '../src/advisories/osv.js';
import { createReviewer } from '../src/review/review.js';
import { parseTarget } from '../src/review/target.js';
import { ReviewError } from '../src/errors.js';

// Synthetic OSV-shaped fixtures for isolated unit tests, never network evidence.
export function fixture(id = 'TEST-2099-001', aliases: string[] = []) {
  return {
    id, aliases, modified: '2026-01-01T00:00:00Z', summary: 'Synthetic vulnerability for unit tests.',
    affected: [{ package: { name: 'fixture-package', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }],
    database_specific: { severity: 'HIGH', cwe_ids: ['CWE-79'] },
    references: [{ type: 'ADVISORY', url: 'https://example.com/synthetic-advisory' }],
  };
}

function stubPages(pages: unknown[]): typeof fetch {
  let index = 0;
  return async () => new Response(JSON.stringify(pages[index++]));
}

test('only exact npm versions are accepted; scoped and prerelease packages work', () => {
  assert.deepEqual(parseTarget('npm:@scope/package@1.2.3-beta.1'), { ecosystem: 'npm', name: '@scope/package', version: '1.2.3-beta.1' });
  for (const target of ['lodash@1.2.3','npm:lodash@^4.0.0','npm:lodash@latest','npm:lodash@v1.2.3','npm:lodash@01.2.3','https://example.com/repo','npm:a@1.2.3\n','npm:a@1.2.3;curl','please scan npm:a@1.2.3','npm:../a@1.2.3']) {
    assert.throws(() => parseTarget(target), (e) => e instanceof ReviewError && e.code === 'unsupported_target');
  }
});

test('known finding retains evidence and transitive aliases count as one defect', async () => {
  const lookup = createOsvLookup({ fetch: stubPages([
    { vulns: [fixture('TEST-2099-001', ['CVE-2099-0001'])], next_page_token: 'page2' },
    { vulns: [fixture('TEST-2099-002', ['CVE-2099-0001','CVE-2099-0002']), fixture('TEST-2099-003', ['CVE-2099-0002'])] },
  ]) });
  const result = await createReviewer(lookup)('npm:fixture-package@1.0.0');
  assert.equal(result.vulnerability_count, 1);
  assert.equal(result.verdict, 'Needs changes');
  assert.equal(result.findings[0]?.severity, 'high');
  assert.equal(result.findings[0]?.evidence.length, 3);
  assert.deepEqual(result.findings[0]?.evidence[0]?.fixed_versions_reported, ['2.0.0']);
  assert.equal(result.source.pages.length, 2);
  assert.match(result.source.pages[0]!.sha256, /^[a-f0-9]{64}$/);
});

test('no advisories or withdrawn-only records do not produce a Secure verdict', async () => {
  for (const page of [{}, { vulns: [] }, { vulns: [{ ...fixture(), withdrawn: '2026-01-02T00:00:00Z' }] }]) {
    const result = await createReviewer(createOsvLookup({ fetch: stubPages([page]) }))('npm:fixture-package@2.0.0');
    assert.equal(result.vulnerability_count, 0);
    assert.equal(result.verdict, null);
    assert.match(result.summary, /no known advisories/);
    assert.ok(result.coverage.not_checked.includes('package existence or publisher identity'));
  }
});

test('an unrelated package record is refused instead of being attached to the requested target', async () => {
  const lookup = createOsvLookup({ fetch: stubPages([{ vulns: [fixture()] }]) });
  await assert.rejects(lookup(parseTarget('npm:different-package@1.0.0')), (e) => e instanceof ReviewError && e.code === 'source_mismatch');
});

test('malformed source data and source error objects cannot become an empty successful result', async () => {
  for (const page of [{ error: 'unavailable' }, { vulns: [{}] }, { vulns: null }, [], { next_page_token: '' }]) {
    await assert.rejects(createOsvLookup({ fetch: stubPages([page]) })(parseTarget('npm:fixture-package@1.0.0')));
  }
});

test('pagination failure, repeated tokens and truncated budgets fail the entire review', async () => {
  const target = parseTarget('npm:fixture-package@1.0.0');
  await assert.rejects(createOsvLookup({ fetch: stubPages([{ vulns: [fixture()], next_page_token: 'same' }, { next_page_token: 'same' }]) })(target));
  await assert.rejects(createOsvLookup({ maxPages: 1, fetch: stubPages([{ vulns: [fixture()], next_page_token: 'more' }]) })(target), (e) => e instanceof ReviewError && e.code === 'source_limit');
  await assert.rejects(createOsvLookup({ maxResponseBytes: 10, fetch: stubPages([{ vulns: [fixture()] }]) })(target), (e) => e instanceof ReviewError && e.code === 'source_limit');
});

test('OSV request binds the exact package/version and passes pagination without arbitrary URLs', async () => {
  const bodies: unknown[] = [];
  const transport: typeof fetch = async (url, options) => {
    assert.equal(url, 'https://api.osv.dev/v1/query');
    assert.equal(options?.redirect, 'manual');
    assert.ok(options?.signal);
    bodies.push(JSON.parse(String(options?.body)));
    return new Response(JSON.stringify(bodies.length === 1 ? { next_page_token: 'next' } : {}));
  };
  await createOsvLookup({ fetch: transport })(parseTarget('npm:@scope/name@1.2.3'));
  assert.deepEqual(bodies, [
    { package: { name: '@scope/name', ecosystem: 'npm' }, version: '1.2.3' },
    { package: { name: '@scope/name', ecosystem: 'npm' }, version: '1.2.3', page_token: 'next' },
  ]);
});

test('upstream failure and unexpected secrets in exceptions remain sanitized', async () => {
  for (const transport of [async () => new Response('overloaded', { status: 429 }), async () => { throw new Error('sensitive-upstream-detail'); }]) {
    await assert.rejects(createOsvLookup({ fetch: transport })(parseTarget('npm:fixture-package@1.0.0')), (e) => e instanceof ReviewError && e.statusCode === 503 && !e.message.includes('sensitive'));
  }
});

test('one deadline covers a stalled upstream and returns an explicit timeout', async () => {
  const transport: typeof fetch = async (_url, options) => new Promise((_resolve, reject) => {
    options?.signal?.addEventListener('abort', () => reject(options.signal?.reason), { once: true });
  });
  // Keep the test event loop alive: AbortSignal.timeout timers are unref'ed.
  const keepAlive = setInterval(() => {}, 1000);
  try {
    await assert.rejects(createOsvLookup({ fetch: transport, timeoutMs: 10 })(parseTarget('npm:fixture-package@1.0.0')), (e) => e instanceof ReviewError && e.code === 'source_timeout');
  } finally { clearInterval(keepAlive); }
});

test('a transient OSV error gets one retry, and Git commit fixes are never reported as versions', async () => {
  let calls = 0;
  const gitFixed = { ...fixture('TEST-2099-009'), affected: [{ package: { name: 'fixture-package', ecosystem: 'npm' }, ranges: [
    { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }, { type: 'GIT', repo: 'https://example.com/r', events: [{ introduced: '0' }, { fixed: 'fa7e3c996edf2d5482fff8f9d890ac2390dede4d' }] }] }] };
  const lookup = createOsvLookup({ fetch: (async () => (++calls === 1 ? new Response('busy', { status: 429 }) : Response.json({ vulns: [gitFixed] }))) as unknown as typeof fetch });
  const result = await createReviewer(lookup)('npm:fixture-package@1.0.0');
  assert.equal(calls, 2);
  assert.deepEqual(result.findings[0]?.evidence[0]?.fixed_versions_reported, ['2.0.0']);
});
