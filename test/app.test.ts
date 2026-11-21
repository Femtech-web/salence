import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildApp } from '../src/http/app.js';
import { createOsvLookup } from '../src/advisories/osv.js';
import type { Lookup } from '../src/advisories/osv.js';
import { ReviewError } from '../src/errors.js';

const noAdvisories: Lookup = async () => ({ advisories: [], pages: [], retrieved_at: '2026-01-01T00:00:00Z' });

test('a supported request carries a source finding through the full HTTP handler', async (t) => {
  // Explicit synthetic source response; this is not a paid/network success test.
  const lookup = createOsvLookup({ fetch: async () => new Response(JSON.stringify({ vulns: [{
    id: 'TEST-2099-001', modified: '2026-01-01T00:00:00Z',
    affected: [{ package: { name: 'fixture-package', ecosystem: 'npm' } }],
  }] })) });
  const app = await buildApp({ lookup }); t.after(() => app.close());
  const res = await app.inject({ method: 'POST', url: '/review', payload: { target: 'npm:fixture-package@1.0.0' } });
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().verdict, 'Needs changes');
  assert.equal(res.json().vulnerability_count, 1);
  assert.deepEqual(res.json().issues, ['TEST-2099-001']);
  assert.equal(res.json().findings[0].severity, 'unknown');
});

test('health is liveness only and claims neither source readiness nor Telegraph registration', async (t) => {
  const app = await buildApp(); t.after(() => app.close());
  const res = await app.inject({ method: 'GET', url: '/health' });
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().telegraph_registration, 'not_registered');
  assert.equal(res.json().upstream_readiness, 'not_checked');
});

test('bad bodies and unsupported targets are refused before any source lookup', async (t) => {
  let calls = 0;
  const app = await buildApp({ lookup: async (target) => { calls++; return noAdvisories(target); } }); t.after(() => app.close());
  for (const payload of [{}, { target: '' }, { target: 12 }, { target: 'npm:a@1.0.0', secret: 'not-allowed' }, [], { target: 'x'.repeat(32769) }]) {
    const res = await app.inject({ method: 'POST', url: '/review', payload });
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().verdict, undefined);
    assert.equal(res.json().vulnerability_count, undefined);
  }
  const unsupported = await app.inject({ method: 'POST', url: '/review', payload: { target: 'https://private.example/code' } });
  assert.equal(unsupported.statusCode, 422);
  assert.equal(calls, 0);
});

test('supported exact package returns bounded coverage without fabricating network evidence', async (t) => {
  const app = await buildApp({ lookup: noAdvisories }); t.after(() => app.close());
  const res = await app.inject({ method: 'POST', url: '/review', payload: { target: 'npm:fixture-package@2.0.0' } });
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers['cache-control'], 'no-store');
  assert.equal(res.json().verdict, null);
  assert.equal(res.json().signal_hash, undefined);
  assert.equal(res.json().cost_usd, undefined);
  assert.equal(res.json().receipt, undefined);
});

test('an upstream failure stays unknown, has no verdict/count and does not leak internals', async (t) => {
  const lookup = createOsvLookup({ fetch: async () => { throw new Error('do-not-leak-credential'); } });
  const app = await buildApp({ lookup }); t.after(() => app.close());
  const res = await app.inject({ method: 'POST', url: '/review', payload: { target: 'npm:fixture-package@1.0.0' } });
  assert.equal(res.statusCode, 503);
  assert.equal(res.json().status, 'unknown');
  assert.equal(res.json().verdict, undefined);
  assert.equal(res.json().vulnerability_count, undefined);
  assert.ok(!res.body.includes('credential'));
});

test('malformed JSON and oversized body are not successful analyses', async (t) => {
  const app = await buildApp({ lookup: noAdvisories }); t.after(() => app.close());
  const invalid = await app.inject({ method: 'POST', url: '/review', headers: { 'content-type': 'application/json' }, payload: '{' });
  assert.equal(invalid.statusCode, 400);
  const large = await app.inject({ method: 'POST', url: '/review', payload: { target: 'x'.repeat(70000) } });
  assert.equal(large.statusCode, 413);
});

test('rate limit refuses excess work and does not trust spoofed forwarding headers', async (t) => {
  let calls = 0;
  const app = await buildApp({ rateLimitMax: 1, lookup: async (target) => { calls++; return noAdvisories(target); } }); t.after(() => app.close());
  const request = { method: 'POST' as const, url: '/review', payload: { target: 'npm:fixture-package@1.0.0' } };
  assert.equal((await app.inject(request)).statusCode, 200);
  const res = await app.inject({ ...request, headers: { 'x-forwarded-for': '198.51.100.5' } });
  assert.equal(res.statusCode, 429);
  assert.equal(res.json().error, 'rate_limited');
  assert.ok(res.headers['retry-after']);
  assert.equal(calls, 1);
});

test('concurrent capacity is bounded and slots recover after failures', async (t) => {
  let entered!: () => void;
  let release!: () => void;
  const started = new Promise<void>((resolve) => { entered = resolve; });
  const blocked = new Promise<void>((resolve) => { release = resolve; });
  let calls = 0;
  const app = await buildApp({ maxConcurrent: 1, lookup: async (target) => {
    if (++calls === 1) { entered(); await blocked; throw new ReviewError('source_timeout', 'Source timed out.', 503); }
    return noAdvisories(target);
  } });
  t.after(() => app.close());
  const request = { method: 'POST' as const, url: '/review', payload: { target: 'npm:fixture-package@1.0.0' } };
  const first = app.inject(request).then((r) => r); await started;
  const second = await app.inject(request);
  assert.equal(second.statusCode, 503);
  assert.equal(second.json().error, 'capacity_exceeded');
  release(); assert.equal((await first).statusCode, 503);
  assert.equal((await app.inject(request)).statusCode, 200);
});
