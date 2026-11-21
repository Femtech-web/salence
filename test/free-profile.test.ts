import test from 'node:test';
import assert from 'node:assert/strict';
import { createOsvLookup } from '../src/advisories/osv.js';
import { ReviewError } from '../src/errors.js';

test('one-page source budget fails incomplete instead of silently returning the first page', async () => {
  let calls = 0;
  const lookup = createOsvLookup({ maxPages: 1, maxResponseBytes: 16384, maxAdvisories: 8,
    fetch: async () => { calls++; return Response.json({ vulns: [], next_page_token: 'more' }); } });
  await assert.rejects(lookup({ ecosystem: 'npm', name: 'minimist', version: '1.2.5' }), (e) => e instanceof ReviewError && e.code === 'source_limit');
  assert.equal(calls, 1);
});

test('source byte budget aborts an oversized response with no verdict', async () => {
  const lookup = createOsvLookup({ maxResponseBytes: 16384, fetch: async () => new Response(' '.repeat(16385)) });
  await assert.rejects(lookup({ ecosystem: 'npm', name: 'minimist', version: '1.2.5' }), (e) => e instanceof ReviewError && e.code === 'source_limit');
});

test('advisory record budget rejects the entire batch instead of truncating findings', async () => {
  const records = Array.from({ length: 9 }, (_, i) => ({ id: `GHSA-test-${i}`, modified: '2026-11-02T00:00:00Z', affected: [{ package: { name: 'minimist', ecosystem: 'npm' } }] }));
  const lookup = createOsvLookup({ maxAdvisories: 8, fetch: async () => Response.json({ vulns: records }) });
  await assert.rejects(lookup({ ecosystem: 'npm', name: 'minimist', version: '1.2.5' }), (e) => e instanceof ReviewError && e.code === 'source_limit');
});
