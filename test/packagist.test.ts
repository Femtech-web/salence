import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareComposer, satisfies, withPackagist } from '../src/advisories/packagist.js';
import type { Lookup } from '../src/advisories/osv.js';
import { ReviewError } from '../src/errors.js';

// Synthetic Packagist-shaped records; identifiers are fixtures, not live advisories.
const target = { ecosystem: 'Packagist' as const, name: 'acme/http', version: '4.4.0' };
const record = (id: string, affected: string, extra: Record<string, unknown> = {}) => ({
  advisoryId: id, packageName: 'acme/http', title: `Synthetic ${id}`, link: null, cve: null, affectedVersions: affected,
  reportedAt: '2026-01-02 03:04:05', severity: null, sources: [{ name: 'FriendsOfPHP/security-advisories', remoteId: `acme/http/${id}.yaml` }], ...extra,
});
const packagist = (items: unknown[]) => (async () => new Response(JSON.stringify({ advisories: { 'acme/http': items } }), { status: 200 })) as unknown as typeof fetch;
const page = { sha256: 'a'.repeat(64), bytes: 10 };
const osvWith = (ids: [string, string[]][]): Lookup => async () => ({
  advisories: ids.map(([id, aliases]) => ({ id, aliases, modified: '2026-01-01T00:00:00Z', affected: [{ package: { name: 'acme/http', ecosystem: 'Packagist' } }] })) as never,
  pages: [page], retrieved_at: '2026-11-25T00:00:00.000Z',
});

test('Composer versions and constraints are compared the way Packagist writes them', () => {
  assert.equal(compareComposer('4.4.0', '4.4.13'), -1);
  assert.equal(compareComposer('v5.1.0', '5.1'), 0);
  assert.equal(compareComposer('2.0.0-beta1', '2.0.0'), -1);
  assert.equal(compareComposer('2.0.0-RC2', '2.0.0-beta3'), 1);
  assert.equal(satisfies('4.4.0', '>=4.3.0,<4.4.0|>=4.4.0,<4.4.13|>=5.0.0,<5.1.5'), true);
  assert.equal(satisfies('4.4.13', '>=4.4.0,<4.4.13'), false);
  assert.equal(satisfies('1.5', '<=1.5'), true);
  assert.equal(satisfies('4.4.0', '>=4.4.0 <4.4.13'), true, 'a space also joins bounds');
  assert.equal(satisfies('4.4.0', '^4.0'), null, 'an unreadable constraint is not guessed');
});

test('advisories only Packagist holds are added; ones OSV already has are not repeated', async () => {
  const lookup = withPackagist(osvWith([['GHSA-xxxx-xxxx-xxxx', ['CVE-2020-0001']]]), { fetch: packagist([
    record('PKSA-only-friends', '>=4.0.0,<4.4.5', { severity: 'high', cve: 'CVE-2021-0002' }),
    record('PKSA-dup-cve', '<5.0.0', { cve: 'CVE-2020-0001' }),
    record('PKSA-other-line', '>=5.0.0,<5.1.0'),
    record('PKSA-unreadable', '~4.0'),
  ]) });
  const result = await lookup(target);
  assert.deepEqual(result.advisories.map((a) => a.id), ['GHSA-xxxx-xxxx-xxxx', 'PKSA-only-friends']);
  const added = result.advisories[1]!;
  assert.deepEqual(added.aliases, ['CVE-2021-0002']);
  assert.equal(added.database_specific?.severity, 'HIGH');
  assert.deepEqual(added.affected[0]!.ranges![0]!.events, [{ introduced: '4.0.0' }, { fixed: '4.4.5' }], 'its fix feeds the upgrade search');
  assert.equal(result.pages.length, 2, 'both sources are recorded');
});

test('a clean answer needs both sources, but findings stand when Packagist is down', async () => {
  const down = (async () => new Response('nope', { status: 503 })) as unknown as typeof fetch;
  await assert.rejects(withPackagist(osvWith([]), { fetch: down })(target), (e) => e instanceof ReviewError && e.code === 'source_unavailable');
  const found = await withPackagist(osvWith([['GHSA-xxxx-xxxx-xxxx', []]]), { fetch: down })(target);
  assert.equal(found.advisories.length, 1);
  let called = false;
  const npm = await withPackagist(osvWith([]), { fetch: (async () => { called = true; return new Response('{}'); }) as unknown as typeof fetch })({ ecosystem: 'npm', name: 'lodash', version: '4.17.21' });
  assert.equal(npm.advisories.length, 0);
  assert.equal(called, false, 'other ecosystems never ask Packagist');
});
