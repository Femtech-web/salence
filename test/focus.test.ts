import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createReviewer } from '../src/review/review.js';
import { applicability, describeRanges, compareVersions } from '../src/review/versions.js';
import type { Lookup, VulnLookup, Advisory } from '../src/advisories/osv.js';
import type { ExploitationLookup } from '../src/advisories/exploitation.js';
import { ReviewError } from '../src/errors.js';

// Synthetic OSV-shaped records; identifiers and versions are invented for unit tests.
function record(id: string, aliases: string[], events: Record<string, string>[], options: { name?: string; ecosystem?: string; versions?: string[]; severity?: string } = {}): Advisory {
  return {
    id, aliases, modified: '2026-01-01T00:00:00Z', summary: `Synthetic issue ${id}.`,
    affected: [{ package: { name: options.name ?? 'demo-lib', ecosystem: options.ecosystem ?? 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events }], ...(options.versions ? { versions: options.versions } : {}) }],
    database_specific: { severity: options.severity ?? 'HIGH' },
  } as Advisory;
}
const page = { sha256: 'b'.repeat(64), bytes: 1 };
const inRange = record('GHSA-2222-3333-4444', ['CVE-2099-1111'], [{ introduced: '0' }, { fixed: '3.10.1' }]);
const other = record('GHSA-5555-6666-7777', [], [{ introduced: '0' }, { fixed: '3.11.0' }], { severity: 'MODERATE' });
const oldFix = record('GHSA-8888-9999-cccc', [], [{ introduced: '0' }, { fixed: '3.9.4' }]);
const foreign = record('GHSA-cccc-ffff-gggg', [], [{ introduced: '0' }, { fixed: '9.0.0' }], { name: 'other-lib', ecosystem: 'npm' });

function sources(listing: Advisory[] | 'too_large', byId: Advisory[]) {
  const vulnCalls: string[] = [];
  const lookup: Lookup = async (target) => {
    if (listing === 'too_large') throw new ReviewError('source_limit', 'synthetic budget exceeded', 503);
    return { advisories: listing.filter((a) => applicability(a, target) === 'affects'), pages: [page], retrieved_at: '2026-11-21T00:00:00.000Z' };
  };
  const vulnLookup: VulnLookup = async (id) => {
    vulnCalls.push(id);
    return { advisory: byId.find((a) => a.id === id || a.aliases?.includes(id)) ?? null, page, retrieved_at: '2026-11-21T00:00:00.000Z' };
  };
  const exploitation: ExploitationLookup = async (cves) => ({
    records: cves.map((cve) => ({ cve, kev: { listed: false, catalog_version: 'synthetic-1', released_at: '2026-11-20T00:00:00Z', retrieved_at: '2026-11-21T00:00:00.000Z', date_added: null, required_action: null, ransomware_use: null }, epss: null })),
    pages: [page], retrieved_at: '2026-11-21T00:00:00.000Z',
  });
  return { review: createReviewer(lookup, { exploitation, vulnLookup }), vulnCalls };
}

test('a named alert that applies is answered yes, with only that alert in the verdict', async () => {
  const { review, vulnCalls } = sources([inRange, other], []);
  const report = await review('Dependabot raised GHSA-2222-3333-4444 on demo-lib==3.10.0 in a worker. Is the alert valid?');
  assert.match(report.explanation!, /^Yes: GHSA-2222-3333-4444 \(CVE-2099-1111\) applies to demo-lib 3\.10\.0 \(PyPI\)\. \(high: Synthetic issue/);
  assert.match(report.explanation!, /OSV also lists 1 other advisory for demo-lib 3\.10\.0 \(PyPI\): GHSA-5555-6666-7777 \(medium\)/);
  assert.deepEqual(report.issues, ['CVE-2099-1111']);
  assert.equal(report.verdict, 'Needs changes');
  assert.deepEqual(vulnCalls, [], 'membership in the version list needs no extra lookup');
});

test('a named alert outside its affected range is answered no, with the range as the reason', async () => {
  const { review } = sources([inRange], [oldFix]);
  const report = await review('Our scanner flags demo-lib==3.10.0 for GHSA-8888-9999-cccc. True positive or not?');
  assert.match(report.explanation!, /^No: GHSA-8888-9999-cccc does not apply to demo-lib 3\.10\.0 \(PyPI\)\. OSV lists it for versions before 3\.9\.4, which does not include 3\.10\.0\./);
  assert.equal(report.verdict, null);
  assert.equal(report.vulnerability_count, 0);
  assert.match(report.explanation!, /OSV also lists 1 other advisory for demo-lib 3\.10\.0 \(PyPI\): CVE-2099-1111 \(high\)\./);
});

test('the summary of a "no" names the other advisories OSV lists for the version, and the verdict stays empty', async () => {
  const report = await sources([inRange], [oldFix]).review('Our scanner flags demo-lib==3.10.0 for GHSA-8888-9999-cccc. True positive or not?');
  assert.equal(report.summary, 'No: GHSA-8888-9999-cccc does not apply to demo-lib 3.10.0 (PyPI); OSV lists it for versions before 3.9.4. OSV lists 1 other advisory for this version; the most severe is CVE-2099-1111 (high).');
  assert.equal(report.verdict, null, 'Secure would misdescribe a version with other known advisories');
});

test('Secure is issued only when the named alert does not apply and OSV lists nothing else for the version', async () => {
  const report = await sources([], [oldFix]).review('Our scanner flags demo-lib==3.10.0 for GHSA-8888-9999-cccc. True positive or not?');
  assert.equal(report.verdict, 'Secure');
  assert.equal(report.vulnerability_count, 0);
  assert.equal(report.summary, 'No: GHSA-8888-9999-cccc does not apply to demo-lib 3.10.0 (PyPI); OSV lists it for versions before 3.9.4.');
  for (const question of ['Is demo-lib==3.10.0 affected by GHSA-qqqq-rrrr-vvvv?', 'Is demo-lib==3.10.0 vulnerable?']) {
    assert.equal((await sources([], [oldFix]).review(question)).verdict, null, `${question}: an unknown alert or an empty list is not Secure`);
  }
});

test('a CVE whose record has no package data is answered through its aliased advisory', async () => {
  const cveOnly = { id: 'CVE-2099-2222', aliases: ['GHSA-8888-9999-cccc'], modified: '2026-01-01T00:00:00Z', affected: [] } as unknown as Advisory;
  const { review, vulnCalls } = sources([], [oldFix, cveOnly]);
  const report = await review('Our scanner flags CVE-2099-2222 on demo-lib==3.10.0. Is that alert valid?');
  assert.match(report.explanation!, /^No: CVE-2099-2222 does not apply to demo-lib 3\.10\.0 \(PyPI\)\. OSV lists it \(as GHSA-8888-9999-cccc\) for versions before 3\.9\.4, which does not include 3\.10\.0\./);
  assert.equal(report.verdict, 'Secure');
  assert.deepEqual(vulnCalls, ['CVE-2099-2222', 'GHSA-8888-9999-cccc']);
});

test('unknown and misattributed identifiers are called out instead of being confirmed', async () => {
  const unknown = await sources([inRange], []).review('Is demo-lib==3.10.0 affected by GHSA-qqqq-rrrr-vvvv?');
  assert.match(unknown.explanation!, /OSV has no record of GHSA-qqqq-rrrr-vvvv, so it cannot be confirmed/);
  assert.equal(unknown.verdict, null);
  const misplaced = await sources([inRange], [foreign]).review('Is demo-lib==3.10.0 affected by GHSA-cccc-ffff-gggg?');
  assert.match(misplaced.explanation!, /^No: GHSA-cccc-ffff-gggg is not an advisory for demo-lib; OSV lists it for other-lib \(npm\)\./);
});

test('a version with too many advisories still gets the named alert answered by identifier', async () => {
  const listed = record('GHSA-2222-3333-4444', [], [{ introduced: '2.3.0' }, { fixed: '2.3.1' }], { name: 'tensorflow', versions: ['2.3.0'] });
  const { review, vulnCalls } = sources('too_large', [listed]);
  const report = await review('Our scanner flags tensorflow==2.3.0 for GHSA-2222-3333-4444. Is it affected?');
  assert.match(report.explanation!, /^Yes: GHSA-2222-3333-4444 applies to tensorflow 2\.3\.0 \(PyPI\)/);
  assert.match(report.explanation!, /more advisories for tensorflow 2\.3\.0 \(PyPI\) than this review can process/);
  assert.equal(report.verdict, 'Needs changes');
  assert.deepEqual(vulnCalls, ['GHSA-2222-3333-4444']);
  assert.equal((report.target.packages as { advisory_list: string }[])[0]!.advisory_list, 'exceeds_budget');
});

test('when the version list and the ranges disagree, neither answer is claimed', async () => {
  const report = await sources([], [inRange]).review('Is demo-lib==3.10.0 affected by GHSA-2222-3333-4444?');
  assert.match(report.explanation!, /^Whether GHSA-2222-3333-4444 applies to demo-lib 3\.10\.0 \(PyPI\) could not be determined/);
  assert.equal(report.verdict, null);
});

test('range evaluation follows OSV event semantics and refuses to guess', () => {
  const target = { ecosystem: 'PyPI' as const, name: 'demo-lib', version: '2.4.0' };
  assert.equal(applicability(record('A', [], [{ introduced: '2.0' }, { fixed: '2.5' }]), target), 'affects');
  assert.equal(applicability(record('A', [], [{ introduced: '2.0' }, { fixed: '2.4.0' }]), target), 'does_not_affect');
  assert.equal(applicability(record('A', [], [{ introduced: '0' }, { last_affected: '2.4.0' }]), target), 'affects');
  assert.equal(applicability(record('A', [], [{ introduced: '1.0' }, { fixed: '1.5' }, { introduced: '2.3' }, { fixed: '2.6' }]), target), 'affects');
  assert.equal(applicability(record('A', [], [{ introduced: '3.0' }]), target), 'does_not_affect');
  assert.equal(applicability(record('A', [], [{ introduced: '0' }, { fixed: '2.5rc1' }]), target), 'undetermined');
  assert.equal(applicability(record('A', [], [{ introduced: '0' }], { versions: ['2.3.9'] }), target), 'does_not_affect', 'an explicit version list is authoritative');
  assert.equal(applicability(record('A', [], [{ introduced: '0' }], { name: 'x' }), target), 'not_for_package');
  assert.equal(describeRanges(record('A', [], [{ introduced: '2.3.0' }, { fixed: '2.3.1' }, { introduced: '3.0' }]), { ...target, version: '1' }), '2.3.0 up to but not including 2.3.1; 3.0 and later');
  assert.equal(compareVersions('PyPI', '3.10.0', '3.9.4'), 1);
  assert.equal(compareVersions('npm', '1.2.3', 'v1.2.3'), null);
});

test('a CVE alias named next to its GHSA is settled once, and a bare CVE record cannot break the answer', async () => {
  const bareCve = { id: 'CVE-2099-1111', aliases: [], modified: '2026-01-01T00:00:00Z', affected: [] } as unknown as Advisory;
  const { review, vulnCalls } = sources([inRange], [bareCve]);
  const report = await review('Dependabot raised GHSA-2222-3333-4444 (CVE-2099-1111) on demo-lib==3.10.0. Valid?');
  assert.match(report.explanation!, /^Yes: GHSA-2222-3333-4444 \(CVE-2099-1111\) applies/);
  assert.doesNotMatch(report.explanation!, /Whether CVE-2099-1111/);
  assert.deepEqual(vulnCalls, []);
});

test('an unreachable advisory record leaves that advisory undetermined instead of failing the answer', async () => {
  const lookup: Lookup = async () => ({ advisories: [], pages: [page], retrieved_at: '2026-11-21T00:00:00.000Z' });
  const down: VulnLookup = async () => { throw new ReviewError('source_unavailable', 'synthetic outage', 503); };
  const review = createReviewer(lookup, { exploitation: (async () => { throw new Error('not used'); }) as ExploitationLookup, vulnLookup: down });
  const report = await review('Is demo-lib==3.10.0 affected by GHSA-8888-9999-cccc?');
  assert.match(report.explanation!, /^Whether GHSA-8888-9999-cccc applies to demo-lib 3\.10\.0 \(PyPI\) could not be determined/);
});

test('a slow full list still leaves the named advisory answered by identifier', async () => {
  const listed = record('GHSA-2222-3333-4444', [], [{ introduced: '0' }, { fixed: '3.10.1' }]);
  const slow: Lookup = async () => { throw new ReviewError('source_timeout', 'synthetic slow list', 503); };
  const vulnLookup: VulnLookup = async () => ({ advisory: listed, page, retrieved_at: '2026-11-21T00:00:00.000Z' });
  const report = await createReviewer(slow, { vulnLookup, exploitation: (async () => { throw new Error('not used'); }) as ExploitationLookup })('Is demo-lib==3.10.0 affected by GHSA-2222-3333-4444?');
  assert.match(report.explanation!, /^Yes: GHSA-2222-3333-4444 applies to demo-lib 3\.10\.0 \(PyPI\)/);
  assert.match(report.explanation!, /full advisory list for demo-lib 3\.10\.0 \(PyPI\) could not be retrieved in time/);
  assert.equal((report.target.packages as { advisory_list: string }[])[0]!.advisory_list, 'timed_out');
});

test('a CVE record whose affected entries carry only Git ranges is read, not rejected', async () => {
  const { createOsvVulnLookup } = await import('../src/advisories/osv.js');
  const record = { id: 'CVE-2099-4242', aliases: ['GHSA-2222-3333-4444'], modified: '2026-01-01T00:00:00Z', affected: [{ ranges: [{ type: 'GIT', repo: 'https://example.com/x', events: [{ introduced: '0' }] }] }] };
  const lookup = createOsvVulnLookup({ fetch: (async () => Response.json(record)) as unknown as typeof fetch });
  const result = await lookup('CVE-2099-4242');
  assert.equal(result.advisory?.id, 'CVE-2099-4242');
  assert.deepEqual(result.advisory?.affected, []);
});
