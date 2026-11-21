import test from 'node:test';
import assert from 'node:assert/strict';
import { parseReviewTarget } from '../src/review/target.js';
import { packageSchema } from '../src/review/packages.js';
import { projectSchema } from '../src/review/project-schema.js';
import { reviewProject } from '../src/review/project-triage.js';
import { createReviewer } from '../src/review/review.js';
import { createOsvLookup } from '../src/advisories/osv.js';
import type { ExploitationLookup } from '../src/advisories/exploitation.js';
import type { Lookup } from '../src/advisories/osv.js';
import { ReviewError } from '../src/errors.js';

// Synthetic fault/policy fixtures only; these are never used as live evidence.
const now = Date.parse('2026-11-03T12:00:00Z');
const cve = 'CVE-2099-1001';
const exposure = () => ({ environment: 'production', network: 'internet', usage: 'runtime', reachability: 'reported_reachable', observed_at: '2026-11-03T11:00:00Z', evidence_ref: 'authorized-snapshot-1' });
const project = () => ({ kind: 'project_triage', assets: [{ id: 'api', package: { ecosystem: 'npm', name: 'synthetic-package', version: '1.0.0' }, exposure: exposure() }] });
const advisory: Lookup = async (pkg, signal) => {
  assert.ok(signal);
  return { retrieved_at: '2026-11-03T11:59:00Z', pages: [], advisories: [{ id: 'SYNTHETIC-1', aliases: [cve], modified: '2026-11-02T00:00:00Z', affected: [{ package: { name: pkg.name, ecosystem: pkg.ecosystem } }], database_specific: { severity: 'HIGH' } }] };
};
const context = (listed = true, score: string | null = '0.990000'): ExploitationLookup => async (ids, signal) => {
  assert.ok(signal);
  return { retrieved_at: '2026-11-03T12:00:00Z', pages: [], records: ids.map((id) => ({ cve: id,
    kev: { listed, catalog_version: 'synthetic', released_at: '2026-11-03T00:00:00Z', retrieved_at: '2026-11-03T12:00:00Z', date_added: listed ? '2026-11-01' : null, required_action: listed ? 'Synthetic action' : null, ransomware_use: null },
    epss: score === null ? null : { score, percentile: '0.990000', date: '2026-11-03' } })) };
};
test('project joins a matched CVE with source context and dated caller exposure without asserting compromise', async () => {
  const input = projectSchema.parse(project());
  const report = await reviewProject(input, advisory, context(), now);
  assert.equal(report.findings.length, 1); assert.equal(report.triage?.entries[0]?.priority, 'urgent_review');
  assert.equal(report.triage?.entries[0]?.asset_id, 'api');
  assert.equal(report.triage?.entries[0]?.exploitability, 'not_verified');
  assert.equal(report.triage?.exposure_origin, 'caller_assertions');
  assert.equal(report.risk_context?.[0]?.epss?.score, '0.990000');
  assert.equal(report.findings[0]?.severity, 'high');
});
test('stale/unknown exposure cannot create urgent review even for KEV; known finding remains', async () => {
  for (const change of [{ observed_at: '2026-10-01T00:00:00Z' }, { reachability: 'unknown' }, { network: 'none' }, { usage: 'build' }]) {
    const p = project(); Object.assign(p.assets[0]!.exposure, change);
    const report = await reviewProject(projectSchema.parse(p), advisory, context(), now);
    assert.equal(report.triage?.entries[0]?.priority, 'high_review');
    assert.equal(report.vulnerability_count, 1); assert.equal(report.verdict, 'Needs changes');
  }
});
test('EPSS alone never proves compromise, clears a finding or changes source severity', async () => {
  const input = projectSchema.parse(project());
  const low = await reviewProject(input, advisory, context(false, '0.000000'), now);
  const high = await reviewProject(input, advisory, context(false, '0.999999'), now);
  const absent = await reviewProject(input, advisory, context(false, null), now);
  for (const report of [low, high, absent]) {
    assert.equal(report.triage?.entries[0]?.priority, 'high_review'); assert.equal(report.findings[0]?.severity, 'high'); assert.equal(report.vulnerability_count, 1);
  }
  assert.equal(absent.risk_context?.[0]?.epss, null);
});
test('duplicate package assets query once; shared advisory counts once but preserves separate exposure priorities', async () => {
  const p = project(); p.assets.push({ ...p.assets[0]!, id: 'build', exposure: { ...exposure(), usage: 'build', network: 'none' } });
  let calls = 0;
  const report = await reviewProject(projectSchema.parse(p), async (...args) => { calls++; return advisory(...args); }, context(), now);
  assert.equal(calls, 1); assert.equal(report.vulnerability_count, 1); assert.equal(report.triage?.entries.length, 2);
  assert.deepEqual(report.triage?.entries.map((e) => [e.asset_id, e.priority]), [['api', 'urgent_review'], ['build', 'high_review']]);
});
test('availability incidents and unverified security alerts never create vulnerability or compromise findings', async () => {
  const p = { ...project(), incidents: [
    { id: 'outage', asset_ids: ['api'], category: 'availability', state: 'reported', observed_at: '2026-11-03T10:00:00Z', evidence_ref: 'status-snapshot' },
    { id: 'alert', asset_ids: ['api'], category: 'security_alert', state: 'reported', observed_at: '2026-11-03T10:00:00Z', evidence_ref: 'authorized-log' },
  ] };
  const report = await reviewProject(projectSchema.parse(p), async () => ({ advisories: [], pages: [], retrieved_at: '2026-11-03T12:00:00Z' }), async () => { throw Error('No matched CVEs, no enrichment'); }, now);
  assert.equal(report.vulnerability_count, 0); assert.equal(report.verdict, null);
  assert.equal(report.triage?.incidents[0]?.assessment, 'availability_report_not_compromise_evidence');
  assert.equal(report.triage?.incidents[1]?.assessment, 'security_alert_not_independently_verified');
});
test('unrelated/missing/duplicate enrichment identities and required-source failures invalidate the whole review', async () => {
  const input = projectSchema.parse(project());
  for (const failure of [
    async () => { throw new ReviewError('source_unavailable', 'Synthetic failure', 503); },
    async () => ({ records: [], pages: [], retrieved_at: '2026-11-03T12:00:00Z' }),
    async (_ids: string[], signal?: AbortSignal) => context()(['CVE-2099-9999'], signal),
  ]) await assert.rejects(reviewProject(input, advisory, failure, now));
  await assert.rejects(reviewProject(input, async () => { throw Error('offline'); }, context(), now));
});
test('more than five matched CVEs requires explicit selection; remaining findings/context gaps stay visible', async () => {
  const many: Lookup = async (pkg) => ({ retrieved_at: '2026-11-03T12:00:00Z', pages: [], advisories: Array.from({ length: 6 }, (_, i) => ({ id: `SYNTHETIC-${i}`, aliases: [`CVE-2099-100${i}`], modified: '2026-11-02T00:00:00Z', affected: [{ package: { name: pkg.name, ecosystem: pkg.ecosystem } }] })) });
  await assert.rejects(reviewProject(projectSchema.parse(project()), many, context(), now), (e) => e instanceof ReviewError && e.code === 'context_selection_required');
  const report = await reviewProject(projectSchema.parse({ ...project(), context_cves: ['CVE-2099-1000'] }), many, context(), now);
  assert.equal(report.vulnerability_count, 6); assert.equal(report.triage?.unselected_context_cves.length, 5);
  assert.equal(report.risk_context?.length, 1);
});
test('unrelated selected CVE, future observations and secret/raw incident fields are refused', async () => {
  await assert.rejects(reviewProject(projectSchema.parse({ ...project(), context_cves: ['CVE-2099-9999'] }), advisory, context(), now));
  const future = project(); future.assets[0]!.exposure.observed_at = '2026-12-01T00:00:00Z';
  let calls = 0;
  await assert.rejects(reviewProject(projectSchema.parse(future), async (...args) => { calls++; return advisory(...args); }, context(), now));
  assert.equal(calls, 0);
  assert.throws(() => projectSchema.parse({ ...project(), token: 'synthetic-secret' }));
  assert.throws(() => projectSchema.parse({ ...project(), assets: [project().assets[0], project().assets[0]] }));
  assert.throws(() => projectSchema.parse({ ...project(), incidents: [{ id: 'bad', asset_ids: ['other'], category: 'availability', state: 'reported', observed_at: '2026-11-03T10:00:00Z', evidence_ref: 'ref' }] }));
});
test('normalized package target supports eight ecosystem identities; ranges, URLs and unknown ecosystems refused', () => {
  for (const [ecosystem, name, version] of [
    ['npm', '@scope/pkg', '1.0.0'], ['PyPI', 'Django', '4.2.0'], ['Packagist', 'symfony/http-foundation', '5.4.0'], ['Maven', 'org.apache.logging.log4j:log4j-core', '2.14.1'],
    ['Go', 'golang.org/x/text', 'v0.3.7'], ['crates.io', 'TIME', '0.2.22'], ['NuGet', 'Newtonsoft.Json', '12.0.1'], ['RubyGems', 'rack', '2.2.0'],
  ]) assert.equal(parseReviewTarget(JSON.stringify({ kind: 'package_version', package: { ecosystem, name, version } })).kind, 'packages');
  for (const change of [{ version: '^1.2.3' }, { version: 'latest' }, { version: '>=1.0' }, { ecosystem: 'unknown' }, { name: 'https://private.invalid' }]) assert.equal(packageSchema.safeParse({ ecosystem: 'npm', name: 'example', version: '1.2.3', ...change }).success, false);
  assert.throws(() => parseReviewTarget(JSON.stringify({ kind: 'source_code', language: 'php', code: '<?php echo 1;' })));
});
test('OSV identity equivalence is limited to documented PyPI/NuGet/crates spelling rules', async () => {
  for (const [ecosystem, requested, returned] of [['PyPI', 'some-pkg', 'Some_Pkg'], ['NuGet', 'some.pkg', 'Some.Pkg'], ['crates.io', 'some-pkg', 'some_pkg']] as const) {
    const lookup = createOsvLookup({ fetch: async () => Response.json({ vulns: [{ id: 'SYNTHETIC:1', modified: '2026-11-03T00:00:00Z', affected: [{ package: { ecosystem, name: returned } }] }] }) });
    const report = await createReviewer(lookup)(JSON.stringify({ kind: 'package_version', package: { ecosystem, name: requested, version: '1.0.0' } }));
    assert.equal(report.vulnerability_count, 1);
  }
  await assert.rejects(createOsvLookup({ fetch: async () => Response.json({ vulns: [{ id: 'SYNTHETIC', modified: '2026-11-03T00:00:00Z', affected: [{ package: { ecosystem: 'Packagist', name: 'different/package' } }] }] }) })({ ecosystem: 'Packagist', name: 'vendor/package', version: '1.0.0' }));
});
