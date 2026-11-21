import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { toWire } from '../src/review/wire.js';
import { createReviewer } from '../src/review/review.js';
import type { Lookup } from '../src/advisories/osv.js';

// Synthetic OSV-shaped advisories with long text, the shape that made real answers 50-110 KB.
const many = (n: number) => Array.from({ length: n }, (_, i) => ({
  id: `GHSA-${String(2222 + i).padStart(4, '2')}-3333-4444`, aliases: [`CVE-2099-${String(1000 + i)}`], modified: '2026-01-01T00:00:00Z',
  summary: `Synthetic advisory ${i}. ${'Long explanatory text. '.repeat(40)}`,
  affected: [{ package: { name: 'fixture-package', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.0.0' }] }] }],
  database_specific: { severity: 'HIGH', cwe_ids: ['CWE-79'] },
  references: Array.from({ length: 12 }, (_, j) => ({ type: 'WEB', url: `https://example.com/advisory/${i}/${j}` })),
}));
const lookup: Lookup = async () => ({ advisories: many(40) as never, pages: [{ sha256: 'e'.repeat(64), bytes: 1 }], retrieved_at: '2026-11-21T00:00:00.000Z' });

test('the compact answer keeps canonical fields, bounds findings and stays small', async () => {
  const report = await createReviewer(lookup, { exploitation: async () => { throw new Error('unused'); } })('npm:fixture-package@1.0.0');
  const wire = toWire(report) as ReturnType<typeof toWire> & { detail: Record<string, unknown>; findings: unknown[] };
  assert.deepEqual([wire.verdict, wire.vulnerability_count, wire.summary], [report.verdict, report.vulnerability_count, report.summary]);
  assert.equal(wire.findings.length, 25);
  assert.equal((wire.issues as string[]).length, 20);
  assert.equal(wire.detail.findings_total, 40);
  assert.equal(wire.detail.full_report_sha256, createHash('sha256').update(JSON.stringify(report)).digest('hex'), 'the compact answer stays auditable against the full report');
  assert.ok(JSON.stringify(report).length > 60_000);
  assert.ok(JSON.stringify(wire).length < 12_000, `compact answer is ${JSON.stringify(wire).length} bytes`);
  assert.equal(toWire(report, 'full'), report);
});
