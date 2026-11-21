import './cli-network.js';
import { readFile, writeFile } from 'node:fs/promises';
import type { buildApp } from '../src/http/app.js';
import { reviewReportSchema } from '../src/review/contracts.js';
import { verifySignalEvidence } from './signal-evidence.js';
import { deeperCases } from './deeper-cases.js';
import { freshSyntheticTriageTarget } from './triage-case.js';

async function main() {
  const output = process.argv[2];
  if (!output || !/^docs\/evidence\/reviewer-[a-z0-9.-]+\.json$/.test(output)) throw Error('Supply docs/evidence/reviewer-NAME.json');
  const built: { buildApp: typeof buildApp } = await import(new URL('../dist/src/http/app.js', import.meta.url).href);
  const app = await built.buildApp();
  const observations: Record<string, unknown>[] = [];
  const origin = await app.listen({ host: '127.0.0.1', port: 0 });
  try {
    for (const [name, target, count, status] of [
      ...deeperCases.map((item) => [item.name, item.target, item.expectedCount, 200] as const),
      ['vulnerable-package', 'npm:minimist@1.2.5', 1, 200],
      ['tls-risk', JSON.stringify({ kind: 'deployment_config', config: { tls: { rejectUnauthorized: false } } }), 1, 200],
      ['benign-config', JSON.stringify({ kind: 'deployment_config', config: { environment: 'test', debug: false } }), 0, 200],
      ['unsupported-target', 'https://example.com/repository', null, 422],
    ] as const) {
      const response = await fetch(origin + '/review', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target }), signal: AbortSignal.timeout(20_000) });
      const body = await response.json();
      const report = reviewReportSchema.safeParse(body);
      // The historical minimist advisory is expected; future source changes are
      // visible failures, never silently rewritten labels.
      const passed = response.status === status && (status !== 200 || report.success && report.data.vulnerability_count === count && (count !== 0 || report.data.verdict === null));
      observations.push({ name, http_status: response.status, expected_count: count, actual_count: report.success ? report.data.vulnerability_count : null, passed });
    }
    const triageResponse = await fetch(origin + '/review', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target: freshSyntheticTriageTarget() }), signal: AbortSignal.timeout(25000) });
    const triage = reviewReportSchema.parse(await triageResponse.json());
    observations.push({ name: 'project-triage', http_status: triageResponse.status,
      passed: triageResponse.ok && triage.triage?.entries.some((e) => e.asset_id === 'public-api' && e.priority === 'urgent_review' && e.context_cves.includes('CVE-2021-44228')) === true && triage.triage.incidents[0]?.assessment === 'availability_report_not_compromise_evidence',
      canonical_finding_count: triage.vulnerability_count, priorities: triage.triage?.entries.map((e) => ({ asset_id: e.asset_id, priority: e.priority, finding_id: e.finding_id })) });
    for (const name of ['own', 'own-benign']) {
      const purchasePath = `docs/evidence/archive/telegraph-security-preflight-${name}-2026-11-02.json`;
      const purchase = JSON.parse(await readFile(purchasePath, 'utf8'));
      const stored = JSON.parse(await readFile(`docs/evidence/archive/signal-${purchase.response.signal_hash.slice(2)}.json`, 'utf8'));
      const verification = verifySignalEvidence(stored.envelope, purchase);
      observations.push({ name: `historical-paid-${name}-integrity`, passed: verification.commitment_verified,
        signal_hash: verification.signal_hash, canonical_differences: verification.canonical_differences });
    }
  } finally { await app.close(); }
  const passed = observations.every((o) => o.passed);
  await writeFile(output, JSON.stringify({ checked_at: new Date().toISOString(), node: process.version, passed,
    method: 'Compiled Node HTTP server on ephemeral localhost port; real OSV request; offline recomputation of two historical paid commitments. No wallet, API key or payment.',
    observations, limitations: ['Operator-run reproducibility check, not independent external assessment.', 'Historical commitments prove integrity of saved reports, not current hosted scope or a new purchase.', 'The Node engine retains extended offline coverage; public Worker admission is separately verified with worker:smoke.'] }, null, 2) + '\n', { flag: 'wx' });
  console.log(JSON.stringify({ evidence_file: output, passed, observations }));
  if (!passed) process.exitCode = 1;
}
main().catch(() => { console.error('Reviewer check failed; no credentials were accessed or printed.'); process.exitCode = 1; });
