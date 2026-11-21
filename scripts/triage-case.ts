// Fixed sanitized assertions keep paid request journals stable across attempts.
export const triageTarget = JSON.stringify({ kind: 'project_triage',
  assets: [
    { id: 'public-api', package: { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core', version: '2.14.1' },
      exposure: { environment: 'production', network: 'internet', usage: 'runtime', reachability: 'reported_reachable', observed_at: '2026-11-03T00:00:00Z', evidence_ref: 'synthetic-deployment-snapshot' } },
    { id: 'php-client', package: { ecosystem: 'Packagist', name: 'guzzlehttp/guzzle', version: '6.5.5' },
      exposure: { environment: 'production', network: 'internal', usage: 'runtime', reachability: 'unknown', observed_at: '2026-11-03T00:00:00Z', evidence_ref: 'synthetic-composer-inventory' } },
  ], context_cves: ['CVE-2021-44228'],
  incidents: [{ id: 'status-report', asset_ids: ['public-api'], category: 'availability', state: 'reported', observed_at: '2026-11-03T00:00:00Z', evidence_ref: 'synthetic-status-event' }],
});
// A distinct one-asset comparison, never a retry of the settled two-asset call.
const small = JSON.parse(triageTarget) as { assets: unknown[] };
small.assets = small.assets.slice(0, 1);
export const triageSmallTarget = JSON.stringify(small);

// Unpaid conformance scenarios must remain fresh without changing completed
// paid-operation journals. These are newly generated synthetic assertions,
// never a claim that an actual deployment was inspected at this time.
export function freshSyntheticTriageTarget(): string {
  const scenario = JSON.parse(triageTarget) as { assets: { exposure: { observed_at: string } }[]; incidents: { observed_at: string }[] };
  const timestamp = new Date().toISOString();
  for (const asset of scenario.assets) asset.exposure.observed_at = timestamp;
  for (const incident of scenario.incidents) incident.observed_at = timestamp;
  return JSON.stringify(scenario);
}
