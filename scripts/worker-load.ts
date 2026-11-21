import './cli-network.js';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { reviewReportSchema } from '../src/review/contracts.js';
import { deeperCases } from './deeper-cases.js';
import { triageTarget } from './triage-case.js';

const origin = 'https://telegraph-evidence-security.truly-learning-app.workers.dev';
type Scenario = { name: string; target: string; expectedStatus: number; expectedCount?: number };
const js = (code: string) => JSON.stringify({ kind: 'javascript', code });
export function loadScenarios(profile: 'extended' | 'free' | 'developer' | 'deeper' | 'triage' = 'extended'): Scenario[] {
  if (profile === 'triage') {
    const benign = JSON.parse(triageTarget) as { assets: { id: string; package: { ecosystem: string; name: string; version: string }; exposure: { observed_at: string } }[]; context_cves?: string[]; incidents?: unknown[] };
    benign.assets = [{ ...benign.assets[0]!, package: { ecosystem: 'npm', name: 'minimist', version: '1.2.8' } }];
    delete benign.context_cves; delete benign.incidents;
    const future = structuredClone(benign); future.assets[0]!.exposure.observed_at = '2099-01-01T00:00:00Z';
    return [
      { name: 'project-triage', target: triageTarget, expectedStatus: 200 },
      { name: 'project-no-advisories', target: JSON.stringify(benign), expectedStatus: 200, expectedCount: 0 },
      ...deeperCases.filter((s) => ['typescript-shell', 'raw-workflow'].includes(s.name)).map((s) => ({ ...s, expectedStatus: 200 })),
      { name: 'php-package', target: JSON.stringify({ kind: 'package_version', package: { ecosystem: 'Packagist', name: 'guzzlehttp/guzzle', version: '6.5.5' } }), expectedStatus: 200 },
      { name: 'future-observation-refusal', target: JSON.stringify(future), expectedStatus: 422 },
      { name: 'unknown-ecosystem-refusal', target: JSON.stringify({ kind: 'package_version', package: { ecosystem: 'unknown', name: 'package', version: '1.0.0' } }), expectedStatus: 422 },
      { name: 'php-cve-context-only', target: JSON.stringify({ kind: 'vulnerability_context', cves: ['CVE-2026-109618', 'CVE-2026-109619'] }), expectedStatus: 200 },
    ];
  }
  if (profile === 'deeper') return [
    ...deeperCases.filter((item) => item.name !== 'resolved-lockfile').map((item) => ({ ...item, expectedStatus: 200 })),
    { name: 'source-dense', target: JSON.stringify({ kind: 'source_code', language: 'typescript', code: 'eval(input as string);'.repeat(100) }), expectedStatus: 200, expectedCount: 100 },
    { name: 'source-budget-refusal', target: JSON.stringify({ kind: 'source_code', language: 'typescript', code: 'eval(input as string);'.repeat(101) }), expectedStatus: 422 },
    { name: 'workflow-alias-refusal', target: JSON.stringify({ kind: 'github_workflow_yaml', yaml: 'on: &trigger push\njobs: {}' }), expectedStatus: 422 },
    { ...deeperCases[0]!, expectedStatus: 200 },
  ];
  if (profile === 'developer') return [
    ...loadScenarios('free').slice(0, 4),
    { name: 'javascript-review', target: js('eval(input);'), expectedStatus: 200, expectedCount: 1 },
    { name: 'agent-policy', target: JSON.stringify({ kind: 'agent_action', action: { operation: 'execute_process', instruction_origin: 'external_content', approval: 'unknown', impact: 'destructive', scope: 'workspace', execution: 'shell', code_origin: 'unverified_remote', data_classes: ['public'] } }), expectedStatus: 200, expectedCount: 3 },
    { name: 'osv-package', target: 'npm:lodash@4.17.15', expectedStatus: 200 },
    { name: 'two-package-manifest', target: JSON.stringify({ kind: 'package_json', manifest: { dependencies: { minimist: '1.2.5', json5: '2.2.1' } } }), expectedStatus: 200, expectedCount: 2 },
  ];
  if (profile === 'free') {
    const config = (settings: object) => JSON.stringify({ kind: 'deployment_config', config: settings });
    return [
      { name: 'small-benign', target: config({ environment: 'test', debug: false }), expectedStatus: 200, expectedCount: 0 },
      { name: 'tls-risk', target: config({ tls: { rejectUnauthorized: false } }), expectedStatus: 200, expectedCount: 1 },
      { name: 'two-indicators', target: config({ environment: 'production', debug: true, tls: { rejectUnauthorized: false } }), expectedStatus: 200, expectedCount: 2 },
      { name: 'max-target-config', target: config({ environment: 'production', debug: false }).padEnd(1024), expectedStatus: 200, expectedCount: 0 },
      { name: 'javascript-refusal', target: js('eval(input);'), expectedStatus: 422 },
      { name: 'manifest-refusal', target: JSON.stringify({ kind: 'package_json', manifest: { dependencies: { minimist: '1.2.5' } } }), expectedStatus: 422 },
      { name: 'osv-minimist', target: 'npm:minimist@1.2.5', expectedStatus: 200 },
      { name: 'osv-json5', target: 'npm:json5@2.2.1', expectedStatus: 200 },
    ];
  }
  const flat = Array.from({ length: 1300 }, (_, i) => `let item${i}=0;`).join('');
  const dense = 'eval(input);'.repeat(1500);
  const nested = '{'.repeat(80) + 'eval(input);' + '}'.repeat(80);
  return [
    { name: 'small-benign', target: js('const record = { id: 1 }; JSON.stringify(record);'), expectedStatus: 200, expectedCount: 0 },
    { name: 'scope-positive', target: js('function local(eval) { return eval; }\neval(input);'), expectedStatus: 200, expectedCount: 1 },
    { name: 'large-flat', target: js(flat), expectedStatus: 200, expectedCount: 0 },
    { name: 'dense-findings', target: js(dense), expectedStatus: 200, expectedCount: 1500 },
    { name: 'nested-blocks', target: js(nested), expectedStatus: 200, expectedCount: 1 },
    { name: 'invalid-scope', target: js('with (tools) { eval(input); }'), expectedStatus: 422 },
    { name: 'osv-package', target: 'npm:lodash@4.17.15', expectedStatus: 200 },
    { name: 'manifest-ten', target: JSON.stringify({ kind: 'package_json', manifest: { dependencies: {
      minimist: '1.2.5', json5: '2.2.1', lodash: '4.17.15', ms: '2.1.3', semver: '7.7.2',
      acorn: '8.15.0', debug: '4.4.1', picomatch: '4.0.2', 'brace-expansion': '2.0.1', 'ansi-regex': '5.0.1',
    } } }), expectedStatus: 200 },
  ];
}
export function percentiles(values: number[]) {
  const sorted = [...values].sort((a, b) => a - b);
  const pick = (q: number) => sorted.length ? sorted[Math.ceil(sorted.length * q) - 1]! : null;
  return { samples: sorted.length, p50: pick(0.5), p95: pick(0.95), max: sorted.at(-1) ?? null };
}
async function main() {
  const output = process.argv[2];
  if (!output || !/^docs\/evidence\/cloudflare-load-[a-z0-9.-]+\.json$/.test(output)) throw Error('Usage: worker-load docs/evidence/cloudflare-load-NAME.json');
  // Fail before sending any traffic if this evidence already exists.
  try { await readFile(output); throw Error('Evidence already exists; choose a new output.'); }
  catch (error) { if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) throw error; }
  const startedAt = new Date().toISOString();
  const scenarios = loadScenarios(process.argv[3] === '--triage' ? 'triage' : process.argv[3] === '--deeper' ? 'deeper' : process.argv[3] === '--developer' ? 'developer' : process.argv[3] === '--free' ? 'free' : 'extended');
  const observations: Record<string, unknown>[] = [];
  let writes = Promise.resolve();
  const save = () => {
    const snapshot = JSON.stringify(observations);
    writes = writes.then(async () => {
    const observations = JSON.parse(snapshot) as Record<string, unknown>[];
    const normal = observations.filter((o) => o.phase !== 'quota-probe');
    const byScenario = Object.fromEntries(scenarios.map((s) => {
      const rows = normal.filter((o) => o.scenario === s.name);
      return [s.name, { requests: rows.length, matched_expectation: rows.filter((o) => o.matched).length,
        http_statuses: rows.map((o) => o.http_status), round_trip_ms: percentiles(rows.filter((o) => typeof o.duration_ms === 'number').map((o) => o.duration_ms as number)) }];
    }));
    await writeFile(output, JSON.stringify({ started_at: startedAt, checked_at: new Date().toISOString(), origin,
      scope: 'Direct synthetic traffic from one client; no Engine calls, no purchases, no independent adoption.',
      traffic_policy: '16 reviews per round, maximum concurrency 4, 65-second spacing between rounds; one bounded static quota probe. Upstream request counts depend on the declared profile; observed source pages are recorded separately.',
      scenarios: scenarios.map((s) => ({ ...s, target_sha256: createHash('sha256').update(s.target).digest('hex'), target_chars: s.target.length })),
      summary: { total_requests: observations.length, normal_requests: normal.length, normal_expectation_matches: normal.filter((o) => o.matched).length, by_scenario: byScenario },
      cpu_time: 'Not measured by this client; use Cloudflare analytics over this interval.',
      observations, limitations: ['Small, bounded single-client experiment, not a capacity certification or uptime SLO.', 'Client times include DNS/TLS/network/read latency and are not CPU time.', 'Rate limiter and concurrency apply per location/isolate; counts are not strict global quotas.', 'Quota probes are intentional refusal tests and must not be counted as service outages.', 'No raw application inputs, secrets or other users traffic are captured.'],
    }, null, 2) + '\n');
    });
    return writes;
  };
  async function send(scenario: Scenario, phase: string, concurrency: number) {
    const start = performance.now();
    let observation: Record<string, unknown>;
    try {
      const response = await fetch(`${origin}/review`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target: scenario.target }), signal: AbortSignal.timeout(20_000), redirect: 'error' });
      const reader = response.body?.getReader();
      const chunks: Uint8Array[] = [];
      let bytes = 0;
      if (reader) {
        while (true) {
          const chunk = await reader.read();
          if (chunk.done) break;
          bytes += chunk.value.byteLength;
          if (bytes > 4 * 1024 * 1024) { await reader.cancel(); throw Error('response_too_large'); }
          chunks.push(chunk.value);
        }
      }
      const raw = Buffer.concat(chunks).toString('utf8');
      let body: unknown;
      try { body = JSON.parse(raw); } catch { body = null; }
      const report = reviewReportSchema.safeParse(body);
      const matched = response.status === scenario.expectedStatus && (scenario.expectedStatus !== 200 || (report.success && (scenario.expectedCount === undefined || report.data.vulnerability_count === scenario.expectedCount)));
      observation = { phase, scenario: scenario.name, concurrency, at: new Date().toISOString(), http_status: response.status, duration_ms: Math.round(performance.now() - start),
        response_bytes: Buffer.byteLength(raw), response_sha256: createHash('sha256').update(raw).digest('hex'), matched,
        finding_count: report.success ? report.data.vulnerability_count : null, source_pages: report.success ? report.data.source.pages.length : null,
        error: report.success ? null : (body as { error?: string } | null)?.error ?? 'non_report_response',
        retry_after: response.headers.get('retry-after'), cf_ray: response.headers.get('cf-ray'), server: response.headers.get('server') };
    } catch { observation = { phase, scenario: scenario.name, concurrency, at: new Date().toISOString(), duration_ms: Math.round(performance.now() - start), http_status: null, matched: false, error: 'network_or_timeout' }; }
    observations.push(observation);
    await save();
    console.log(JSON.stringify(observation));
  }
  // Three rounds each contain sequential and concurrency-4 work, plus realistic
  // source requests. Keep stress off upstream OSV: static cases are the burst.
  for (let round = 0; round < 3; round++) {
    const roundStarted = performance.now();
    for (const scenario of scenarios) await send(scenario, `round-${round + 1}-sequential`, 1);
    for (let burst = 0; burst < 2; burst++) {
      const work = scenarios.slice(0, 4);
      await Promise.all(work.map((scenario) => send(scenario, `round-${round + 1}-burst-${burst + 1}`, 4)));
    }
    if (round < 2) {
      const remaining = Math.max(0, 65_000 - (performance.now() - roundStarted));
      for (let elapsed = 0; elapsed < remaining; elapsed += 30_000) await new Promise((r) => setTimeout(r, Math.min(30_000, remaining - elapsed)));
    }
  }
  // One known static input, bounded at 20 extra calls. Stop at the first 429,
  // rather than flooding the service or multiplying advisory requests.
  for (let i = 0; i < 20; i++) {
    await send({ name: 'quota-static', target: JSON.stringify({ kind: 'deployment_config', config: { environment: 'test', debug: false } }), expectedStatus: 200, expectedCount: 0 }, 'quota-probe', 1);
    if (observations.at(-1)?.http_status === 429) break;
  }
  await new Promise((r) => setTimeout(r, 35_000));
  await new Promise((r) => setTimeout(r, 30_000));
  await send(scenarios[0]!, 'recovery', 1);
  await save();
  const normalPassed = observations.filter((o) => o.phase !== 'quota-probe').every((o) => o.matched);
  console.log(JSON.stringify({ evidence_file: output, requests: observations.length, normal_passed: normalPassed }));
  if (!normalPassed) process.exitCode = 1;
}
if (import.meta.url === new URL(process.argv[1] ?? '', 'file:').href) {
  main().catch((error) => { console.error(error instanceof Error ? error.message : 'Load check failed.'); process.exitCode = 1; });
}
