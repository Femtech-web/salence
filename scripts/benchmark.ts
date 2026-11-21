import './cli-network.js';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { z } from 'zod';
import { createReviewer } from '../src/review/review.js';
import { createOsvLookup } from '../src/advisories/osv.js';
import { ReviewError } from '../src/errors.js';
import { readLimitedText } from '@x402/core/http';

const caseSchema = z.object({
  id: z.string(), category: z.enum(['javascript', 'source_code', 'raw_workflow', 'deployment_config', 'agent_action', 'credential_metadata', 'github_workflow', 'out_of_scope', 'rejection', 'advisory', 'manifest']),
  lineage: z.string(), target: z.string(), rationale: z.string(), reference: z.string(),
  expected_rules: z.array(z.string()).optional(), expected_advisories: z.array(z.string()).optional(),
  expected_http: z.number().int().optional(), challenge: z.boolean().optional(),
});
export function compareLabels(expected: string[], observed: string[]) {
  const unmatched = [...observed];
  let tp = 0;
  for (const label of expected) {
    const index = unmatched.indexOf(label);
    if (index >= 0) { tp++; unmatched.splice(index, 1); }
  }
  return { tp, fp: unmatched.length, fn: expected.length - tp };
}
export function ratio(successes: number, trials: number) {
  if (!trials) return { numerator: successes, denominator: trials, value: null, wilson95: null };
  const p = successes / trials, z = 1.96, d = 1 + z * z / trials;
  const center = (p + z * z / (2 * trials)) / d;
  const half = z * Math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / d;
  return { numerator: successes, denominator: trials, value: p, wilson95: [Math.max(0, center - half), Math.min(1, center + half)] };
}
type Result = { id: string; category: string; expected: string[]; observed: string[]; tp: number; fp: number; fn: number; passed: boolean; elapsed_ms: number; error?: string; report?: unknown; known_reference_only: boolean };
function metrics(rows: Result[]) {
  const sum = (field: 'tp' | 'fp' | 'fn') => rows.reduce((total, row) => total + row[field], 0);
  const tp = sum('tp'), fp = sum('fp'), fn = sum('fn');
  const negatives = rows.filter((r) => r.expected.length === 0);
  const times = rows.map((r) => r.elapsed_ms).sort((a, b) => a - b);
  return { cases: rows.length, tp, fp, fn, precision: ratio(tp, tp + fp), recall: ratio(tp, tp + fn),
    negative_cases_flagged: ratio(negatives.filter((r) => r.observed.length > 0).length, negatives.length),
    exact_case_matches: ratio(rows.filter((r) => r.passed).length, rows.length),
    execution_errors: rows.filter((r) => r.error).length,
    latency_ms: { median: times.length ? times[Math.ceil(times.length * 0.5) - 1] : null, p95: times.length ? times[Math.ceil(times.length * 0.95) - 1] : null, scope: 'Sequential local reviewer calls; not deployed capacity or availability.' },
  };
}

async function main() {
  const args = process.argv.slice(2);
  const suiteIndex = args.indexOf('--suite');
  const suiteArg = suiteIndex >= 0 ? args[suiteIndex + 1] : 'benchmark/cases.json';
  if (!suiteArg || !/^benchmark\/[a-z0-9.-]+\.json$/.test(suiteArg)) throw Error('Use --suite benchmark/NAME.json');
  if (suiteIndex >= 0) args.splice(suiteIndex, 2);
  const outputIndex = args.indexOf('--output');
  const outputArg = outputIndex >= 0 ? args[outputIndex + 1] : undefined;
  if (outputIndex >= 0) {
    if (!outputArg || !/^docs\/evidence\/benchmark-[a-z0-9.-]+\.json$/.test(outputArg)) throw Error('Use --output docs/evidence/benchmark-NAME.json');
    args.splice(outputIndex, 2);
  }
  const live = args[0] === '--live';
  const replayFile = args[0] === '--replay' ? args[1] : undefined;
  if (args.length > (replayFile ? 2 : 1) || (args[0] && !live && !replayFile)) throw Error('Usage: benchmark [--live | --replay RESULT_JSON] [--output docs/evidence/benchmark-NAME.json]');
  const raw = await readFile(suiteArg, 'utf8');
  const suite = z.object({ version: z.literal(1), cases: z.array(caseSchema) }).passthrough().parse(JSON.parse(raw));
  if (new Set(suite.cases.map((c) => c.id)).size !== suite.cases.length) throw Error('Duplicate case IDs.');
  const suiteHash = createHash('sha256').update(raw).digest('hex');
  const sourceCaptures: { request: string; status: number; body: string }[] = [];
  let replay: typeof sourceCaptures = [];
  if (replayFile) {
    const saved = JSON.parse(await readFile(replayFile, 'utf8'));
    if (saved.suite_sha256 !== suiteHash) throw Error('Replay suite hash differs; do not compare changed labels silently.');
    replay = saved.source_captures;
    if (!Array.isArray(replay)) throw Error('No source capture set in replay.');
  }
  const lookup = createOsvLookup({ fetch: async (url, init) => {
    const request = String(init?.body);
    if (replayFile) {
      const index = replay.findIndex((capture) => capture.request === request);
      if (index < 0) throw Error('Replay has no matching source request.');
      const capture = replay.splice(index, 1)[0]!;
      sourceCaptures.push(capture);
      return new Response(capture.body, { status: capture.status });
    }
    if (!live) throw Error('Offline benchmark must never access an advisory source.');
    const response = await fetch(url, init);
    const body = await readLimitedText(response.clone(), 2_000_000);
    sourceCaptures.push({ request, status: response.status, body });
    return response;
  } });
  const review = createReviewer(lookup);
  const results: Result[] = [];
  for (const item of suite.cases) {
    if (['advisory', 'manifest'].includes(item.category) && !live && !replayFile) continue;
    const expected = item.expected_rules ?? item.expected_advisories ?? [];
    const started = performance.now();
    let observed: string[] = [], error: string | undefined, report: unknown;
    let passed = false;
    try {
      const result = await review(item.target);
      report = result;
      if (item.expected_http) error = 'Expected rejection but analysis returned a successful report.';
      else if (item.expected_advisories) observed = result.findings.filter((f) => f.kind === 'advisory').map((f) => f.id);
      else observed = result.findings.map((f) => String(f.evidence[0]?.rule_id ?? 'unidentified_rule'));
    } catch (caught) {
      if (caught instanceof ReviewError && caught.statusCode === item.expected_http) passed = true;
      else error = caught instanceof ReviewError ? caught.code : 'execution_failed';
    }
    const counts = compareLabels(expected, observed);
    passed ||= !item.expected_http && !error && counts.fp === 0 && counts.fn === 0;
    results.push({ id: item.id, category: item.category, expected, observed, ...counts, passed, elapsed_ms: Math.round((performance.now() - started) * 100) / 100, ...(error ? { error } : {}), ...(report ? { report } : {}), known_reference_only: Boolean(item.expected_advisories) });
  }
  // Fault injection is explicitly synthetic; it measures refusal behavior, not
  // live reliability. A failed second manifest dependency must fail the whole review.
  const faults = [];
  for (const kind of ['source_failure', 'partial_manifest'] as const) {
    let calls = 0;
    const faulty = createReviewer(async () => {
      if (kind === 'source_failure' || ++calls === 2) throw new ReviewError('source_unavailable', 'Synthetic benchmark source fault.', 503);
      return { advisories: [], pages: [], retrieved_at: '2026-11-02T00:00:00Z' };
    });
    let rejectedUnknown = false;
    try { await faulty(kind === 'source_failure' ? 'npm:minimist@1.2.5' : JSON.stringify({ kind: 'package_json', manifest: { dependencies: { minimist: '1.2.5', json5: '2.2.1' } } })); }
    catch (error) { rejectedUnknown = error instanceof ReviewError && error.statusCode === 503; }
    faults.push({ id: kind, synthetic: true, failed_with_unknown: rejectedUnknown });
  }
  const primary = results.filter((r) => ['javascript', 'source_code', 'raw_workflow', 'deployment_config', 'agent_action', 'credential_metadata', 'github_workflow'].includes(r.category));
  const summary = {
    primary_rules: metrics(primary),
    advisory_boundaries: metrics(results.filter((r) => r.category === 'advisory')),
    correlated_manifest: metrics(results.filter((r) => r.category === 'manifest')),
    out_of_scope_challenges: metrics(results.filter((r) => r.category === 'out_of_scope')),
    rejection_cases: { cases: results.filter((r) => r.category === 'rejection').length, passed: results.filter((r) => r.category === 'rejection' && r.passed).length },
    synthetic_failure_checks: faults,
  };
  const mode = replayFile ? 'replay' : live ? 'live' : 'offline';
  const output = outputArg ?? `docs/evidence/benchmark-${mode}-${new Date().toISOString().slice(0, 10)}.json`;
  const sourceFiles = ['src/review/static-checks.ts', 'src/review/javascript-scope.ts', 'src/review/source-analysis.ts', 'src/review/workflow-analysis.ts', 'src/review/lockfile.ts', 'src/local/redaction.ts', 'src/review/target.ts', 'src/review/review.ts', 'src/advisories/osv.ts', 'scripts/benchmark.ts'];
  const codeHashes = Object.fromEntries(await Promise.all(sourceFiles.map(async (file) => [file, createHash('sha256').update(await readFile(file)).digest('hex')])));
  await writeFile(output, JSON.stringify({ checked_at: new Date().toISOString(), mode, suite_file: suiteArg, suite_sha256: suiteHash, node_version: process.version,
    code_sha256: codeHashes,
    rules_sha256: createHash('sha256').update(await readFile('src/review/static-checks.ts')).digest('hex'),
    methodology: suite, summary, results, source_captures: sourceCaptures,
    limitations: ['Self-authored evaluation, not an independent human audit or blinded holdout.', 'Cases were frozen before first execution; the existing implementation was visible to the author. Future tuning turns this suite into regression material.', 'Package labels cover two cited historical advisories; new source findings are unresolved label drift until independently reviewed, not automatically false positives.', 'The manifest shares advisory lineages with package cases and is not pooled into headline metrics.', 'Wilson intervals are descriptive for this convenience sample, not population accuracy guarantees.', 'No finding here establishes attacker control, exploitability, whole-repository security, production capacity or Telegraph payment success.'],
  }, null, 2) + '\n', { flag: 'wx' });
  console.log(JSON.stringify({ evidence_file: output, summary }, null, 2));
  // Report useful measurements even when targets fail. A nonzero exit makes a
  // failed case visible without relabeling it or modifying the detector to pass.
  if (results.some((r) => r.category !== 'out_of_scope' && !r.passed) || faults.some((f) => !f.failed_with_unknown)) process.exitCode = 1;
}
if (import.meta.url === new URL(process.argv[1] ?? '', 'file:').href) {
  main().catch((error) => { console.error(error instanceof Error ? error.message : 'Benchmark failed.'); process.exitCode = 1; });
}
