import './cli-network.js';
import { writeFile } from 'node:fs/promises';
import { createReviewer } from '../src/review/review.js';
import { createOsvLookup } from '../src/advisories/osv.js';
import { reviewReportSchema } from '../src/review/contracts.js';
import { freshSyntheticTriageTarget } from './triage-case.js';

// Source-lineage regression expectations, not independent accuracy or universal
// clean labels. Initial Guzzle/Go CVE typos are preserved in triage-local evidence
// and corrected against the upstream advisories, without changing the detector.
const packages = [
  ['npm', 'minimist', '1.2.5', '1.2.8', 'CVE-2021-44906'],
  ['PyPI', 'Jinja2', '3.1.2', '3.1.6', 'CVE-2024-34064'],
  ['Packagist', 'guzzlehttp/guzzle', '6.5.5', '6.5.8', 'CVE-2022-29248'],
  ['Maven', 'org.apache.logging.log4j:log4j-core', '2.14.1', '2.17.1', 'CVE-2021-44228'],
  ['Go', 'golang.org/x/text', 'v0.3.7', 'v0.3.8', 'CVE-2022-32149'],
  ['crates.io', 'time', '0.2.22', '0.3.44', 'RUSTSEC-2020-0071'],
  ['NuGet', 'Newtonsoft.Json', '12.0.1', '13.0.3', 'CVE-2024-21907'],
  ['RubyGems', 'rack', '2.2.0', '2.2.8', 'CVE-2022-30122'],
] as const;
async function main() {
  const output = process.argv[2]; const remote = process.argv[3] === '--public';
  if (!output || !/^docs\/evidence\/triage-[a-z0-9.-]+\.json$/.test(output)) throw Error('Supply docs/evidence/triage-NAME.json [--public]');
  await writeFile(output, '{}\n', { flag: 'wx' });
  const local = createReviewer(createOsvLookup({ maxPages: 3, maxResponseBytes: 262144, maxAdvisories: 128 }));
  const observations: Record<string, unknown>[] = [];
  const execute = async (target: string) => {
    if (!remote) return local(target);
    const response = await fetch('https://telegraph-evidence-security.truly-learning-app.workers.dev/review', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target }), signal: AbortSignal.timeout(25000), redirect: 'error' });
    if (!response.ok) throw Error(`http_${response.status}`);
    return reviewReportSchema.parse(await response.json());
  };
  for (const [ecosystem, name, vulnerable, fixed, lineage] of packages) {
    for (const [version, expected] of [[vulnerable, true], [fixed, false]] as const) {
      const target = JSON.stringify({ kind: 'package_version', package: { ecosystem, name, version } });
      const start = performance.now();
      try {
        const report = await execute(target);
        const present = report.findings.some((f) => f.aliases.includes(lineage));
        observations.push({ ecosystem, name, version, lineage, expected_lineage_present: expected, lineage_present: present, passed: present === expected, elapsed_ms: Math.round(performance.now() - start), report });
      } catch { observations.push({ ecosystem, name, version, lineage, passed: false, error: 'source_or_expectation_failure', elapsed_ms: Math.round(performance.now() - start) }); }
    }
  }
  try {
    const report = await execute(freshSyntheticTriageTarget());
    const entry = report.triage?.entries.find((e) => e.asset_id === 'public-api' && e.context_cves.includes('CVE-2021-44228'));
    const passed = entry?.priority === 'urgent_review' && entry.exploitability === 'not_verified' && report.triage?.incidents[0]?.assessment === 'availability_report_not_compromise_evidence';
    observations.push({ case: 'project-correlation', passed, report });
  } catch { observations.push({ case: 'project-correlation', passed: false, error: 'source_or_expectation_failure' }); }
  const passed = observations.every((o) => o.passed);
  await writeFile(output, JSON.stringify({ checked_at: new Date().toISOString(), mode: remote ? 'direct deployed Worker' : 'local reviewer', passed,
    method: 'Real advisory/context requests for eight ecosystems, each with a fixed historical advisory lineage present/absent pair; other advisories may remain in fixed-lineage controls. Sanitized synthetic deployment/incident assertions for actual source-driven project triage. No code execution, credential use or payment. Not independent security accuracy.', observations }, null, 2) + '\n');
  console.log(JSON.stringify({ evidence_file: output, passed, observations: observations.map(({ report: _report, ...item }) => item) }));
  if (!passed) process.exitCode = 1;
}
main().catch(() => { console.error('Triage check could not complete; no raw credentials or source errors printed.'); process.exitCode = 1; });
