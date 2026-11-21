import './cli-network.js';
import { readFile, writeFile } from 'node:fs/promises';
import { createOsvLookup } from '../src/advisories/osv.js';
import { createReviewer } from '../src/review/review.js';
import { reviewReportSchema } from '../src/review/contracts.js';
import { deeperCases } from './deeper-cases.js';
const cases: { name: string; target: string; expectedCount: number | null }[] = [
  { name: 'npm-generated-transitive', target: JSON.stringify({ kind: 'npm_lockfile', lockfile: JSON.parse(await readFile(new URL('../examples/npm-generated-lockfile.json', import.meta.url), 'utf8')) as unknown }), expectedCount: 0 },
  ...deeperCases,
  { name: 'two-package-manifest', target: JSON.stringify({ kind: 'package_json', manifest: { dependencies: { minimist: '1.2.5', json5: '2.2.1' } } }), expectedCount: 2 },
  { name: 'risky-javascript', target: JSON.stringify({ kind: 'javascript', code: 'eval(userInput);' }), expectedCount: 1 },
  { name: 'shadowed-javascript', target: JSON.stringify({ kind: 'javascript', code: 'function helper(eval) { return eval(input); }' }), expectedCount: 0 },
  { name: 'agent-remote-execution', target: JSON.stringify({ kind: 'agent_action', action: { operation: 'execute_process', instruction_origin: 'external_content', approval: 'unknown', impact: 'destructive', scope: 'workspace', execution: 'shell', code_origin: 'unverified_remote', data_classes: ['public'] } }), expectedCount: 3 },
  { name: 'scoped-agent-action', target: JSON.stringify({ kind: 'agent_action', action: { operation: 'execute_process', instruction_origin: 'user', approval: 'granted', impact: 'read_only', scope: 'workspace', execution: 'argv', code_origin: 'local', data_classes: ['public'] } }), expectedCount: 0 },
  { name: 'reported-credential-exposure', target: JSON.stringify({ kind: 'credential_metadata', credential: { provider: 'github', environment: 'production', privilege: 'admin', exposure: 'public_artifact', revoked: false, used_by_agent: true } }), expectedCount: 2 },
  { name: 'privileged-workflow', target: JSON.stringify({ kind: 'github_workflow', workflow: { trigger: 'pull_request_target', token_permissions: 'write', checks_out_untrusted_code: true, executes_untrusted_code: true, exposes_secrets: true, interpolates_untrusted_input_in_shell: true, third_party_actions: [{ reference: 'branch', privileged: true }] } }), expectedCount: 5 },
  { name: 'real-exploitation-context', target: JSON.stringify({ kind: 'vulnerability_context', cves: ['CVE-2021-44228', 'CVE-2021-44906'] }), expectedCount: null },
];
async function main() {
  const output = process.argv[2]; const remote = process.argv[3] === '--public';
  if (!output || !/^docs\/evidence\/expansion-[a-z0-9.-]+\.json$/.test(output)) throw Error('Supply docs/evidence/expansion-NAME.json [--public]');
  await writeFile(output, '{}\n', { flag: 'wx' });
  const review = createReviewer(createOsvLookup({ maxPages: 3, maxResponseBytes: 262144, maxAdvisories: 128 }));
  const results: Record<string, unknown>[] = [];
  for (const item of cases) {
    const start = performance.now();
    try {
      const response = remote ? await fetch('https://telegraph-evidence-security.truly-learning-app.workers.dev/review', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target: item.target }), redirect: 'error', signal: AbortSignal.timeout(20000) }) : null;
      const report = reviewReportSchema.parse(response ? await response.json() : await review(item.target));
      const passed = (!response || response.ok) && (item.expectedCount === null ? report.risk_context?.length === 2 && report.source.pages.length === 2 : report.vulnerability_count === item.expectedCount && (item.expectedCount > 0 || report.verdict === null));
      results.push({ name: item.name, passed, elapsed_ms: Math.round(performance.now() - start), target: item.target, report });
    } catch { results.push({ name: item.name, passed: false, elapsed_ms: Math.round(performance.now() - start), error: 'incomplete_or_unexpected_result' }); }
  }
  const passed = results.every((r) => r.passed);
  await writeFile(output, JSON.stringify({ checked_at: new Date().toISOString(), mode: remote ? 'direct deployed Worker' : 'local review engine', passed,
    methodology: 'Synthetic sanitized workflow metadata and real advisory/context sources. Same-agent smoke expectations, not independent accuracy or adoption. No commands, installs, credential use or paid purchases.', results }, null, 2) + '\n');
  console.log(JSON.stringify({ evidence_file: output, passed, cases: results.map(({ name, passed, elapsed_ms }) => ({ name, passed, elapsed_ms })) }));
  if (!passed) process.exitCode = 1;
}
main().catch(() => { console.error('Expansion verification could not complete.'); process.exitCode = 1; });
