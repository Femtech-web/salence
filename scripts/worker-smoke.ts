import './cli-network.js';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { reviewReportSchema } from '../src/review/contracts.js';

async function main() {
  const origin = new URL(process.argv[2] ?? '');
  if (origin.protocol !== 'https:' || origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash) throw new Error('Supply the deployed HTTPS origin.');
  const probes: Record<string, unknown>[] = [];
  async function probe(path: string, target?: string) {
    const started = performance.now();
    const response = await fetch(new URL(path, origin), {
      ...(target === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target }) }),
      redirect: 'error', signal: AbortSignal.timeout(20_000),
    });
    const text = await response.text();
    let body: unknown;
    try { body = JSON.parse(text); } catch { body = text; }
    probes.push({ path, target: target ?? null, http_status: response.status, duration_ms: Math.round(performance.now() - started), body });
    return { response, text, body };
  }
  let failure: string | undefined;
  try {
    const health = await probe('/health');
    if (health.response.status !== 200) throw Error('Public health check failed.');
    const config = await probe('/miner.yaml');
    const parsed = config.body as { base_url?: string };
    if (config.response.status !== 200 || parsed.base_url !== origin.origin
      || config.response.headers.get('x-yaml-sha256') !== createHash('sha256').update(config.text).digest('hex')) throw Error('Hosted configuration origin or SHA-256 mismatch.');
    const risky = await probe('/review', JSON.stringify({ kind: 'deployment_config', config: { tls: { rejectUnauthorized: false } } }));
    const riskyReport = reviewReportSchema.parse(risky.body);
    if (risky.response.status !== 200 || riskyReport.verdict !== 'Needs changes' || !riskyReport.issues.includes('CWE-295')) throw Error('Dynamic evaluation check failed.');
    const benign = await probe('/review', JSON.stringify({ kind: 'deployment_config', config: { environment: 'test', debug: false } }));
    const benignReport = reviewReportSchema.parse(benign.body);
    if (benign.response.status !== 200 || benignReport.verdict !== null || benignReport.vulnerability_count !== 0) throw Error('Benign input was incorrectly condemned.');
    const unsupported = await probe('/review', 'https://example.com/repository');
    if (unsupported.response.status !== 422) throw Error('Unsupported URL target was accepted.');
    const dependency = await probe('/review', 'npm:minimist@1.2.5');
    if (dependency.response.status !== 200) throw Error(`Live OSV-backed review returned HTTP ${dependency.response.status}.`);
    const report = reviewReportSchema.parse(dependency.body);
    if (dependency.response.status !== 200 || report.verdict !== 'Needs changes' || report.vulnerability_count === 0
      || report.source.name !== 'OSV.dev' || report.source.pages.length === 0) throw Error('Live OSV-backed review failed.');
    for (const target of [
      JSON.stringify({ kind: 'javascript', code: 'eval(input);' }),
      JSON.stringify({ kind: 'package_json', manifest: { dependencies: { minimist: '1.2.5' } } }),
    ]) {
      const expanded = await probe('/review', target);
      if (expanded.response.status !== 200 || reviewReportSchema.parse(expanded.body).vulnerability_count !== 1) throw Error('Expanded hosted code/manifest check failed.');
    }
    const unknown = await probe('/review', JSON.stringify({ kind: 'unsupported_new_kind', data: 'not-a-supported-envelope' }));
    if (unknown.response.status !== 422) throw Error('Unsupported target kind was accepted.');

  } catch (error) { failure = error instanceof Error ? error.message : 'Public smoke failed.'; }
  const evidenceFile = `docs/evidence/cloudflare-smoke-${new Date().toISOString().slice(0, 10)}.json`;
  let previousAttempts: unknown[] = [];
  try {
    const { previous_attempts = [], ...previous } = JSON.parse(await readFile(evidenceFile, 'utf8'));
    previousAttempts = [...previous_attempts, previous];
  } catch (error) { if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) throw error; }
  await writeFile(evidenceFile, JSON.stringify({ checked_at: new Date().toISOString(), origin: origin.origin, passed: !failure, failure: failure ?? null, transport: 'direct HTTPS to deployed Worker; not Telegraph Engine routing', probes, previous_attempts: previousAttempts }, null, 2) + '\n');
  console.log(JSON.stringify({ passed: !failure, failure: failure ?? null, evidence_file: evidenceFile, probes: probes.map(({ path, http_status, duration_ms }) => ({ path, http_status, duration_ms })) }));
  if (failure) process.exitCode = 1;
}
main().catch(() => { console.error('Cloudflare smoke could not complete. Check the deployed origin and connectivity.'); process.exitCode = 1; });
