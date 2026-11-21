import './cli-network.js';
import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { reviewReportSchema } from '../src/review/contracts.js';
import { createMinerConfiguration } from '../src/telegraph/miner-config.js';
import { percentiles } from './worker-load.js';

const origin = 'https://telegraph-evidence-security.truly-learning-app.workers.dev';
const yamlHash = createMinerConfiguration(origin).sha256;
const deeper = process.argv[3] === '--deeper';
type Observation = { sample: number; probe: string; at: string; status: number | null; ms: number; passed: boolean; digest?: string; ray?: string | null };
async function main() {
  const output = process.argv[2];
  if (!output || !/^docs\/evidence\/availability-[a-z0-9.-]+\.json$/.test(output)) throw Error('Supply docs/evidence/availability-NAME.json');
  const started = new Date().toISOString();
  const observations: Observation[] = [];
  const persist = async (complete: boolean) => {
    const probes = [...new Set(observations.map((o) => o.probe))];
    await writeFile(output, JSON.stringify({ started_at: started, checked_at: new Date().toISOString(), complete,
      duration_policy: '21 scheduled samples, 30 seconds apart (10 minutes); no retry; OSV review every fourth sample.',
      profile: deeper ? 'typed-source and raw-workflow checks plus liveness/configuration/live advisory' : 'configuration rules plus liveness/configuration/live advisory',
      origin, expected_yaml_sha256: yamlHash, observations, summary: Object.fromEntries(probes.map((probe) => {
        const rows = observations.filter((o) => o.probe === probe);
        return [probe, { observations: rows.length, passed: rows.filter((o) => o.passed).length, latency_ms: percentiles(rows.map((o) => o.ms)) }];
      })), limitations: ['Single client and short observation window; not a production uptime SLO or independent adoption.',
        'Results include client network connectivity and opt-in DNS workaround; never hide failed probes with retries.',
        'Direct Worker checks do not purchase through Telegraph or establish ranked routing.', 'Health is liveness only; static review and live advisory review are measured separately.'] }, null, 2) + '\n');
  };
  await writeFile(output, '{}\n', { flag: 'wx' });
  async function probe(sample: number, name: string, path: string, target?: string) {
    const start = performance.now();
    let observation: Observation;
    try {
      const response = await fetch(origin + path, { ...(target ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ target }) } : {}), redirect: 'error', signal: AbortSignal.timeout(20_000) });
      const raw = await response.text();
      if (Buffer.byteLength(raw) > 2_000_000) throw Error('Response exceeds diagnostic budget.');
      const digest = createHash('sha256').update(raw).digest('hex');
      let passed = response.status === 200;
      if (name === 'configuration') passed &&= digest === yamlHash && response.headers.get('x-yaml-sha256') === yamlHash;
      else if (name === 'health') passed &&= JSON.parse(raw).status === 'ok';
      else {
        const report = reviewReportSchema.parse(JSON.parse(raw));
        passed &&= name === 'static-review' ? report.vulnerability_count === 1 && report.verdict === 'Needs changes'
          : name === 'workflow-review' ? report.vulnerability_count === 5 && report.verdict === 'Needs changes'
          : report.source.name === 'OSV.dev' && report.source.pages.length > 0 && report.vulnerability_count > 0;
      }
      observation = { sample, probe: name, at: new Date().toISOString(), status: response.status, ms: Math.round(performance.now() - start), passed, digest, ray: response.headers.get('cf-ray') };
    } catch { observation = { sample, probe: name, at: new Date().toISOString(), status: null, ms: Math.round(performance.now() - start), passed: false }; }
    observations.push(observation);
    await persist(false);
    console.log(JSON.stringify(observation));
  }
  const epoch = performance.now();
  for (let sample = 0; sample <= 20; sample++) {
    const remaining = epoch + sample * 30_000 - performance.now();
    if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining));
    await probe(sample, 'health', '/health');
    await probe(sample, 'configuration', '/miner.yaml');
    await probe(sample, 'static-review', '/review', deeper ? JSON.stringify({ kind: 'source_code', language: 'typescript', code: 'import { exec } from "node:child_process"; function handler(req: any) { exec(req.query.command); }' }) : JSON.stringify({ kind: 'deployment_config', config: { tls: { rejectUnauthorized: false } } }));
    if (deeper) {
      const { deeperCases } = await import('./deeper-cases.js');
      await probe(sample, 'workflow-review', '/review', deeperCases.find((c) => c.name === 'raw-workflow')!.target);
    }
    if (sample % 4 === 0) await probe(sample, 'live-advisory', '/review', 'npm:minimist@1.2.5');
  }
  await persist(true);
  console.log(JSON.stringify({ evidence_file: output, passed: observations.every((o) => o.passed) }));
  if (observations.some((o) => !o.passed)) process.exitCode = 1;
}
main().catch(() => { console.error('Availability check failed; no credentials or response bodies were printed.'); process.exitCode = 1; });
