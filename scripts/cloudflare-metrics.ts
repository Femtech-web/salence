import { readFile, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';

// Only this account/Worker is queried. Credentials stay in memory and are never
// stored in evidence or exposed through error objects.
const account = '7c162a30d19e7776dbe76907e2cb2f2a';
const worker = 'telegraph-evidence-security';
async function main() {
  const start = process.argv[2];
  const output = process.argv[3];
  if (!start || !Number.isFinite(Date.parse(start)) || !output || !/^docs\/evidence\/cloudflare-metrics-[a-z0-9.-]+\.json$/.test(output)) throw Error('Usage: cloudflare-metrics START_ISO docs/evidence/cloudflare-metrics-NAME.json');
  let token = process.env.CLOUDFLARE_API_TOKEN;
  if (!token) {
    const configuration = await readFile(join(homedir(), 'Library/Preferences/.wrangler/config/default.toml'), 'utf8');
    token = /^oauth_token\s*=\s*"([^"\r\n]+)"/m.exec(configuration)?.[1];
  }
  if (!token) throw Error('No local Cloudflare credential available. Use Wrangler login or a locally configured analytics-read token.');
  const end = new Date().toISOString();
  const query = `query Metrics($accountTag: string, $start: string, $end: string, $script: string) {
    __type(name: "AccountWorkersInvocationsAdaptiveQuantiles") { fields { name description } }
    viewer { accounts(filter: {accountTag: $accountTag}) {
      workersInvocationsAdaptive(limit: 100, filter: {scriptName: $script, datetime_geq: $start, datetime_leq: $end}) {
        sum { requests errors subrequests }
        quantiles { cpuTimeP50 cpuTimeP95 cpuTimeP99 }
        dimensions { status }
      }
    } }
  }`;
  const response = await fetch('https://api.cloudflare.com/client/v4/graphql', {
    method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ query, variables: { accountTag: account, start, end, script: worker } }),
    redirect: 'error', signal: AbortSignal.timeout(30_000),
  });
  const result = await response.json() as { data?: unknown; errors?: { message?: string; extensions?: unknown }[] };
  const evidence = { checked_at: end, worker, start, end, http_status: response.status, query,
    result, limitations: ['Cloudflare adaptive analytics may be sampled/delayed.', 'Quantiles are reported per returned group; never average group percentiles into a global percentile.', 'All Worker traffic within this time window may be included; this is not an isolated per-request CPU profile.', 'Client round-trip time and Worker CPU time are separate measurements.'] };
  await writeFile(output, JSON.stringify(evidence, null, 2) + '\n', { flag: 'wx' });
  console.log(JSON.stringify({ evidence_file: output, http_status: response.status, data: result.data ?? null, errors: result.errors?.map((e) => e.message) ?? [] }));
  if (!response.ok || result.errors?.length) process.exitCode = 1;
}
main().catch(() => { console.error('Cloudflare metrics lookup failed. No credential or authenticated request was printed.'); process.exitCode = 1; });
