import { readFile, writeFile } from 'node:fs/promises';
import { percentiles } from './worker-load.js';

type Trace = { cpuTime?: number; wallTime?: number; outcome?: string; truncated?: boolean;
  scriptVersion?: { id?: string }; exceptions?: unknown[];
  event?: { request?: { headers?: Record<string, string> }; response?: { status?: number } } };
type Observation = { phase: string; scenario: string; cf_ray?: string };
type Load = { observations: Observation[]; scenarios: { name: string }[] };

// Wrangler's raw trace contains client metadata. Publish only timings joined
// to this experiment's CF-Ray IDs; never copy headers, addresses or bodies.
export function traceObjects(raw: string): Trace[] {
  const records: Trace[] = [];
  let start = 0;
  let depth = 0;
  let quoted = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const char = raw[i];
    if (quoted) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') quoted = false;
    } else if (char === '"') quoted = true;
    else if (char === '{') { if (depth++ === 0) start = i; }
    else if (char === '}' && --depth === 0) records.push(JSON.parse(raw.slice(start, i + 1)));
  }
  if (depth || quoted) throw Error('Incomplete trace: stop tail before summarizing.');
  return records;
}

async function main() {
  const [loadPath, output, tracePath = '.local/load-tail.jsonl'] = process.argv.slice(2);
  if (!/^\.local\/[a-z0-9.-]+\.jsonl$/.test(tracePath)) throw Error('Supply an ignored local trace path.');
  if (!loadPath || !/^docs\/evidence\/(cloudflare-load|availability)-[a-z0-9.-]+\.json$/.test(loadPath)
    || !output || !/^docs\/evidence\/cloudflare-cpu-[a-z0-9.-]+\.json$/.test(output)) throw Error('Usage: cloudflare-tail-summary LOAD_EVIDENCE CPU_OUTPUT');
  const input = JSON.parse(await readFile(loadPath, 'utf8'));
  const load: Load = loadPath.includes('/availability-') ? {
    observations: input.observations.map((o: { sample: number; probe: string; ray?: string }) => ({ phase: `sample-${o.sample}`, scenario: o.probe, cf_ray: o.ray })),
    scenarios: [...new Set(input.observations.map((o: { probe: string }) => o.probe))].map((name) => ({ name: String(name) })),
  } : input;
  const traces = traceObjects(await readFile(tracePath, 'utf8'));
  const rows = load.observations.map((observation) => {
    const ray = observation.cf_ray?.split('-')[0];
    const matches = ray ? traces.filter((trace) => trace.event?.request?.headers?.['cf-ray']?.split('-')[0] === ray) : [];
    const trace = matches.length === 1 ? matches[0] : undefined;
    return { phase: observation.phase, scenario: observation.scenario, cf_ray: observation.cf_ray,
      matched_trace: Boolean(trace), matching_traces: matches.length,
      cpu_ms: typeof trace?.cpuTime === 'number' ? trace.cpuTime : null,
      wall_ms: typeof trace?.wallTime === 'number' ? trace.wallTime : null,
      outcome: trace?.outcome ?? null, http_status: trace?.event?.response?.status ?? null,
      version: trace?.scriptVersion?.id ?? null, truncated: trace?.truncated ?? null,
      exception_count: trace?.exceptions?.length ?? null };
  });
  const byScenario = Object.fromEntries(load.scenarios.map((scenario: { name: string }) => {
    const group = rows.filter((r) => r.scenario === scenario.name && r.phase !== 'quota-probe');
    return [scenario.name, { matched_requests: group.filter((r) => r.matched_trace).length,
      cpu_ms: percentiles(group.flatMap((r) => typeof r.cpu_ms === 'number' ? [r.cpu_ms] : [])),
      wall_ms: percentiles(group.flatMap((r) => typeof r.wall_ms === 'number' ? [r.wall_ms] : [])) }];
  }));
  const evidence = { checked_at: new Date().toISOString(), load_evidence: loadPath,
    source: 'Wrangler real-time JSON trace, joined by CF-Ray; cpuTime and wallTime in milliseconds.',
    requested: rows.length, matched_traces: rows.filter((r) => r.matched_trace).length, by_scenario: byScenario, observations: rows,
    limitations: ['A short diagnostic trace may omit invocations; unmatched rows stay null.', 'Tail diagnostics can affect timing; these are not untailored production capacity guarantees.', 'Integer timing resolution; zero does not mean no CPU work.', 'Raw traces remain ignored locally; no request headers, addresses, bodies, logs or exception messages are published.'] };
  await writeFile(output, JSON.stringify(evidence, null, 2) + '\n', { flag: 'wx' });
  console.log(JSON.stringify({ evidence_file: output, requested: evidence.requested, matched_traces: evidence.matched_traces, by_scenario: byScenario }));
}
if (import.meta.url === new URL(process.argv[1] ?? '', 'file:').href) main().catch(() => { console.error('Trace summary failed; raw diagnostic data was not printed.'); process.exitCode = 1; });
