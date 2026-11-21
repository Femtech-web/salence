import { createHash } from 'node:crypto';

// Frozen bytes of the configuration that registration 4938 commits to (SHA-256 4e02315d...).
// Served at /miner.yaml until the Salence update replaces that registration; never edit.
const LEGACY_ID = 905227;
const LEGACY_SLUG = 'evidence-security-review';

export function createLegacyMinerConfiguration(publicUrl: string) {
  const url = new URL(publicUrl);
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash
    || url.hostname === 'localhost' || url.hostname.endsWith('.invalid') || !url.hostname.includes('.')) {
    throw new Error('MINER_PUBLIC_URL must be the actual public HTTPS origin without credentials, a path or query.');
  }
  const configuration = {
    version: '1', kind: 'miner', id: LEGACY_ID, slug: LEGACY_SLUG, protocol: 'generic',
    name: 'Evidence Security Review',
    description: 'Bounded developer-security review: exact package versions in eight ecosystems; npm manifests/lock snapshots; JS/TS execution-sink and raw GitHub Actions checks; project triage joining advisory CVEs, KEV/EPSS and dated caller exposure/incident facts. Source analysis remains JS/TS only. PHP Composer packages are not PHP runtime checks. Redact locally before public requests. No execution, account inspection, enforcement, full audit or security guarantee; empty findings leave verdict unknown.',
    base_url: url.origin,
    cache_ttl_sec: 0, rate_limit_per_sec: 1, circuit_threshold: 5, circuit_cooldown_seconds: 30,
    limitations: [
      { code: 'MAX_BODY_SIZE', message: 'JSON body at most 65536 bytes', property: 'size_bytes', value_bytes: 65536, operator: 'lte' },
      { code: 'MAX_PARAM_SIZE', message: 'Target at most 32768 characters', param: 'target', property: 'length', value_num: 32768, operator: 'lte' },
      { code: 'ACCOUNT_QUOTA', message: '30 review calls per minute per Cloudflare location; approximate edge enforcement', property: 'rate', value_num: 30, window_seconds: 60 },
    ],
    errors: { message_path: 'message', code_path: 'error' },
    endpoints: [{
      path: '/review', external_path: '/review', method: 'POST', content_type: 'application/json',
      description: 'Copy target string unchanged: npm:NAME@EXACT_VERSION, or JSON-encoded envelope. package_version: package {ecosystem: npm|PyPI|Packagist|Maven|Go|crates.io|NuGet|RubyGems,name,version}; exact version only, no source-language claim or PHP engine matching. project_triage: assets[1-10] {id,package,exposure:{environment:production|development|test|unknown,network:internet|internal|none|unknown,usage:runtime|build|test|unknown,reachability:reported_reachable|reported_not_reachable|unknown,observed_at:ISO UTC,evidence_ref:short nonsecret identifier}}. Optional context_cves selects 1-5 CVEs matched to advisory aliases; if omitted enrich all matched CVEs only when at most 5, else refuse selection_required. Optional incidents[0-10] {id,asset_ids,category:availability|security_alert,state:reported|resolved,observed_at,evidence_ref}. Facts remain caller assertions. Exposure freshness 7 days; future over 5 minutes refused. Priorities are review guidance, not new severity or exploit/compromise proof. Twenty-second whole triage deadline. package_json: manifest 1-10 exact npm versions. npm_lockfile: npm v2/v3 packages, 1-20 unique public registry versions/100 paths; links/aliases/private/missing resolutions refused. source_code: language javascript|typescript plus code, max20000 chars, no JSX; recognized eval/Function and ES child_process exec sinks, bounded local expression traces, no cross-file analysis. github_workflow_yaml: yaml max20000 chars; explicit jobs/steps, supported triggers pull_request|pull_request_target|push|workflow_dispatch; no aliases/anchors/tags/matrices/reusable jobs or condition evaluation. javascript: legacy script. deployment_config,agent_action,credential_metadata,github_workflow: documented normalized facts, never raw credentials. vulnerability_context: 1-5 exact CVEs only. Redact locally BEFORE public requests; patterns cannot guarantee removal. Target max32768 chars. Unsupported 422; incomplete sources 503 without verdict. OSV per package: 3 pages,262144 bytes/page,128 records; standalone inventory deadline12s. No URL/repo fetch, installs, execution, account access or enforcement.',
      intents: ['SECURITY_REVIEW_GENERAL'],
      params: { body: { required: [{ name: 'target', type: 'string', intents: ['SECURITY_REVIEW_GENERAL'], description: 'Exact target string, preserved without reformatting or invented versions. npm:lodash@4.17.15 is one accepted example. Structured targets must remain JSON-encoded strings.' }] } },
    }],
    input_schema: { type: 'object', required: ['target'], additionalProperties: false, properties: { target: { type: 'string', minLength: 1, maxLength: 32768 } } },
    semantics: { supported_intents: ['SECURITY_REVIEW_GENERAL'], signal_mapping: { label_field: 'verdict', reason_field: 'summary' } },
    intent_mapping: { SECURITY_REVIEW_GENERAL: {
      endpoint: '/review', input: { target: { from: 'target', how: 'Copy the exact target string unchanged; do not infer package versions or rewrite JSON.' } },
      output: { verdict: { path: 'verdict' }, vulnerability_count: { path: 'vulnerability_count', unit: 'vulnerabilities' }, issues: { path: 'issues' }, summary: { path: 'summary' } },
    } },
  };
  // JSON is a YAML 1.2 subset; serialization remains deterministic independently
  // of the separate parser used for submitted workflow documents.
  const yaml = JSON.stringify(configuration, null, 2) + '\n';
  return { configuration, yaml, sha256: createHash('sha256').update(yaml).digest('hex') };
}
