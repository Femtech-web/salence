import { createHash } from 'node:crypto';

// Salence keeps routing ID 905227 across registrations; the slug and name changed in the Salence update.
export const MINER_ID = 905227;
export const MINER_SLUG = 'salence';
// Served beside the legacy /miner.yaml so the old commitment stays valid until the update replaces it.
export const MINER_YAML_PATH = '/salence.yaml';

export function createMinerConfiguration(publicUrl: string) {
  const url = new URL(publicUrl);
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash
    || url.hostname === 'localhost' || url.hostname.endsWith('.invalid') || !url.hostname.includes('.')) {
    throw new Error('MINER_PUBLIC_URL must be the actual public HTTPS origin without credentials, a path or query.');
  }
  const configuration = {
    version: '1', kind: 'miner', id: MINER_ID, slug: MINER_SLUG, protocol: 'generic',
    name: 'Salence',
    description: 'Salence: evidence-grounded security review that answers the question asked. Package versions in eight ecosystems from OSV, with every recommended upgrade re-checked; named advisories (does this GHSA or CVE apply to this exact version, with the affected range as the reason); CVE exploitation from CISA KEV and FIRST EPSS; code in any language through deterministic rules plus a two-model review in which every claim must quote its line and an independent model must confirm it. Flags instructions aimed at AI reviewers. Never invents advisory identifiers. No execution, installs or account access; empty findings are not a safety guarantee.',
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
      description: 'Send the buyer\'s question or target unchanged as target. Plain language is accepted and preferred, for example: Is lodash 4.17.15 vulnerable? Does GHSA-xxxx-xxxx-xxxx apply to nltk==3.10.0? Is CVE-2021-44228 exploited? Review this function for bugs, followed by the code. Do not summarize, rewrite, translate into JSON or invent versions. Optional structured targets, as JSON-encoded strings: package_version: package {ecosystem: npm|PyPI|Packagist|Maven|Go|crates.io|NuGet|RubyGems,name,version}; exact version only, no source-language claim or PHP engine matching. project_triage: assets[1-10] {id,package,exposure:{environment:production|development|test|unknown,network:internet|internal|none|unknown,usage:runtime|build|test|unknown,reachability:reported_reachable|reported_not_reachable|unknown,observed_at:ISO UTC,evidence_ref:short nonsecret identifier}}. Optional context_cves selects 1-5 CVEs matched to advisory aliases; if omitted enrich all matched CVEs only when at most 5, else refuse selection_required. Optional incidents[0-10] {id,asset_ids,category:availability|security_alert,state:reported|resolved,observed_at,evidence_ref}. Facts remain caller assertions. Exposure freshness 7 days; future over 5 minutes refused. Priorities are review guidance, not new severity or exploit/compromise proof. Twenty-second whole triage deadline. package_json: manifest 1-10 exact npm versions. npm_lockfile: npm v2/v3 packages, 1-20 unique public registry versions/100 paths; links/aliases/private/missing resolutions refused. source_code: language javascript|typescript plus code, max20000 chars, no JSX; recognized eval/Function and ES child_process exec sinks, bounded local expression traces, no cross-file analysis. github_workflow_yaml: yaml max20000 chars; explicit jobs/steps, supported triggers pull_request|pull_request_target|push|workflow_dispatch; no aliases/anchors/tags/matrices/reusable jobs or condition evaluation. javascript: legacy script. deployment_config,agent_action,credential_metadata,github_workflow: documented normalized facts, never raw credentials. vulnerability_context: 1-5 exact CVEs only. Redact locally BEFORE public requests; patterns cannot guarantee removal. Target max32768 chars. A bare URL or unreadable single token returns 422; incomplete required sources return 503 without a verdict. OSV per package: 3 pages, 1.5 MB, 300 records; a larger list is answered for named advisories only. Code and question text go to the configured model provider. No URL/repo fetch, installs, execution, account access or enforcement.',
      intents: ['SECURITY_REVIEW_GENERAL'],
      params: { body: { required: [{ name: 'target', type: 'string', intents: ['SECURITY_REVIEW_GENERAL'], description: 'The buyer\'s question or target, copied unchanged. Plain language, code, npm:NAME@VERSION and JSON-encoded envelopes are all accepted; never rewrite it or invent versions.' }] } },
    }],
    input_schema: { type: 'object', required: ['target'], additionalProperties: false, properties: { target: { type: 'string', minLength: 1, maxLength: 32768 } } },
    semantics: { supported_intents: ['SECURITY_REVIEW_GENERAL'], signal_mapping: { label_field: 'verdict', reason_field: 'summary' } },
    intent_mapping: { SECURITY_REVIEW_GENERAL: {
      endpoint: '/review', input: { target: { from: 'target', how: 'Copy the buyer\'s question or target unchanged; do not summarize, rewrite or invent versions.' } },
      output: { verdict: { path: 'verdict' }, vulnerability_count: { path: 'vulnerability_count', unit: 'vulnerabilities' }, issues: { path: 'issues' }, summary: { path: 'summary' } },
    } },
  };
  // JSON is a YAML 1.2 subset; serialization remains deterministic independently
  // of the separate parser used for submitted workflow documents.
  const yaml = JSON.stringify(configuration, null, 2) + '\n';
  return { configuration, yaml, sha256: createHash('sha256').update(yaml).digest('hex') };
}
