import { summarize, mergeFindings } from './advisory-report.js';
import { reviewProject } from './project-triage.js';
import type { Lookup } from '../advisories/osv.js';
import { OSV_QUERY_URL, createOsvVulnLookup } from '../advisories/osv.js';
import type { VulnLookup } from '../advisories/osv.js';
import { parseReviewTarget } from './target.js';
import { createHash } from 'node:crypto';
import { reviewReportSchema } from './contracts.js';
import type { ReviewReport, Finding } from './contracts.js';
import { checkJavaScript, checkDeploymentConfig } from './static-checks.js';
import { createExploitationLookup, KEV_URL, EPSS_URL } from '../advisories/exploitation.js';
import type { ExploitationLookup } from '../advisories/exploitation.js';
import { checkDeveloperContext } from './developer-context.js';
import { ReviewError } from '../errors.js';
import { checkSource } from './source-analysis.js';
import { checkWorkflow } from './workflow-analysis.js';
import { reviewQuestion } from './question/review.js';
import type { ModelConfig } from '../models/chat.js';
import { createRegistryLookup } from '../advisories/registry.js';
import type { RegistryLookup } from '../advisories/registry.js';

// A single review owns one total source deadline. Manifest entries are checked
// sequentially, so one caller cannot multiply upstream concurrency by its size.
export type Reviewer = (raw: string) => Promise<ReviewReport>;

// Every external source is injectable; production defaults are created once per reviewer.
export interface ReviewerOptions {
  exploitation?: ExploitationLookup;
  vulnLookup?: VulnLookup;
  registry?: RegistryLookup;
  models?: ModelConfig | null;
}

export function createReviewer(lookup: Lookup, options: ReviewerOptions = {}): Reviewer {
  const exploitation = options.exploitation ?? createExploitationLookup();
  const sources = { lookup, exploitation, vulnLookup: options.vulnLookup ?? createOsvVulnLookup(), registry: options.registry ?? createRegistryLookup(), models: options.models ?? null };
  return async (raw: string): Promise<ReviewReport> => {
    const parsed = parseReviewTarget(raw);
    if (parsed.kind === 'question') return reviewQuestion(parsed, sources);
    if (parsed.kind === 'project_triage') return reviewProject(parsed, lookup, exploitation);
    if (parsed.kind === 'source_code' || parsed.kind === 'github_workflow_yaml') {
      const source = parsed.kind === 'source_code' ? parsed.code : parsed.yaml;
      const findings = parsed.kind === 'source_code' ? checkSource(source, parsed.language) : checkWorkflow(source);
      return reviewReportSchema.parse({
        status: 'complete_for_supported_scope', intent: 'SECURITY_REVIEW_GENERAL', intent_schema_version: 3,
        target: { kind: parsed.kind, ...(parsed.kind === 'source_code' ? { language: parsed.language } : {}), sha256: createHash('sha256').update(source).digest('hex'), bytes: Buffer.byteLength(source) },
        verdict: findings.length ? 'Needs changes' : null, vulnerability_count: findings.length,
        issues: [...new Set(findings.flatMap((f) => f.aliases))], findings,
        summary: `Parsed supplied ${parsed.kind === 'source_code' ? parsed.language + ' source' : 'GitHub Actions YAML'} and found ${findings.length} bounded security review indicator(s). Conditions and exploitability remain unverified; no code or workflow was executed.`,
        coverage: {
          checked: parsed.kind === 'source_code'
            ? ['Single-file JavaScript/TypeScript syntax and lexical bindings', 'Dynamic global eval/Function calls and unchanged ES-imported child_process exec/execSync bindings', 'Direct request-shaped parameter member tracing through up to eight immutable local initializers/expressions']
            : ['Supplied YAML parsed without aliases/anchors/tags/duplicate keys', 'Effective declared job permissions, PR-head checkout and subsequent run/local actions', 'Direct shell expression interpolation, secret-expression presence and full-SHA remote-action pins'],
          not_checked: ['repository completeness or actual installed code', 'cross-file/interprocedural data flow', 'all secret formats or credential validity', 'runtime conditions and actual permissions', 'sanitizer effectiveness, reachability or exploitability', 'all code/workflow vulnerabilities', 'account access, approval enforcement or automatic mitigation'],
          uncertainty: parsed.kind === 'source_code'
            ? 'Request-shaped names are syntax hints, not authenticated framework inputs. CommonJS imports, indirect sink aliases, object mutation, global properties and arbitrary sanitizer semantics are not modeled. A constant code string can still be dangerous; absence of these indicators is not safety.'
            : 'Conditions and GitHub expressions are not evaluated. Jobs are analyzed separately; a run after untrusted checkout is a possible path, not proven execution. Unknown repository token defaults remain unspecified. Reusable jobs, matrices and unsupported syntax fail the whole review.',
        },
        source: { name: parsed.kind === 'source_code' ? 'Bounded Babel source rules v1' : 'Bounded GitHub YAML rules v1', endpoint: null, retrieved_at: new Date().toISOString(), pages: [], queries: [] },
      });
    }
    if (parsed.kind === 'vulnerability_context') {
      const context = await exploitation(parsed.cves);
      const findings: Finding[] = context.records.filter((r) => r.kev.listed).map((record) => ({
        id: record.cve, aliases: [record.cve], kind: 'advisory', confidence: 'source_reported', severity: 'unknown',
        severity_basis: 'KEV records exploitation but does not assign a project-specific severity. EPSS is a prediction, not severity or proof of compromise.',
        evidence: [{ cve: record.cve, source_url: KEV_URL, catalog_version: record.kev.catalog_version,
          released_at: record.kev.released_at, retrieved_at: record.kev.retrieved_at, date_added: record.kev.date_added, required_action: record.kev.required_action }],
        remediation: 'Confirm the exact affected product/version and project exposure before applying the vendor guidance linked by CISA. A KEV listing does not prove this project is affected.',
      }));
      return reviewReportSchema.parse({
        status: 'complete_for_supported_scope', intent: 'SECURITY_REVIEW_GENERAL', intent_schema_version: 3, target: parsed,
        verdict: findings.length ? 'Needs changes' : null, vulnerability_count: findings.length,
        issues: findings.map((f) => f.id), findings, risk_context: context.records,
        summary: `Checked ${context.records.length} exact CVE identifier(s): ${findings.length} listed in CISA KEV; ${context.records.filter((r) => r.epss).length} have FIRST EPSS predictions. Product applicability and project compromise were not checked.`,
        coverage: { checked: ['Exact CVE matching in CISA official KEV mirror', 'Dated FIRST EPSS 30-day exploitation predictions'],
          not_checked: ['affected package/product version matching', 'project exposure or compromise', 'missing/unknown CVE records', 'complete exploitation activity', 'severity or remediation validation'],
          uncertainty: 'Not listed in KEV does not mean unexploited; missing EPSS is null, not zero. Source observations and probabilistic predictions are different evidence types. A stale/failed source invalidates this context review.' },
        source: { name: 'CISA KEV official mirror + FIRST EPSS', endpoint: null, retrieved_at: context.retrieved_at, pages: context.pages, queries: [{ cves: parsed.cves, kev_url: KEV_URL, epss_url: EPSS_URL }] },
      });
    }
    if (parsed.kind === 'packages') {
      const signal = AbortSignal.timeout(12000);
      const reports: ReturnType<typeof summarize>[] = [];
      for (const target of parsed.packages) {
        if (signal.aborted) throw new ReviewError('source_timeout', 'Manifest review exceeded its total source deadline; no complete verdict is available.', 503);
        reports.push(summarize(target, await lookup(target, signal)));
      }
      if (!parsed.manifest) return reviewReportSchema.parse(reports[0]);
      // Same advisory may affect more than one declared package. Merge connected
      // alias groups while preserving every package-specific evidence record.
      const findings = mergeFindings(reports.flatMap((r) => r.findings));
      return reviewReportSchema.parse({
        ...reports[0],
        target: parsed.lockfile ? { kind: 'npm_lockfile', ...parsed.lockfile, packages: parsed.packages } : { kind: 'package_json', packages: parsed.packages },
        vulnerability_count: findings.length, findings,
        verdict: findings.length ? 'Needs changes' : null,
        issues: findings.map((f) => f.id),
        summary: parsed.lockfile
          ? `Checked all ${parsed.lockfile.entries.length} supplied installed paths (${parsed.packages.length} unique exact npm versions), including nested entries, against OSV; found ${findings.length} distinct advisory groups. Snapshot completeness, actual installation and tarball integrity are not attested.`
          : `Checked ${parsed.packages.length} exact declared npm versions against OSV; found ${findings.length} distinct known advisory groups. No transitive dependencies or install scripts were checked.`,
        ...(parsed.lockfile ? { coverage: {
          checked: ['Every non-root packages entry in the supplied npm v2/v3 public-registry snapshot', 'OSV known advisories for each unique name/version; nested paths preserved'],
          not_checked: ['snapshot completeness or freshness', 'installed filesystem or package existence', 'tarball integrity or publisher identity', 'install scripts or malicious package behavior', 'dependency edges and reachability', 'non-npm dependencies', 'application exploitability'],
          uncertainty: 'This is a supplied resolved inventory, not a new dependency resolution or attestation. Any unsupported entry, source failure or exceeded budget invalidates the whole review; nothing is silently skipped. No findings is not a safe verdict.',
        } } : {}),
        source: { name: 'OSV.dev', endpoint: OSV_QUERY_URL, retrieved_at: new Date().toISOString(),
          pages: reports.flatMap((r) => r.source.pages), queries: reports.flatMap((r) => r.source.queries) },
      });
    }
    if (parsed.kind === 'agent_action' || parsed.kind === 'credential_metadata' || parsed.kind === 'github_workflow') {
      const findings = checkDeveloperContext(parsed);
      return reviewReportSchema.parse({
        status: 'complete_for_supported_scope', intent: 'SECURITY_REVIEW_GENERAL', intent_schema_version: 3,
        target: parsed, verdict: findings.length ? 'Needs changes' : null,
        vulnerability_count: findings.length, issues: [...new Set(findings.flatMap((f) => f.aliases))], findings,
        summary: `Reviewed normalized ${parsed.kind} metadata; found ${findings.length} policy risk indicator(s). Caller-supplied facts are not attested; no actions were executed or enforced.`,
        coverage: { checked: ['Versioned deterministic policy rules over supplied metadata'],
          not_checked: ['actual credential validity or secret scanning', 'runtime permissions or enforcement', 'raw workflow/code parsing', 'actual destination/source identity', 'prompt-injection detection or intent attribution', 'provider access logs and incident status', 'exploitability or complete security'],
          uncertainty: 'Input labels are caller assertions. Approval granted is not proof that a person authorized this exact action. No findings is not approval or a safe verdict. Multiple indicators may refer to the same underlying action; counts are not confirmed exploit counts.' },
        source: { name: 'Developer context rules v1', endpoint: null, retrieved_at: new Date().toISOString(), pages: [], queries: [] },
      });
    }
    const findings = parsed.kind === 'javascript' ? checkJavaScript(parsed.code) : checkDeploymentConfig(parsed.config);
    const checked = parsed.kind === 'javascript'
      ? ['Unshadowed direct eval and Function calls with dynamic code expressions in ECMAScript 2024 script syntax']
      : ['Explicitly disabled TLS verification and production debug mode in normalized deployment settings'];
    return reviewReportSchema.parse({
      status: 'complete_for_supported_scope', intent: 'SECURITY_REVIEW_GENERAL', intent_schema_version: 3,
      target: parsed.kind === 'javascript'
        ? { kind: 'javascript', sha256: createHash('sha256').update(parsed.code).digest('hex'), bytes: Buffer.byteLength(parsed.code) }
        : { kind: 'deployment_config', config: parsed.config },
      verdict: findings.length ? 'Needs changes' : null,
      vulnerability_count: findings.length, issues: [...new Set(findings.flatMap((f) => f.aliases))], findings,
      summary: `The bounded rule set found ${findings.length} security review indicator(s). Indicators need human review; no findings does not establish security.`,
      coverage: { checked, not_checked: ['full data-flow or exploitability analysis', 'credential scanning', 'dependency advisories', 'repository-wide analysis', 'execution or runtime verification'],
        uncertainty: 'Syntax and configuration rules are intentionally narrow. Lexically bound eval/Function calls are excluded; aliases, global-object property calls, runtime rebinding and full data flow are not analyzed. Dynamic with scopes and ambiguous legacy block declarations are refused. No code was executed.' },
      source: { name: parsed.kind === 'javascript' ? 'Built-in JavaScript rules v2' : 'Built-in configuration rules v1', endpoint: null, retrieved_at: new Date().toISOString(), pages: [], queries: [] },
    });
  };
}
