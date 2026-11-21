import type { Lookup } from '../advisories/osv.js';
import { OSV_QUERY_URL } from '../advisories/osv.js';
import type { ExploitationLookup } from '../advisories/exploitation.js';
import { KEV_URL, EPSS_URL } from '../advisories/exploitation.js';
import type { ProjectTarget } from './project-schema.js';
import { reviewReportSchema } from './contracts.js';
import type { ReviewReport } from './contracts.js';
import { summarize, mergeFindings } from './advisory-report.js';
import { ReviewError } from '../errors.js';

const rank = { urgent_review: 3, high_review: 2, review: 1, needs_context: 0 } as const;
type Priority = keyof typeof rank;

export async function reviewProject(project: ProjectTarget, lookup: Lookup, exploitation: ExploitationLookup, now = Date.now()): Promise<ReviewReport> {
  const timestamp = new Date(now).toISOString();
  // The whole composition shares a deadline, including enrichment. No caller
  // can multiply upstream concurrency by declaring additional assets.
  const signal = AbortSignal.timeout(20000);
  for (const observed of [...project.assets.map((a) => a.exposure.observed_at), ...project.incidents.map((i) => i.observed_at)]) {
    if (Date.parse(observed) > now + 300000) throw new ReviewError('invalid_observation', 'Caller observations cannot be more than five minutes in the future.', 422);
  }
  const packages = new Map<string, ReturnType<typeof summarize>>();
  const assetReports = [];
  for (const asset of project.assets) {
    const key = JSON.stringify(asset.package);
    let report = packages.get(key);
    if (!report) {
      if (signal.aborted) throw new ReviewError('source_timeout', 'Project triage exceeded its shared deadline; no complete review is available.', 503);
      report = summarize(asset.package, await lookup(asset.package, signal)); packages.set(key, report);
    }
    assetReports.push({ asset, report });
  }
  const findings = mergeFindings(assetReports.flatMap(({ asset, report }) => report.findings.map((f) => ({ ...f,
    evidence: f.evidence.map((e) => ({ ...e, asset_id: asset.id })) }))));
  const cves = [...new Set(findings.flatMap((f) => f.aliases.filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id))))].sort();
  const selected = project.context_cves ?? cves;
  if (selected.length > 5) throw new ReviewError('context_selection_required', 'More than five matched CVEs require an explicit context_cves selection (at most five). All advisory findings remain in scope; unselected context stays unknown.', 422);
  if (selected.some((id) => !cves.includes(id))) throw new ReviewError('context_mismatch', 'Each selected context CVE must belong to a source-reported finding for a supplied asset.', 422);
  const context = selected.length ? await exploitation(selected, signal) : { records: [], pages: [], retrieved_at: timestamp };
  if (context.records.length !== selected.length || new Set(context.records.map((r) => r.cve)).size !== selected.length || context.records.some((r) => !selected.includes(r.cve))) throw new ReviewError('source_mismatch', 'Project enrichment identities do not match the selected affected-version CVEs.', 503);
  if (signal.aborted) throw new ReviewError('source_timeout', 'Project triage exceeded its shared deadline; no complete review is available.', 503);
  const entries = findings.flatMap((finding) => {
    const matchedContext = context.records.filter((r) => finding.aliases.includes(r.cve));
    const kev = matchedContext.some((r) => r.kev.listed);
    return project.assets.filter((a) => finding.evidence.some((e) => e.asset_id === a.id)).map((asset) => {
      const fresh = now - Date.parse(asset.exposure.observed_at) <= 7 * 86400000;
      const e = asset.exposure;
      const publicRuntime = fresh && e.environment === 'production' && e.network === 'internet' && e.usage === 'runtime' && e.reachability === 'reported_reachable';
      const reasons: string[] = ['affected_version_source_reported', 'exposure_is_caller_assertion'];
      let priority: Priority = 'review';
      if (!fresh || [e.environment, e.network, e.usage, e.reachability].includes('unknown')) { priority = 'needs_context'; reasons.push('exposure_stale_or_incomplete'); }
      if (publicRuntime) reasons.push('reported_public_production_runtime_path');
      if (e.reachability === 'reported_not_reachable') reasons.push('reported_nonreachability_not_verified');
      if (kev) { priority = publicRuntime ? 'urgent_review' : 'high_review'; reasons.push('matched_cve_listed_in_kev'); }
      else if (publicRuntime && ['critical', 'high'].includes(finding.severity)) { priority = 'high_review'; reasons.push('source_severity_and_reported_exposure'); }
      if (matchedContext.some((r) => r.epss !== null)) reasons.push('epss_prediction_available_not_project_probability');
      if (finding.aliases.some((id) => cves.includes(id) && !selected.includes(id))) reasons.push('some_cve_context_not_requested');
      return { finding_id: finding.id, asset_id: asset.id, priority, reasons, context_cves: matchedContext.map((r) => r.cve),
        exposure_observed_at: e.observed_at, exposure_evidence_ref: e.evidence_ref, exposure_fresh: fresh,
        exploitability: 'not_verified' as const };
    });
  }).sort((a, b) => rank[b.priority] - rank[a.priority] || a.finding_id.localeCompare(b.finding_id) || a.asset_id.localeCompare(b.asset_id));
  return reviewReportSchema.parse({
    status: 'complete_for_supported_scope', intent: 'SECURITY_REVIEW_GENERAL', intent_schema_version: 3,
    target: { kind: 'project_triage', assets: project.assets },
    verdict: findings.length ? 'Needs changes' : null, vulnerability_count: findings.length,
    issues: findings.map((f) => f.id), findings, risk_context: context.records,
    triage: { policy: 'project-triage-v1', exposure_origin: 'caller_assertions', entries,
      selected_context_cves: selected, unselected_context_cves: cves.filter((id) => !selected.includes(id)),
      incidents: project.incidents.map((incident) => ({ ...incident, assessment: incident.category === 'availability' ? 'availability_report_not_compromise_evidence' : 'security_alert_not_independently_verified' })),
      limits: 'At most ten supplied assets, five explicitly matched context CVEs, twenty seconds total. Exposure freshness seven days. EPSS is contextual only; it never clears or independently raises a finding. No independent exploit or incident confirmation.' },
    summary: `Reviewed ${project.assets.length} supplied asset(s), ${packages.size} unique exact package versions and ${selected.length} matched CVE context(s). Found ${findings.length} distinct known advisory group(s); ${entries.filter((e) => e.priority === 'urgent_review').length} asset/finding pair(s) need urgent review under project-triage-v1. Exposure/incident facts are caller assertions; no exploitability or compromise was verified.`,
    coverage: { checked: ['Source-reported advisory matches for every supplied exact package version', 'CISA KEV/FIRST EPSS joined only by exact matched CVE aliases', 'Versioned review priorities combining advisory evidence and dated caller exposure facts', 'Availability reports kept separate from security alerts and vulnerability counts'],
      not_checked: ['inventory completeness or actual installed artifacts', 'PHP/runtime engine versions or vendor-backported fixes', 'actual network reachability, account access or approvals', 'code execution, exploitable call paths or sanitizer effectiveness', 'incident truth, intrusion or compromise', 'complete current exploitation activity', 'source code analysis outside separate supported profiles'],
      uncertainty: 'OSV uses ecosystem-specific version matching that may be fuzzy; an advisory match is source-reported, not an independently confirmed vulnerability. No KEV listing, missing EPSS or reported isolation never clears a finding. Priorities are review guidance, not severity changes or execution approvals. No findings remains unknown.' },
    source: { name: selected.length ? 'OSV.dev + CISA KEV + FIRST EPSS + caller exposure assertions' : 'OSV.dev + caller exposure assertions', endpoint: null, retrieved_at: timestamp,
      pages: [...packages.values()].flatMap((r) => r.source.pages).concat(context.pages),
      queries: [...[...packages.values()].flatMap((r) => r.source.queries), ...(selected.length ? [{ cves: selected, kev_url: KEV_URL, epss_url: EPSS_URL, advisory_url: OSV_QUERY_URL }] : [])] },
  });
}
