import { z } from 'zod';

const ADVISORY_ID = /\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4})\b/g;
export function advisoryIds(text: string): string[] {
  return [...new Set(text.match(ADVISORY_ID) ?? [])];
}

export const findingSchema = z.object({
  id: z.string().min(1), aliases: z.array(z.string()),
  kind: z.enum(['advisory', 'static_rule', 'model_review']),
  confidence: z.enum(['source_reported', 'risk_indicator', 'model_confirmed', 'model_unconfirmed']),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'unknown']),
  severity_basis: z.string(),
  evidence: z.array(z.record(z.string(), z.unknown())).min(1),
  remediation: z.string().min(1),
}).strict();
export type Finding = z.infer<typeof findingSchema>;
export const severityRank = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 } as const;

export const reviewReportSchema = z.object({
  status: z.literal('complete_for_supported_scope'),
  intent: z.literal('SECURITY_REVIEW_GENERAL'), intent_schema_version: z.literal(3),
  target: z.record(z.string(), z.unknown()),
  // Secure only for a question whose named advisories were each confirmed not to apply (see question/review.ts).
  verdict: z.enum(['Needs changes', 'Secure']).nullable(),
  vulnerability_count: z.number().int().min(0).max(100000),
  triage: z.object({ policy: z.literal('project-triage-v1'), exposure_origin: z.literal('caller_assertions'),
    entries: z.array(z.object({ finding_id: z.string(), asset_id: z.string(), priority: z.enum(['urgent_review', 'high_review', 'review', 'needs_context']),
      reasons: z.array(z.string()), context_cves: z.array(z.string()), exposure_observed_at: z.string().datetime(), exposure_evidence_ref: z.string(), exposure_fresh: z.boolean(), exploitability: z.literal('not_verified'),
    }).strict()), selected_context_cves: z.array(z.string()).max(5), unselected_context_cves: z.array(z.string()),
    incidents: z.array(z.object({ id: z.string(), asset_ids: z.array(z.string()), category: z.enum(['availability', 'security_alert']), state: z.enum(['reported', 'resolved']), observed_at: z.string().datetime(), evidence_ref: z.string(), assessment: z.enum(['availability_report_not_compromise_evidence', 'security_alert_not_independently_verified']) }).strict()),
    limits: z.string(),
  }).strict().optional(),
  risk_context: z.array(z.object({
    cve: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
    kev: z.object({ listed: z.boolean(), catalog_version: z.string(), released_at: z.string(), retrieved_at: z.string().datetime(), date_added: z.string().nullable(), required_action: z.string().nullable(), ransomware_use: z.string().nullable() }).strict(),
    epss: z.object({ score: z.string().regex(/^(?:0(?:\.\d+)?|1(?:\.0+)?)$/), percentile: z.string().regex(/^(?:0(?:\.\d+)?|1(?:\.0+)?)$/), date: z.string() }).strict().nullable(),
  }).strict()).max(5).optional(),
  issues: z.array(z.string()), summary: z.string().min(1),
  // Full narrative when summary is a short headline (the Intent defines summary as one or two sentences).
  explanation: z.string().optional(),
  findings: z.array(findingSchema),
  coverage: z.object({ checked: z.array(z.string()), not_checked: z.array(z.string()), uncertainty: z.string() }).strict(),
  source: z.object({
    name: z.string(), endpoint: z.string().nullable(), retrieved_at: z.string().datetime(),
    pages: z.array(z.object({ sha256: z.string().regex(/^[a-f0-9]{64}$/), bytes: z.number().int().nonnegative() })),
    queries: z.array(z.record(z.string(), z.unknown())),
  }).strict(),
}).strict().superRefine((report, ctx) => {
  if (report.vulnerability_count !== report.findings.length) ctx.addIssue({ code: 'custom', message: 'Finding count mismatch.' });
  if ((report.verdict === 'Needs changes') !== (report.findings.length > 0)) ctx.addIssue({ code: 'custom', message: 'Verdict inconsistent with bounded findings.' });
  if (report.triage) {
    const pairs = new Set<string>();
    const selected = report.triage.selected_context_cves;
    const records = report.risk_context ?? [];
    if (new Set(selected).size !== selected.length || records.length !== selected.length || records.some((r) => !selected.includes(r.cve)) || new Set(records.map((r) => r.cve)).size !== records.length) ctx.addIssue({ code: 'custom', message: 'Triage enrichment selection mismatch.' });
    for (const entry of report.triage.entries) {
      const key = `${entry.finding_id}:${entry.asset_id}`;
      const finding = report.findings.find((f) => f.id === entry.finding_id);
      if (pairs.has(key) || !finding?.evidence.some((e) => e.asset_id === entry.asset_id)
        || entry.context_cves.some((id) => !finding.aliases.includes(id) || !selected.includes(id))) ctx.addIssue({ code: 'custom', message: 'Triage entry is not bound to finding, asset and selected CVEs.' });
      pairs.add(key);
      if (entry.priority === 'urgent_review' && (!entry.exposure_fresh || !entry.reasons.includes('reported_public_production_runtime_path') || !records.some((r) => entry.context_cves.includes(r.cve) && r.kev.listed))) ctx.addIssue({ code: 'custom', message: 'Urgent review lacks matched KEV and fresh declared public-runtime evidence.' });
    }
    if (report.triage.incidents.some((i) => (i.category === 'availability') !== (i.assessment === 'availability_report_not_compromise_evidence'))) ctx.addIssue({ code: 'custom', message: 'Availability and security-alert assessment mismatch.' });
  }
});
export type ReviewReport = z.infer<typeof reviewReportSchema>;
