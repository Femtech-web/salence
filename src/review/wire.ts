import { createHash } from 'node:crypto';
import type { Finding, ReviewReport } from './contracts.js';

// What travels over the network. Telegraph parses each answer into the Intent's fields; a full evidence
// report (often 50-110 KB) made that take ~20 s longer and left verdict, issues and summary unavailable.
// The compact form keeps the canonical fields, a bounded finding list and the hash of the full report.
const MAX_FINDINGS = 25;
const MAX_ISSUES = 20;
const MAX_ALIASES = 6;

export type DetailLevel = 'compact' | 'full';

function text(value: unknown, max: number): string | undefined {
  if (typeof value !== 'string' || !value.trim()) return undefined;
  const flat = value.replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max - 3)}...` : flat;
}

function compactFinding(finding: Finding) {
  const evidence = finding.evidence[0] ?? {};
  const fixed = [...new Set(finding.evidence.flatMap((e) => Array.isArray(e.fixed_versions_reported) ? e.fixed_versions_reported as string[] : []))].slice(0, 3);
  return {
    id: finding.id, aliases: finding.aliases.slice(0, MAX_ALIASES), kind: finding.kind, confidence: finding.confidence, severity: finding.severity,
    title: text(evidence.summary ?? evidence.title ?? evidence.observed, 120) ?? null,
    ...(fixed.length ? { fixed_versions: fixed } : {}),
    ...(typeof evidence.line === 'number' ? { line: evidence.line } : {}),
    ...(typeof evidence.quote === 'string' ? { quote: text(evidence.quote, 160) } : {}),
    reference: text(evidence.advisory_url ?? evidence.reference ?? evidence.source_url, 300) ?? null,
    // Advisory remediation is one generic sentence; only rule and model findings carry specific fixes.
    ...(finding.kind === 'advisory' ? {} : { remediation: text(finding.remediation, 240) }),
  };
}

export function toWire(report: ReviewReport, detail: DetailLevel = 'compact') {
  if (detail === 'full') return report;
  const full = JSON.stringify(report);
  const { findings, source, issues, ...rest } = report;
  return {
    ...rest,
    issues: issues.slice(0, MAX_ISSUES),
    findings: findings.slice(0, MAX_FINDINGS).map(compactFinding),
    source: { name: source.name, endpoint: source.endpoint, retrieved_at: source.retrieved_at, pages: source.pages.length, queries: source.queries.length },
    detail: { level: 'compact', findings_total: findings.length, findings_listed: Math.min(findings.length, MAX_FINDINGS), issues_total: issues.length,
      full_report_sha256: createHash('sha256').update(full).digest('hex'), full_report_bytes: Buffer.byteLength(full), full_report: 'POST /review?detail=full' },
  };
}
