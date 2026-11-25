import type { Advisory, AdvisoryLookup } from '../advisories/osv.js';
import { OSV_QUERY_URL } from '../advisories/osv.js';
import type { PackageTarget } from './packages.js';
import { samePackage } from './packages.js';
import type { Finding } from './contracts.js';

const severityRank = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
type Severity = keyof typeof severityRank;

function severityOf(a: Advisory): Severity {
  const label = a.database_specific?.severity?.toLowerCase();
  if (label === 'moderate') return 'medium';
  return label && Object.hasOwn(severityRank, label) ? label as Severity : 'unknown';
}

function sourceUrl(value: string): boolean {
  try { return ['https:', 'http:'].includes(new URL(value).protocol) && value.length <= 2048; }
  catch { return false; }
}

// Merge connected alias groups, including transitive aliases across databases.
function groupAliases(advisories: Advisory[]): Advisory[][] {
  const parent = new Map<string, string>();
  const find = (id: string): string => {
    const existing = parent.get(id);
    if (!existing) { parent.set(id, id); return id; }
    if (existing === id) return id;
    const root = find(existing); parent.set(id, root); return root;
  };
  for (const a of advisories) {
    const id = find(a.id);
    for (const alias of a.aliases ?? []) parent.set(find(alias), id);
  }
  const groups = new Map<string, Advisory[]>();
  for (const a of advisories) {
    const root = find(a.id);
    const group = groups.get(root) ?? [];
    group.push(a); groups.set(root, group);
  }
  return [...groups.values()];
}

export function summarize(target: PackageTarget, result: AdvisoryLookup) {
  const findings = groupAliases(result.advisories).map((group) => {
    const ids = [...new Set(group.flatMap((a) => [a.id, ...(a.aliases ?? [])]))].sort();
    const severity = group.map(severityOf).sort((a,b) => severityRank[b] - severityRank[a])[0] ?? 'unknown';
    return {
      kind: 'advisory' as const,
      confidence: 'source_reported' as const,
      id: ids.find((id) => id.startsWith('CVE-')) ?? ids[0]!,
      aliases: ids,
      severity,
      severity_basis: 'OSV database_specific.severity when present; CVSS vectors are preserved but not converted or guessed.',
      evidence: group.map((a) => ({
        package: target,
        advisory_id: a.id,
        advisory_url: a.id.startsWith('PKSA-') ? `https://packagist.org/security-advisories/${encodeURIComponent(a.id)}` : `https://osv.dev/vulnerability/${encodeURIComponent(a.id)}`,
        modified: a.modified,
        summary: a.summary?.slice(0, 2000) ?? null,
        cwe_ids: a.database_specific?.cwe_ids ?? [],
        reported_severity: a.severity ?? [],
        references: (a.references ?? []).filter((r) => sourceUrl(r.url)),
        fixed_versions_reported: [...new Set(a.affected
          .filter((a) => samePackage(a.package, target))
          // Git ranges carry commit hashes, which are not installable versions.
          .flatMap((a) => a.ranges?.filter((r) => r.type !== 'GIT').flatMap((r) => r.events.flatMap((e) => e.fixed ? [e.fixed] : [])) ?? []))],
      })),
      remediation: 'Review the cited advisory and choose a compatible release outside its affected ranges. Reported fixed versions may belong to different release lines and are not an automatic upgrade recommendation.',
    };
  }).sort((a,b) => severityRank[b.severity] - severityRank[a.severity] || a.id.localeCompare(b.id));
  const count = findings.length;
  return {
    status: 'complete_for_supported_scope' as const,
    intent: 'SECURITY_REVIEW_GENERAL' as const,
    intent_schema_version: 3,
    target,
    verdict: count ? 'Needs changes' as const : null,
    vulnerability_count: count,
    issues: findings.map((f) => f.id),
    summary: count
      ? `OSV returned ${count} distinct known vulnerability group(s) for ${target.name}@${target.version}. Review the cited advisories before use; this is a dependency-only review.`
      : `OSV returned no known advisories for ${target.name}@${target.version} at lookup time. This does not establish that the package exists or is safe; no Secure verdict is issued.`,
    findings,
    coverage: {
      checked: [`OSV known advisories for the supplied exact ${target.ecosystem} package version`],
      not_checked: ['package existence or publisher identity', 'malicious packages', 'transitive dependencies', 'source code', 'configuration', 'credential exposure', 'exploitability in the calling application'],
      uncertainty: 'OSV reports version matches; its matching can be fuzzy and its coverage can be incomplete. Absence of advisories is not a security guarantee.',
    },
    source: { name: 'OSV.dev', endpoint: OSV_QUERY_URL, retrieved_at: result.retrieved_at, pages: result.pages, queries: [{ package: target, retrieved_at: result.retrieved_at }] },
  };
}

export function mergeFindings(input: Finding[]): Finding[] {
  const groups: Finding[] = [];
  for (const finding of input) {
    let merged = { ...finding, aliases: [...finding.aliases], evidence: [...finding.evidence] };
    // Repeat until no group intersects: aliases can connect previously separate groups.
    for (let i = 0; i < groups.length;) {
      const other = groups[i]!;
      if (!other.aliases.some((id) => merged.aliases.includes(id))) { i++; continue; }
      merged.aliases = [...new Set([...merged.aliases, ...other.aliases])].sort();
      merged.evidence.push(...other.evidence);
      if (severityRank[other.severity] > severityRank[merged.severity]) merged.severity = other.severity;
      groups.splice(i, 1); i = 0;
    }
    merged.id = merged.aliases.find((id) => id.startsWith('CVE-')) ?? merged.aliases[0]!;
    groups.push(merged);
  }
  return groups.sort((a,b) => severityRank[b.severity] - severityRank[a.severity] || a.id.localeCompare(b.id));
}
