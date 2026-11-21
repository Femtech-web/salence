import { summarize } from '../advisory-report.js';
import type { Finding } from '../contracts.js';
import type { PackageTarget } from '../packages.js';
import { applicability, describeRanges } from '../versions.js';
import type { SourcePage, VulnLookup, VulnRecord } from '../../advisories/osv.js';
import { ReviewError } from '../../errors.js';

// Answers "does this named advisory apply to this package version?" rather than "is the package vulnerable?".
export type AskedStatus = 'affects' | 'does_not_affect' | 'not_for_package' | 'unknown_id' | 'undetermined';
export interface AskedCheck {
  id: string;
  target: PackageTarget;
  status: AskedStatus;
  finding: Finding | null;
  range: string | null;
  listed_for: string[];
  // The identifiers this check settles, so an alias named alongside it is not checked twice.
  covers: string[];
  // The aliased advisory that supplied the package data, when the named one had none.
  via?: string;
}

export interface FocusContext {
  vulnLookup: VulnLookup;
  signal: AbortSignal;
  pages: SourcePage[];
  queries: Record<string, unknown>[];
  records: Map<string, Promise<VulnRecord>>;
}

function record(id: string, context: FocusContext): Promise<VulnRecord> {
  let pending = context.records.get(id);
  if (!pending) {
    pending = context.vulnLookup(id, context.signal).then((r) => {
      if (r.page) context.pages.push(r.page);
      context.queries.push({ advisory_id: id, found: r.advisory !== null, retrieved_at: r.retrieved_at });
      return r;
    });
    context.records.set(id, pending);
  }
  return pending;
}

async function viaAlias(id: string, aliases: string[], target: PackageTarget, listed: Finding[] | null, context: FocusContext): Promise<AskedCheck | null> {
  for (const alias of aliases.filter((a) => !a.startsWith('CVE-')).slice(0, 3)) {
    const check = await checkAsked(alias, target, listed, context);
    if (check.status !== 'unknown_id' && check.status !== 'undetermined') return { ...check, id, via: alias, covers: [...new Set([id, ...check.covers])] };
  }
  return null;
}

// `listed` is OSV's per-version list for the package, or null when that list was too large to review.
export async function checkAsked(id: string, target: PackageTarget, listed: Finding[] | null, context: FocusContext): Promise<AskedCheck> {
  const base = { id, target, finding: null, range: null, listed_for: [], covers: [id] };
  const match = listed?.find((f) => f.id === id || f.aliases.includes(id));
  if (match) return { ...base, status: 'affects', finding: match, covers: [match.id, ...match.aliases] };

  let advisory: VulnRecord['advisory'];
  try { ({ advisory } = await record(id, context)); }
  catch (error) {
    // One unreachable advisory record leaves that advisory undetermined; it never fails the answer.
    if (error instanceof ReviewError) return { ...base, status: 'undetermined' };
    throw error;
  }
  if (!advisory) return { ...base, status: 'unknown_id' };
  const covers = [advisory.id, ...(advisory.aliases ?? [])];
  const status = applicability(advisory, target);
  const range = describeRanges(advisory, target);
  if (status === 'not_for_package') {
    // CVE records often carry only Git ranges; their package data lives in the aliased advisory (usually a GHSA).
    if (id.startsWith('CVE-')) return (await viaAlias(id, advisory.aliases ?? [], target, listed, context)) ?? { ...base, status: 'undetermined' };
    return { ...base, status, covers, listed_for: [...new Set(advisory.affected.map((a) => `${a.package.name} (${a.package.ecosystem})`))].slice(0, 3) };
  }
  if (status === 'affects') {
    // The version list said no but the ranges say yes: the sources disagree, so neither answer is claimed.
    if (listed) return { ...base, status: 'undetermined', range, covers };
    const finding = summarize(target, { advisories: [advisory], pages: [], retrieved_at: new Date().toISOString() }).findings[0] ?? null;
    return { ...base, status, finding, range, covers };
  }
  return { ...base, status, range, covers };
}
