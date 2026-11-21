import { valid, compare } from 'semver';
import { summarize } from '../advisory-report.js';
import type { Finding } from '../contracts.js';
import type { PackageTarget } from '../packages.js';
import type { Lookup } from '../../advisories/osv.js';
import { ReviewError } from '../../errors.js';

export type Upgrade =
  | { kind: 'verified_clean'; version: string }
  | { kind: 'still_affected'; version: string; remaining: number }
  | { kind: 'no_fix'; ids: string[] }
  | { kind: 'not_computed' };
export interface LookupBudget { lookups: number }

const SEMVER_ECOSYSTEMS = new Set(['npm', 'crates.io']);
const MAX_ROUNDS = 3;

export function fixedVersions(finding: Finding): string[] {
  return [...new Set(finding.evidence.flatMap((e) => Array.isArray(e.fixed_versions_reported) ? e.fixed_versions_reported as string[] : []))];
}

// Plain dotted releases only; pre-releases and qualifiers are not ordered, so no upgrade is computed for them.
export function compareVersions(ecosystem: string, a: string, b: string): number | null {
  if (SEMVER_ECOSYSTEMS.has(ecosystem)) return valid(a) === a && valid(b) === b ? compare(a, b) : null;
  const [x, y] = [a, b].map((v) => ecosystem === 'Go' ? v.replace(/^v/, '') : v) as [string, string];
  if (!/^\d+(?:\.\d+)*$/.test(x) || !/^\d+(?:\.\d+)*$/.test(y)) return null;
  const xs = x.split('.').map(Number), ys = y.split('.').map(Number);
  for (let i = 0; i < Math.max(xs.length, ys.length); i++) {
    const diff = (xs[i] ?? 0) - (ys[i] ?? 0);
    if (diff) return Math.sign(diff);
  }
  return 0;
}

type Step = { kind: 'candidate'; version: string } | { kind: 'no_fix'; ids: string[] } | { kind: 'not_computed' };

// The smallest reported fix above the floor, taken for every advisory; the highest of those is the candidate.
function nextCandidate(ecosystem: string, findings: Finding[], floor: string): Step {
  const unfixed: string[] = [];
  let candidate: string | undefined;
  for (const finding of findings) {
    const fixed = fixedVersions(finding);
    const above = fixed.filter((v) => (compareVersions(ecosystem, v, floor) ?? 0) > 0).sort((a, b) => compareVersions(ecosystem, a, b)!);
    if (above.length) {
      if (!candidate || compareVersions(ecosystem, above[0]!, candidate)! > 0) candidate = above[0];
      continue;
    }
    if (fixed.some((v) => compareVersions(ecosystem, v, floor) === null)) return { kind: 'not_computed' };
    unfixed.push(finding.id);
  }
  if (unfixed.length) return { kind: 'no_fix', ids: unfixed };
  return candidate ? { kind: 'candidate', version: candidate } : { kind: 'not_computed' };
}

// A version is recommended only after OSV lists nothing for it. A failed or slow search never fails the answer.
export async function findUpgrade(target: PackageTarget, findings: Finding[], lookup: Lookup, signal: AbortSignal, budget: LookupBudget): Promise<Upgrade> {
  if (!findings.length) return { kind: 'not_computed' };
  let remaining = findings;
  let floor = target.version;
  for (let round = 0; round < MAX_ROUNDS && budget.lookups > 0; round++) {
    const next = nextCandidate(target.ecosystem, remaining, floor);
    if (next.kind !== 'candidate') return round === 0 ? next : { kind: 'still_affected', version: floor, remaining: remaining.length };
    const version = target.ecosystem === 'Go' && !next.version.startsWith('v') ? `v${next.version}` : next.version;
    budget.lookups--;
    try { remaining = summarize({ ...target, version }, await lookup({ ...target, version }, signal)).findings; }
    catch (error) { if (error instanceof ReviewError) return { kind: 'not_computed' }; throw error; }
    if (!remaining.length) return { kind: 'verified_clean', version };
    floor = version;
  }
  return floor === target.version ? { kind: 'not_computed' } : { kind: 'still_affected', version: floor, remaining: remaining.length };
}
