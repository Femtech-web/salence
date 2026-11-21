import { valid, compare } from 'semver';
import type { Advisory } from '../advisories/osv.js';
import { samePackage } from './packages.js';
import type { PackageTarget } from './packages.js';

const SEMVER_ECOSYSTEMS = new Set(['npm', 'crates.io']);

// Plain dotted releases only; pre-releases and qualifiers are not ordered, so they compare as unknown.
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

export type Applicability = 'affects' | 'does_not_affect' | 'not_for_package' | 'undetermined';
type RangeEvent = { introduced?: string; fixed?: string; last_affected?: string };

// One readable phrase per affected range, for explaining why a version is or is not covered.
export function describeRanges(advisory: Advisory, target: PackageTarget): string | null {
  const phrases = advisory.affected.filter((a) => samePackage(a.package, target)).flatMap((a) => (a.ranges ?? []).flatMap((range) => {
    const out: string[] = [];
    let start: string | undefined;
    for (const event of range.events as RangeEvent[]) {
      if (event.introduced !== undefined) start = event.introduced;
      const end = event.fixed ?? event.last_affected;
      if (end !== undefined) {
        const from = !start || start === '0' ? '' : `${start} up to `;
        out.push(event.fixed !== undefined ? `${from}${from ? 'but not including' : 'versions before'} ${end}` : `${from}${from ? 'and including' : 'versions up to and including'} ${end}`);
        start = undefined;
      }
    }
    if (start !== undefined) out.push(start === '0' ? 'all versions' : `${start} and later`);
    return out;
  }));
  return phrases.length ? [...new Set(phrases)].join('; ') : null;
}

// OSV's expanded version list is authoritative when present; otherwise ranges are evaluated in order.
export function applicability(advisory: Advisory, target: PackageTarget): Applicability {
  const entries = advisory.affected.filter((a) => samePackage(a.package, target));
  if (!entries.length) return 'not_for_package';
  let undetermined = false;
  for (const entry of entries) {
    const versions = (entry as { versions?: unknown }).versions;
    if (Array.isArray(versions) && versions.length) {
      if (versions.includes(target.version)) return 'affects';
      continue;
    }
    for (const range of entry.ranges ?? []) {
      if (range.type === 'GIT') { undetermined = true; continue; }
      let inside = false;
      for (const event of range.events as RangeEvent[]) {
        const [bound, kind] = event.introduced !== undefined ? [event.introduced, 'introduced'] : event.fixed !== undefined ? [event.fixed, 'fixed'] : event.last_affected !== undefined ? [event.last_affected, 'last_affected'] : [undefined, ''];
        if (bound === undefined) continue;
        const order = bound === '0' ? 1 : compareVersions(target.ecosystem, target.version, bound);
        if (order === null) { undetermined = true; inside = false; break; }
        if (kind === 'introduced' && order >= 0) inside = true;
        else if (kind === 'fixed' && order >= 0) inside = false;
        else if (kind === 'last_affected' && order > 0) inside = false;
        else if (inside) break;
      }
      if (inside) return 'affects';
    }
  }
  return undetermined ? 'undetermined' : 'does_not_affect';
}
