import { z } from 'zod';
import { valid } from 'semver';

export const ecosystems = ['npm', 'PyPI', 'Packagist', 'Maven', 'Go', 'crates.io', 'NuGet', 'RubyGems'] as const;
export type Ecosystem = typeof ecosystems[number];
export interface PackageTarget { ecosystem: Ecosystem; name: string; version: string; }

export function canonicalPackageName(ecosystem: string, name: string): string {
  if (ecosystem === 'PyPI') return name.toLowerCase().replace(/[-_.]+/g, '-');
  if (ecosystem === 'NuGet') return name.toLowerCase();
  if (ecosystem === 'crates.io') return name.toLowerCase().replace(/_/g, '-');
  return name;
}
export function samePackage(a: { ecosystem: string; name: string }, b: { ecosystem: string; name: string }): boolean {
  return a.ecosystem === b.ecosystem && canonicalPackageName(a.ecosystem, a.name) === canonicalPackageName(b.ecosystem, b.name);
}

const names: Record<Ecosystem, RegExp> = {
  npm: /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/,
  PyPI: /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/,
  Packagist: /^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/,
  Maven: /^[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*$/,
  Go: /^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?:\/[A-Za-z0-9_~.-]+)+$/,
  'crates.io': /^[A-Za-z0-9][A-Za-z0-9_-]*$/,
  NuGet: /^[A-Za-z0-9][A-Za-z0-9_.-]*$/,
  RubyGems: /^[A-Za-z0-9][A-Za-z0-9_.-]*$/,
};
export const packageSchema = z.object({ ecosystem: z.enum(ecosystems), name: z.string().min(1).max(214),
  version: z.string().regex(/^v?\d[0-9A-Za-z.!+_-]{0,99}$/),
}).strict().superRefine((pkg, ctx) => {
  if (!names[pkg.ecosystem].test(pkg.name) || pkg.name.split('/').some((p) => p === '.' || p === '..')) ctx.addIssue({ code: 'custom', message: 'Unsupported package name.' });
  if (['npm', 'crates.io'].includes(pkg.ecosystem) && valid(pkg.version) !== pkg.version) ctx.addIssue({ code: 'custom', message: 'Supply an exact semantic version.' });
  if (pkg.ecosystem === 'Go' && !/^v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?$/.test(pkg.version)) ctx.addIssue({ code: 'custom', message: 'Supply a Go module version.' });
}).transform((pkg) => ({ ...pkg, name: canonicalPackageName(pkg.ecosystem, pkg.name) }));
