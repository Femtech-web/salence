import { z } from 'zod';
import { createHash } from 'node:crypto';
import { ReviewError } from '../errors.js';
import type { PackageTarget } from './target.js';

const lockSchema = z.object({
  lockfileVersion: z.union([z.literal(2), z.literal(3)]),
  packages: z.record(z.string(), z.object({
    version: z.string().optional(), name: z.string().optional(),
    resolved: z.string().optional(), link: z.boolean().optional(),
  }).passthrough()),
}).passthrough();

// This reads an npm-resolved snapshot. It never resolves ranges, fetches tarballs,
// follows links or silently removes packages that cannot be reviewed.
export function readLockfile(value: unknown, parsePackage: (raw: string) => PackageTarget) {
  const result = lockSchema.safeParse(value);
  const fail = (): never => { throw new ReviewError('unsupported_lockfile', 'Supply a complete npm v2/v3 packages snapshot with 1–20 unique public-registry exact versions and at most 100 installed paths. Links, aliases, private registries and unresolved entries are refused.', 422); };
  if (!result.success || !Object.hasOwn(result.data.packages, '')) return fail();
  const entries: { path: string; package: PackageTarget }[] = [];
  const packages = new Map<string, PackageTarget>();
  for (const [path, entry] of Object.entries(result.data.packages)) {
    if (path === '') continue;
    // Each segment must describe an installed package, including nested/scoped ones.
    const segments = path.split('node_modules/');
    if (segments.shift() !== '' || !segments.length || segments.some((part, i) => !/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*\/?$/.test(part) || (i < segments.length - 1 && !part.endsWith('/')))) return fail();
    const name = segments.at(-1)!;
    if (name.endsWith('/') || entry.link || (entry.name !== undefined && entry.name !== name) || !entry.version || !entry.resolved) return fail();
    let resolved: URL;
    try { resolved = new URL(entry.resolved); } catch { return fail(); }
    let pathname: string;
    try { pathname = decodeURIComponent(resolved.pathname); } catch { return fail(); }
    if (resolved.origin !== 'https://registry.npmjs.org' || resolved.username || resolved.password || resolved.search || resolved.hash || !pathname.startsWith(`/${name}/-/`)) return fail();
    const pkg = parsePackage(`npm:${name}@${entry.version}`);
    packages.set(`${name}@${entry.version}`, pkg);
    entries.push({ path, package: pkg });
    if (packages.size > 20 || entries.length > 100) return fail();
  }
  if (!entries.length) return fail();
  return { packages: [...packages.values()].sort((a, b) => `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`)),
    lockfile: { version: result.data.lockfileVersion, sha256: createHash('sha256').update(JSON.stringify(value)).digest('hex'), entries } };
}
