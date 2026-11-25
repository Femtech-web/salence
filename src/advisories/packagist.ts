import { createHash } from 'node:crypto';
import { z } from 'zod';
import { ReviewError } from '../errors.js';
import type { Advisory, Lookup } from './osv.js';

// Packagist's advisory API carries the FriendsOfPHP database alongside GitHub's, and FriendsOfPHP lists PHP advisories
// that OSV does not. For Composer packages it is a second source: its advisories that affect the exact version and that
// OSV doesn't already hold (matched by CVE or GHSA) are added, in OSV's shape, so findings and upgrades treat both alike.
export const PACKAGIST_ADVISORIES_URL = 'https://packagist.org/api/security-advisories/';

const item = z.object({
  advisoryId: z.string().regex(/^PKSA-[a-z0-9-]+$/),
  packageName: z.string(),
  title: z.string().max(2000).nullable().optional(),
  link: z.string().max(2048).nullable().optional(),
  cve: z.string().regex(/^CVE-\d{4}-\d{4,}$/).nullable().optional(),
  affectedVersions: z.string().max(20_000),
  reportedAt: z.string(),
  severity: z.string().nullable().optional(),
  sources: z.array(z.object({ name: z.string(), remoteId: z.string() }).passthrough()),
}).passthrough();
const responseSchema = z.object({ advisories: z.record(z.string(), z.array(item)) }).passthrough();
type Item = z.infer<typeof item>;

const STABILITY: Record<string, number> = { dev: 0, alpha: 1, a: 1, beta: 2, b: 2, rc: 3, '': 4, patch: 5, pl: 5, p: 5 };
type Parsed = { numbers: number[]; stability: number; build: number };

function parseVersion(raw: string): Parsed | null {
  const m = /^v?(\d+(?:\.\d+){0,3})(?:[-_.]?(dev|alpha|a|beta|b|rc|patch|pl|p)[-_.]?(\d*))?$/i.exec(raw.trim());
  if (!m) return null;
  return { numbers: m[1]!.split('.').map(Number), stability: STABILITY[(m[2] ?? '').toLowerCase()]!, build: Number(m[3] || 0) };
}

export function compareComposer(a: string, b: string): number | null {
  const [x, y] = [parseVersion(a), parseVersion(b)];
  if (!x || !y) return null;
  for (let i = 0; i < 4; i++) {
    const diff = (x.numbers[i] ?? 0) - (y.numbers[i] ?? 0);
    if (diff) return Math.sign(diff);
  }
  return Math.sign(x.stability - y.stability) || Math.sign(x.build - y.build);
}

type Bound = { op: '>=' | '>' | '<' | '<=' | '='; version: string };
// One alternative of a Composer constraint: bounds joined by `,` (or spaces). Null when it can't be read.
function bounds(alternative: string): Bound[] | null {
  const parts = alternative.split(/\s*,\s*|\s+(?=[<>=])/).map((p) => p.trim()).filter(Boolean);
  const out: Bound[] = [];
  for (const part of parts) {
    const m = /^(>=|<=|>|<|==?)?\s*(v?\d[\w.-]*)$/.exec(part);
    if (!m || !parseVersion(m[2]!)) return null;
    out.push({ op: (m[1] === '==' || !m[1] ? '=' : m[1]) as Bound['op'], version: m[2]! });
  }
  return out.length ? out : null;
}

// True or false when the constraint can be read; null when it can't, so the advisory is left out rather than guessed.
export function satisfies(version: string, constraint: string): boolean | null {
  let any = false;
  for (const alternative of constraint.split('|').map((a) => a.trim()).filter(Boolean)) {
    const set = bounds(alternative);
    if (!set) return null;
    const holds = set.every(({ op, version: v }) => {
      const c = compareComposer(version, v)!;
      return op === '>=' ? c >= 0 : op === '>' ? c > 0 : op === '<' ? c < 0 : op === '<=' ? c <= 0 : c === 0;
    });
    if (holds) any = true;
  }
  return any;
}

function ranges(constraint: string): { type: string; events: Record<string, string>[] }[] {
  return constraint.split('|').map((a) => bounds(a.trim()) ?? []).filter((set) => set.length).map((set) => {
    const lower = set.find((b) => b.op === '>=' || b.op === '>' || b.op === '=');
    const upper = set.find((b) => b.op === '<' || b.op === '<=' || b.op === '=');
    return { type: 'ECOSYSTEM', events: [{ introduced: lower?.version ?? '0' }, ...(upper ? [upper.op === '<' ? { fixed: upper.version } : { last_affected: upper.version }] : [])] };
  });
}

const reported = (raw: string) => { const t = Date.parse(raw.replace(' ', 'T') + 'Z'); return Number.isFinite(t) ? new Date(t).toISOString() : new Date(0).toISOString(); };

function toAdvisory(a: Item): Advisory {
  const ghsa = a.sources.map((s) => s.remoteId).filter((id) => /^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$/.test(id));
  const severity = a.severity?.toLowerCase();
  return {
    id: a.advisoryId, aliases: [...new Set([...(a.cve ? [a.cve] : []), ...ghsa])], modified: reported(a.reportedAt),
    ...(a.title ? { summary: a.title } : {}),
    affected: [{ package: { name: a.packageName, ecosystem: 'Packagist' }, ranges: ranges(a.affectedVersions) }],
    ...(severity && ['low', 'medium', 'high', 'critical'].includes(severity) ? { database_specific: { severity: severity.toUpperCase() } } : {}),
    references: [
      { type: 'ADVISORY', url: `https://packagist.org/security-advisories/${a.advisoryId}` },
      ...(a.link && /^https:\/\//.test(a.link) ? [{ type: 'WEB', url: a.link }] : []),
    ],
  } as Advisory;
}

export function withPackagist(osv: Lookup, options: { fetch?: typeof fetch; timeoutMs?: number; maxResponseBytes?: number } = {}): Lookup {
  const transport = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 6000;
  const maxBytes = options.maxResponseBytes ?? 1_500_000;
  return async (target, parentSignal) => {
    if (target.ecosystem !== 'Packagist') return osv(target, parentSignal);
    const timeout = AbortSignal.timeout(timeoutMs);
    const signal = parentSignal ? AbortSignal.any([timeout, parentSignal]) : timeout;
    const name = target.name.toLowerCase();
    const second = (async () => {
      const response = await transport(`${PACKAGIST_ADVISORIES_URL}?packages[]=${encodeURIComponent(name)}`, { headers: { accept: 'application/json' }, redirect: 'manual', signal });
      if (!response.ok) { await response.body?.cancel(); throw new Error(`HTTP ${response.status}`); }
      const raw = await response.text();
      if (Buffer.byteLength(raw) > maxBytes) throw new Error('too large');
      const parsed = responseSchema.parse(JSON.parse(raw));
      return { items: (parsed.advisories[name] ?? []).filter((a) => a.packageName.toLowerCase() === name), page: { sha256: createHash('sha256').update(raw).digest('hex'), bytes: Buffer.byteLength(raw) } };
    })();
    const [first, extra] = await Promise.allSettled([osv(target, parentSignal), second]);
    if (first.status === 'rejected') throw first.reason;
    // A clean answer needs both sources; findings from OSV stand on their own if Packagist is unreachable.
    if (extra.status === 'rejected') {
      if (first.value.advisories.length) return first.value;
      throw new ReviewError('source_unavailable', 'The second advisory source for Composer packages (Packagist) was unavailable; no security verdict is available.', 503);
    }
    const known = new Set(first.value.advisories.flatMap((a) => [a.id, ...(a.aliases ?? [])]));
    const added = extra.value.items
      .filter((a) => satisfies(target.version, a.affectedVersions) === true)
      .map(toAdvisory)
      .filter((a) => ![a.id, ...(a.aliases ?? [])].some((id) => known.has(id)));
    return { advisories: [...first.value.advisories, ...added], pages: [...first.value.pages, extra.value.page], retrieved_at: first.value.retrieved_at };
  };
}
