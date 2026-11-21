import { createHash } from 'node:crypto';
import { z } from 'zod';
import { ReviewError } from '../errors.js';
import type { PackageTarget } from '../review/target.js';
import { samePackage } from '../review/packages.js';

export const OSV_QUERY_URL = 'https://api.osv.dev/v1/query';
const RETRY_DELAY_MS = 400;
const identifier = z.string().min(1).max(128).regex(/^[A-Za-z0-9:._-]+$/);
const affected = z.object({
  package: z.object({ name: z.string(), ecosystem: z.string() }).passthrough(),
  ranges: z.array(z.object({
    type: z.string(),
    events: z.array(z.object({
      introduced: z.string().optional(),
      fixed: z.string().optional(),
      last_affected: z.string().optional(),
      limit: z.string().optional(),
    }).passthrough()),
  }).passthrough()).optional(),
}).passthrough();

const advisory = z.object({
  id: identifier,
  aliases: z.array(identifier).optional(),
  modified: z.string().datetime({ offset: true }),
  withdrawn: z.string().datetime({ offset: true }).optional(),
  summary: z.string().max(100_000).optional(),
  affected: z.array(affected).min(1),
  severity: z.array(z.object({ type: z.string(), score: z.string() }).passthrough()).optional(),
  database_specific: z.object({
    severity: z.string().optional(),
    cwe_ids: z.array(z.string()).optional(),
  }).passthrough().optional(),
  references: z.array(z.object({ type: z.string(), url: z.string() }).passthrough()).optional(),
}).passthrough();

const pageSchema = z.object({
  vulns: z.array(advisory).max(1000).optional(),
  next_page_token: z.string().min(1).max(4096).optional(),
}).strict();

export type Advisory = z.infer<typeof advisory>;
export interface SourcePage {
  sha256: string;
  bytes: number;
}
export interface AdvisoryLookup {
  advisories: Advisory[];
  pages: SourcePage[];
  retrieved_at: string;
}
export type Lookup = (target: PackageTarget, signal?: AbortSignal) => Promise<AdvisoryLookup>;

async function readBounded(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) throw new ReviewError('source_invalid', 'Advisory source returned no body.', 503);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > maxBytes) {
        await reader.cancel();
        throw new ReviewError('source_limit', 'Advisory source exceeded the response size limit; review is incomplete.', 503);
      }
      chunks.push(chunk.value);
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally {
    reader.releaseLock();
  }
}

export const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns/';
// A record fetched by identifier may name no packages at all (for example a bare CVE record).
// Entries without package data (Git-only CVE ranges) are dropped rather than rejecting the whole record.
const vulnRecord = advisory.extend({
  affected: z.array(z.unknown()).default([]).transform((entries) => entries.flatMap((entry) => {
    const parsed = affected.safeParse(entry);
    return parsed.success ? [parsed.data] : [];
  }))
});
export interface VulnRecord { advisory: Advisory | null; page: SourcePage | null; retrieved_at: string }
export type VulnLookup = (id: string, signal?: AbortSignal) => Promise<VulnRecord>;

// One advisory by identifier. A 404 is a real answer: the identifier is unknown to OSV.
export function createOsvVulnLookup(options: { fetch?: typeof fetch; timeoutMs?: number; maxResponseBytes?: number } = {}): VulnLookup {
  const transport = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 6000;
  const maxResponseBytes = options.maxResponseBytes ?? 512_000;
  return async (id, parentSignal) => {
    if (!identifier.safeParse(id).success) throw new ReviewError('invalid_identifier', 'Advisory identifier is not well formed.', 422);
    const timeout = AbortSignal.timeout(timeoutMs);
    const signal = parentSignal ? AbortSignal.any([timeout, parentSignal]) : timeout;
    try {
      const response = await transport(`${OSV_VULN_URL}${encodeURIComponent(id)}`, { redirect: 'manual', signal, headers: { accept: 'application/json' } });
      if (response.status === 404) {
        await response.body?.cancel();
        return { advisory: null, page: null, retrieved_at: new Date().toISOString() };
      }
      if (!response.ok) {
        await response.body?.cancel();
        throw new ReviewError('source_unavailable', 'Advisory source did not return a successful response.', 503);
      }
      const raw = await readBounded(response, maxResponseBytes);
      const parsed = vulnRecord.safeParse(JSON.parse(raw));
      if (!parsed.success) throw new ReviewError('source_invalid', 'Advisory source returned an unsupported advisory shape.', 503);
      return { advisory: parsed.data, page: { sha256: createHash('sha256').update(raw).digest('hex'), bytes: Buffer.byteLength(raw) }, retrieved_at: new Date().toISOString() };
    } catch (error) {
      if (error instanceof ReviewError) throw error;
      if (signal.aborted) throw new ReviewError('source_timeout', 'Advisory lookup timed out.', 503);
      throw new ReviewError('source_unavailable', 'Advisory lookup failed or returned unreadable data.', 503);
    }
  };
}

export function createOsvLookup(options: {
  fetch?: typeof fetch;
  timeoutMs?: number;
  maxPages?: number;
  maxResponseBytes?: number;
  maxAdvisories?: number;
} = {}): Lookup {
  const transport = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxPages = options.maxPages ?? 5;
  const maxResponseBytes = options.maxResponseBytes ?? 2_000_000;
  const maxAdvisories = options.maxAdvisories ?? 1000;

  return async (target, parentSignal) => {
    const timeout = AbortSignal.timeout(timeoutMs);
    const signal = parentSignal ? AbortSignal.any([timeout, parentSignal]) : timeout;
    const advisories: Advisory[] = [];
    const pages: SourcePage[] = [];
    const seenTokens = new Set<string>();
    let token: string | undefined;
    try {
      do {
        if (pages.length >= maxPages) {
          throw new ReviewError('source_limit', 'Advisory pagination exceeded the review budget; no complete verdict is available.', 503);
        }
        const send = () => transport(OSV_QUERY_URL, {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          // Workers supports manual/follow only. Manual preserves the fixed-origin
          // policy: a redirect is rejected by the non-2xx check below, never followed.
          redirect: 'manual',
          signal,
          body: JSON.stringify({
            package: { name: target.name, ecosystem: target.ecosystem },
            version: target.version,
            ...(token ? { page_token: token } : {}),
          }),
        });
        let response = await send();
        // One short retry for a rate limit or server error; the shared deadline still bounds it.
        if (response.status === 429 || response.status >= 500) {
          await response.body?.cancel();
          await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
          response = await send();
        }
        if (!response.ok) {
          await response.body?.cancel();
          throw new ReviewError('source_unavailable', 'Advisory source did not return a successful response; no security verdict is available.', 503);
        }
        const raw = await readBounded(response, maxResponseBytes);
        const parsed = pageSchema.safeParse(JSON.parse(raw));
        if (!parsed.success) throw new ReviewError('source_invalid', 'Advisory source returned an unsupported response shape.', 503);
        if (advisories.length + (parsed.data.vulns?.length ?? 0) > maxAdvisories) throw new ReviewError('source_limit', 'Advisory count exceeded the review budget; no complete verdict is available.', 503);
        for (const item of parsed.data.vulns ?? []) {
          if (!item.affected.some((a) => samePackage(a.package, target))) {
            throw new ReviewError('source_mismatch', 'Advisory source returned a different package; review is incomplete.', 503);
          }
          if (!item.withdrawn) advisories.push(item);
        }
        pages.push({ sha256: createHash('sha256').update(raw).digest('hex'), bytes: Buffer.byteLength(raw) });
        token = parsed.data.next_page_token;
        if (token) {
          if (seenTokens.has(token)) throw new ReviewError('source_invalid', 'Advisory source repeated a pagination token.', 503);
          seenTokens.add(token);
        }
      } while (token);
      return { advisories, pages, retrieved_at: new Date().toISOString() };
    } catch (error) {
      if (error instanceof ReviewError) throw error;
      if (signal.aborted) throw new ReviewError('source_timeout', 'Advisory lookup timed out; no security verdict is available.', 503);
      throw new ReviewError('source_unavailable', 'Advisory lookup failed or returned unreadable data; no security verdict is available.', 503);
    }
  };
}
