import './worker-validation.js';
import { createOsvLookup } from './advisories/osv.js';
import { withPackagist } from './advisories/packagist.js';
import type { Lookup } from './advisories/osv.js';
import { createReviewer } from './review/review.js';
import { toWire } from './review/wire.js';
import type { Reviewer } from './review/review.js';
import { modelConfigFromEnv } from './models/chat.js';
import type { ModelConfig, ModelEnv } from './models/chat.js';
import { ReviewError } from './errors.js';
import { createMinerConfiguration, MINER_YAML_PATH } from './telegraph/miner-config.js';
import { createLegacyMinerConfiguration } from './telegraph/miner-config-legacy.js';

// Each published configuration stays byte-stable at its own path, so a registration's commitment never drifts.
const CONFIGURATIONS: Record<string, (origin: string) => { yaml: string; sha256: string }> = {
  '/miner.yaml': createLegacyMinerConfiguration,
  [MINER_YAML_PATH]: createMinerConfiguration,
};

export interface WorkerEnv extends ModelEnv {
  MINER_PUBLIC_URL?: string;
  MINER_REGISTRATION_ID?: string;
  REVIEW_RATE_LIMITER: { limit(options: { key: string }): Promise<{ success: boolean }> };
}

const headers = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
function json(body: unknown, status = 200, extra = {}) {
  return Response.json(body, { status, headers: { ...headers, ...extra } });
}
function failure(status: number, error: string, message: string, extra = {}) {
  return json({ status: 'unknown', error, message }, status, extra);
}

async function readBody(request: Request): Promise<string> {
  const reader = request.body?.getReader();
  if (!reader) throw new ReviewError('invalid_request', 'A JSON body is required.', 400);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new ReviewError('request_timeout', 'Request body exceeded its read deadline.', 408)), 5000);
  });
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    while (true) {
      const { done, value } = await Promise.race([reader.read(), deadline]);
      if (done) break;
      bytes += value.byteLength;
      if (bytes > 65536) throw new ReviewError('input_too_large', 'JSON body exceeds 65536 bytes.', 413);
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally {
    clearTimeout(timer);
    void reader.cancel().catch(() => {});
  }
}

// Both transports use the same reviewer. No Fastify server or wallet SDK is bundled into Workers.
export function createWorker(lookup: Lookup = withPackagist(createOsvLookup({ maxPages: 3, maxResponseBytes: 1_500_000, maxAdvisories: 300 })), options: { models?: ModelConfig | null } = {}) {
  // Secrets arrive with the first request, so the reviewer is built then and reused by the isolate.
  let review: Reviewer | undefined;
  const reviewerFor = (env: WorkerEnv) => review ??= createReviewer(lookup, { models: options.models !== undefined ? options.models : modelConfigFromEnv(env) });
  let inFlight = 0;
  return {
    async fetch(request: Request, env: WorkerEnv): Promise<Response> {
      const path = new URL(request.url).pathname;
      if (request.method === 'GET' && path === '/health') return json({ status: 'ok', service: 'salence', version: '0.7.7', code_review: env.SALENCE_MODEL_API_KEY ? 'rules_and_models' : 'rules_only', telegraph_registration: env.MINER_REGISTRATION_ID ? 'registered_onchain' : 'not_registered', telegraph_registration_id: env.MINER_REGISTRATION_ID ?? null, telegraph_activation: 'not_checked', upstream_readiness: 'not_checked' });
      const configure = Object.hasOwn(CONFIGURATIONS, path) ? CONFIGURATIONS[path] : undefined;
      if (request.method === 'GET' && configure) {
        if (!env.MINER_PUBLIC_URL) return failure(503, 'configuration_pending', 'Public origin has not been configured.');
        try {
          const config = configure(env.MINER_PUBLIC_URL);
          return new Response(config.yaml, { headers: { ...headers, 'content-type': 'application/yaml; charset=utf-8', 'x-yaml-sha256': config.sha256 } });
        } catch { return failure(503, 'configuration_invalid', 'Public origin configuration is invalid.'); }
      }
      if (path !== '/review') return failure(404, 'not_found', 'Endpoint not found.');
      if (request.method !== 'POST') return failure(405, 'method_not_allowed', 'Use POST with application/json.', { allow: 'POST' });
      try {
        // A shared key bounds all callers at each edge location, including callers spoofing IP headers.
        if (!env.REVIEW_RATE_LIMITER) return failure(503, 'rate_limiter_unavailable', 'Review rate limiter is not configured.');
        if (!(await env.REVIEW_RATE_LIMITER.limit({ key: 'security-review' })).success) {
          return failure(429, 'rate_limited', 'Too many requests. Retry later.', { 'retry-after': '60' });
        }
        if (request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json') return failure(415, 'invalid_content_type', 'Send application/json.');
        if (inFlight >= 4) return failure(503, 'capacity_exceeded', 'Review capacity is temporarily exhausted.', { 'retry-after': '2' });
        inFlight++;
        try {
          let body: unknown;
          const raw = await readBody(request);
          try { body = JSON.parse(raw); } catch { return failure(400, 'invalid_request', 'Body must be valid JSON.'); }
          if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length !== 1 || !('target' in body)
            || typeof body.target !== 'string' || body.target.length < 1 || body.target.length > 32768) {
            return failure(400, 'invalid_request', 'Send only a non-empty target string, maximum 32768 characters.');
          }
          return json(toWire(await reviewerFor(env)(body.target), new URL(request.url).searchParams.get('detail') === 'full' ? 'full' : 'compact'));
        } finally { inFlight--; }
      } catch (error) {
        if (error instanceof ReviewError) return failure(error.statusCode, error.code, error.message);
        return failure(503, 'review_unavailable', 'Review could not complete; no security verdict is available.');
      }
    },
  };
}

export default createWorker();
