import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { ReviewError } from '../errors.js';
import { createOsvLookup } from '../advisories/osv.js';
import { withPackagist } from '../advisories/packagist.js';
import type { Lookup } from '../advisories/osv.js';
import { createReviewer } from '../review/review.js';
import { toWire } from '../review/wire.js';
import type { ModelConfig } from '../models/chat.js';

export async function buildApp(options: { lookup?: Lookup; models?: ModelConfig | null; rateLimitMax?: number; maxConcurrent?: number } = {}) {
  const app = Fastify({
    logger: false,
    trustProxy: false,
    bodyLimit: 65536,
    requestTimeout: 12_000,
    connectionTimeout: 15_000,
    ajv: { customOptions: { coerceTypes: false, removeAdditional: false, useDefaults: false } },
  });
  const review = createReviewer(options.lookup ?? withPackagist(createOsvLookup()), { models: options.models ?? null });
  let inFlight = 0;
  await app.register(rateLimit, { global: false, max: options.rateLimitMax ?? 30, timeWindow: 60_000, cache: 5000 });

  app.addHook('onSend', async (_request, reply) => {
    reply.header('cache-control', 'no-store');
    reply.header('x-content-type-options', 'nosniff');
  });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof ReviewError) {
      return reply.code(error.statusCode).send({ status: 'unknown', error: error.code, message: error.message });
    }
    const known = error as { statusCode?: number; validation?: unknown };
    const status = known.statusCode;
    if (status && status >= 400 && status < 500) {
      if (status === 429) return reply.code(429).send({ status: 'unknown', error: 'rate_limited', message: 'Too many requests. Retry after the indicated delay.' });
      return reply.code(status).send({ status: 'unknown', error: status === 413 ? 'input_too_large' : 'invalid_request', message: 'Send application/json with only a non-empty target string (maximum 32768 characters).' });
    }
    return reply.code(500).send({ status: 'unknown', error: 'internal_error', message: 'Review could not complete. No security verdict is available.' });
  });

  app.get('/health', async () => ({
    status: 'ok',
    service: 'salence',
    version: '0.7.7',
    capability: 'pinned-npm-and-bounded-javascript-config-review',
    telegraph_registration: 'not_registered',
    upstream_readiness: 'not_checked',
  }));

  app.post<{ Body: { target: string }; Querystring: { detail?: string } }>('/review', {
    config: { rateLimit: {} },
    schema: { body: {
      type: 'object', required: ['target'], additionalProperties: false,
      properties: { target: { type: 'string', minLength: 1, maxLength: 32768 } },
    } },
  }, async (request, reply) => {
    if (inFlight >= (options.maxConcurrent ?? 4)) {
      reply.header('retry-after', '2');
      throw new ReviewError('capacity_exceeded', 'Review capacity is temporarily exhausted; no security verdict is available.', 503);
    }
    inFlight++;
    try { return toWire(await review(request.body.target), request.query.detail === 'full' ? 'full' : 'compact'); }
    finally { inFlight--; }
  });

  return app;
}
