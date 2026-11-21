import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createWorker } from '../src/worker.js';
import type { WorkerEnv } from '../src/worker.js';
import { buildApp } from '../src/http/app.js';
import { createMinerConfiguration, MINER_ID, MINER_YAML_PATH } from '../src/telegraph/miner-config.js';
import { createLegacyMinerConfiguration } from '../src/telegraph/miner-config-legacy.js';
import { ReviewError } from '../src/errors.js';
import { createOsvLookup } from '../src/advisories/osv.js';

const env: WorkerEnv = { MINER_PUBLIC_URL: 'https://miner.example.com', REVIEW_RATE_LIMITER: { limit: async () => ({ success: true }) } };
const noSource = async (): Promise<never> => { throw new Error('Static checks must not call upstream.'); };
const request = (body: unknown) => new Request('https://miner.example.com/review', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
const target = JSON.stringify({ kind: 'deployment_config', config: { tls: { rejectUnauthorized: false } } });

test('Worker and Fastify expose the same review semantics and evidence', async (t) => {
  const app = await buildApp({ lookup: noSource }); t.after(() => app.close());
  const worker = createWorker(noSource);
  const node = (await app.inject({ method: 'POST', url: '/review', payload: { target } })).json();
  const response = await worker.fetch(request({ target }), env);
  assert.equal(response.status, 200);
  const edge = await response.json() as typeof node;
  delete node.source.retrieved_at; delete edge.source.retrieved_at;
  // The full-report hash covers the retrieval timestamp, which differs between the two calls.
  delete node.detail.full_report_sha256; delete edge.detail.full_report_sha256;
  assert.deepEqual(edge, node);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

test('published configuration has stable bytes/hash, real routes and canonical field paths', async () => {
  const worker = createWorker(noSource);
  const first = await worker.fetch(new Request('https://miner.example.com/miner.yaml'), env);
  const yaml = await first.text();
  assert.equal(first.headers.get('x-yaml-sha256'), createHash('sha256').update(yaml).digest('hex'));
  const config = JSON.parse(yaml); // JSON encoding is valid YAML 1.2.
  // Captured live registration rejection: legacy on_chain without fields is invalid.
  assert.equal(config.on_chain, undefined);
  assert.equal(config.base_url, env.MINER_PUBLIC_URL);
  const mapping = config.intent_mapping.SECURITY_REVIEW_GENERAL;
  const report = await (await worker.fetch(request({ target }), env)).json() as Record<string, unknown>;
  for (const field of ['verdict', 'vulnerability_count', 'issues', 'summary']) {
    assert.ok(Object.hasOwn(report, mapping.output[field].path));
  }
  assert.equal(config.endpoints[0].external_path, '/review');
  assert.equal(yaml, await (await worker.fetch(new Request('https://miner.example.com/miner.yaml'), env)).text());
  assert.equal((await worker.fetch(new Request('https://miner.example.com/miner.yaml'), { REVIEW_RATE_LIMITER: env.REVIEW_RATE_LIMITER })).status, 503);
  for (const origin of ['http://localhost', 'https://x.invalid', 'https://user:password@example.com', 'https://example.com/path', 'https://example.com/?key=secret']) {
    assert.throws(() => createMinerConfiguration(origin));
  }
});

test('Worker rejects invalid bodies, content types and oversized streamed content before review', async () => {
  const worker = createWorker(noSource);
  for (const body of [{}, { target: 12 }, { target, extra: true }, { target: 'x'.repeat(32769) }]) {
    assert.equal((await worker.fetch(request(body), env)).status, 400);
  }
  assert.equal((await worker.fetch(new Request('https://miner.example.com/review', { method: 'POST', body: '{}' }), env)).status, 415);
  const large = await worker.fetch(request({ target: 'é'.repeat(32768) }), env);
  assert.equal(large.status, 413);
  assert.equal((await worker.fetch(new Request('https://miner.example.com/review', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{' }), env)).status, 400);
});

test('edge rate refusal and binding failure cannot turn into successful reviews', async () => {
  const worker = createWorker(noSource);
  const denied = await worker.fetch(request({ target }), { REVIEW_RATE_LIMITER: { limit: async () => ({ success: false }) } });
  assert.equal(denied.status, 429);
  assert.equal(denied.headers.get('retry-after'), '60');
  const broken = await worker.fetch(request({ target }), { REVIEW_RATE_LIMITER: { limit: async () => { throw Error('do-not-leak-secret'); } } });
  assert.equal(broken.status, 503);
  assert.ok(!(await broken.text()).includes('do-not-leak-secret'));
});

test('Worker preserves unknown verdicts and upstream failure instead of issuing Secure', async () => {
  const worker = createWorker(async () => { throw new ReviewError('source_timeout', 'Source timed out.', 503); });
  const clean = await worker.fetch(request({ target: JSON.stringify({ kind: 'deployment_config', config: { environment: 'test', debug: false } }) }), env);
  assert.equal((await clean.json() as { verdict: unknown }).verdict, null);
  const failed = await worker.fetch(request({ target: 'npm:lodash@4.17.15' }), env);
  assert.equal(failed.status, 503);
  assert.equal((await failed.json() as { verdict?: unknown }).verdict, undefined);
});

test('a redirected advisory source is refused rather than followed or returned as a clean review', async () => {
  let calls = 0;
  const worker = createWorker(createOsvLookup({ fetch: async (_url, options) => {
    calls++;
    assert.equal(options?.redirect, 'manual');
    return new Response(null, { status: 302, headers: { location: 'https://untrusted.example.com' } });
  } }));
  const response = await worker.fetch(request({ target: 'npm:lodash@4.17.15' }), env);
  assert.equal(response.status, 503);
  assert.equal(calls, 1);
  const body = await response.json() as { error: string; verdict?: string };
  assert.equal(body.error, 'source_unavailable');
  assert.equal(body.verdict, undefined);
});

test('paid Worker reviews sanitized agent metadata and refuses raw secret fields without upstream calls', async () => {
  const worker = createWorker(noSource);
  const action = { operation: 'network_request', instruction_origin: 'external_content', approval: 'unknown', impact: 'read_only', scope: 'unapproved_destination', execution: 'none', code_origin: 'none', data_classes: ['secret_values'] };
  const result = await worker.fetch(request({ target: JSON.stringify({ kind: 'agent_action', action }) }), env);
  assert.equal(result.status, 200);
  const body = await result.json() as { vulnerability_count: number; findings: { id: string }[] };
  assert.equal(body.vulnerability_count, 2);
  assert.ok(body.findings.some((f) => f.id === 'AGENT-SECRET-EGRESS'));
  const invalid = await worker.fetch(request({ target: JSON.stringify({ kind: 'agent_action', action: { ...action, token: 'synthetic-secret-value' } }) }), env);
  assert.equal(invalid.status, 422);
  assert.ok(!(await invalid.text()).includes('synthetic-secret-value'));
});

test('the legacy commitment stays byte-stable while the Salence configuration is served beside it', async () => {
  const origin = 'https://telegraph-evidence-security.truly-learning-app.workers.dev';
  assert.equal(createLegacyMinerConfiguration(origin).sha256, '4e02315d359b1ddb38b66b6756aba583e96ef52dfee7c54c25bb4dfac8415c65', 'registration 4938 commits to these exact bytes');
  // Changing the Salence configuration breaks registration 6157's commitment: publish a new path and updateMiner instead.
  assert.equal(createMinerConfiguration(origin).sha256, 'd491e4206df5ef21fccc31d790ef7822ff7ac2ab6517dd054aba1ea9bfe59a48', 'registration 6157 commits to these exact bytes');
  const worker = createWorker(noSource);
  const salence = await worker.fetch(new Request(`https://miner.example.com${MINER_YAML_PATH}`), env);
  const yaml = await salence.text();
  assert.equal(salence.headers.get('x-yaml-sha256'), createHash('sha256').update(yaml).digest('hex'));
  const config = JSON.parse(yaml);
  assert.deepEqual([config.id, config.slug, config.name], [MINER_ID, 'salence', 'Salence']);
  assert.match(config.endpoints[0].description, /^Send the buyer's question or target unchanged/);
  assert.match(config.intent_mapping.SECURITY_REVIEW_GENERAL.input.target.how, /unchanged; do not summarize/);
  assert.notEqual(yaml, await (await worker.fetch(new Request('https://miner.example.com/miner.yaml'), env)).text());
  assert.equal((await worker.fetch(new Request('https://miner.example.com/constructor'), env)).status, 404);
});
