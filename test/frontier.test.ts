import { test } from 'node:test';
import assert from 'node:assert/strict';
import { askFrontier, frontierConfigFromEnv, GEMINI_OPENAI_BASE_URL, INTENT_CONTRACT } from '../src/benchmark/frontier.js';
import { readVerdict } from '../src/benchmark/grade.js';

const config = { baseUrl: 'https://models.example/v1/', model: 'frontier-x', apiKey: 'secret', usdPerMillionInput: 2, usdPerMillionOutput: 10 };
const reply = (content: string, status = 200) => async (url: string | URL | Request, init?: RequestInit) => {
  sent.push({ url: String(url), body: JSON.parse(String(init?.body)), auth: new Headers(init?.headers).get('authorization') });
  return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 1000, completion_tokens: 150, total_tokens: 1200 } }), { status });
};
let sent: { url: string; body: { model: string; messages: { role: string; content: string }[]; response_format: unknown }; auth: string | null }[] = [];

test('the frontier model gets the question and the Intent contract, and is graded like a Miner', async () => {
  sent = [];
  const answer = await askFrontier(config, 'Is lodash 4.17.15 vulnerable?', AbortSignal.timeout(1000),
    reply('{"verdict":"Insecure","vulnerability_count":2,"issues":["CVE-2020-8203"],"summary":"Yes, prototype pollution."}') as typeof fetch);
  assert.equal(sent[0]!.url, 'https://models.example/v1/chat/completions');
  assert.equal(sent[0]!.auth, 'Bearer secret');
  assert.deepEqual(sent[0]!.body.messages, [{ role: 'system', content: INTENT_CONTRACT }, { role: 'user', content: 'Is lodash 4.17.15 vulnerable?' }]);
  assert.equal(answer.body.result_shape, 'intent');
  assert.equal(readVerdict(answer.body), 'vulnerable');
  assert.equal(answer.cost_usd, (1000 * 2 + 200 * 10) / 1_000_000);
});

test('an answer that is not JSON is kept as text, and failures never echo the provider body', async () => {
  const { usdPerMillionInput: _in, usdPerMillionOutput: _out, ...unpriced } = config;
  const prose = await askFrontier(unpriced, 'q', AbortSignal.timeout(1000), reply('No: GHSA-2222-3333-4444 does not apply.') as typeof fetch);
  assert.deepEqual([prose.body.result_shape, readVerdict(prose.body), prose.cost_usd], ['raw', 'clean', null]);
  await assert.rejects(askFrontier(config, 'q', AbortSignal.timeout(1000), reply('{"error":"key secret rejected"}', 401) as typeof fetch),
    (e: Error) => e.message === 'frontier_http_401');
  let calls = 0;
  const busyThenOk = (async (url: string | URL | Request, init?: RequestInit) => (++calls < 3 ? new Response('{}', { status: 503 }) : reply('{"verdict":"Secure","summary":"ok"}')(url, init))) as typeof fetch;
  const recovered = await askFrontier(config, 'q', AbortSignal.timeout(1000), busyThenOk, [1, 1, 1]);
  assert.deepEqual([calls, recovered.body.result.verdict], [3, 'Secure'], 'an overloaded provider is retried, not scored');
});

test('configuration needs a key and a model; Gemini is the default endpoint', () => {
  assert.equal(frontierConfigFromEnv({ FRONTIER_API_KEY: 'k' }), null);
  assert.deepEqual(frontierConfigFromEnv({ FRONTIER_API_KEY: 'k', FRONTIER_MODEL: 'm', FRONTIER_USD_PER_MTOK_IN: '1.25', FRONTIER_USD_PER_MTOK_OUT: 'x' }),
    { apiKey: 'k', model: 'm', baseUrl: GEMINI_OPENAI_BASE_URL, usdPerMillionInput: 1.25 });
});
