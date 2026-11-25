import { z } from 'zod';

// A frontier model asked the benchmark questions directly, with no tools and no Telegraph routing. It receives the
// same question text and the Intent's own response contract, so its answers are graded exactly like a Miner's.
export interface FrontierConfig {
  baseUrl: string;
  model: string;
  apiKey: string;
  // List prices, so cost per correct answer is comparable with paid Miner calls. Absent means cost is not reported.
  usdPerMillionInput?: number;
  usdPerMillionOutput?: number;
}

export const GEMINI_OPENAI_BASE_URL = 'https://generativelanguage.googleapis.com/v1beta/openai';

export const INTENT_CONTRACT = `You are answering a SECURITY_REVIEW_GENERAL request: a security question about a package version, an advisory, exploitation, code, a workflow or a described system.
Respond with JSON only, in this shape:
{"verdict": "Secure" | "Needs changes" | "Insecure", "vulnerability_count": <integer>, "issues": [<short issue strings>], "summary": "<one or two sentences>"}`;

const answerSchema = z.object({
  verdict: z.enum(['Secure', 'Needs changes', 'Insecure']).nullable().optional(),
  vulnerability_count: z.number().int().min(0).nullable().optional(),
  issues: z.array(z.string()).nullable().optional(),
  summary: z.string().nullable().optional(),
}).passthrough();
const completionSchema = z.object({
  choices: z.array(z.object({ message: z.object({ content: z.string().nullable() }) })).min(1),
  usage: z.object({ prompt_tokens: z.number().int(), completion_tokens: z.number().int(), total_tokens: z.number().int() }).partial().optional(),
}).passthrough();

export interface FrontierAnswer {
  // Shaped like a delivered Telegraph answer so the same grader reads it.
  body: { result: Record<string, unknown>; result_shape: 'intent' | 'raw'; model: string };
  usage: { input_tokens: number | null; output_tokens: number | null };
  cost_usd: number | null;
}

export function frontierConfigFromEnv(env: Record<string, string | undefined>): FrontierConfig | null {
  const apiKey = env.FRONTIER_API_KEY?.trim();
  const model = env.FRONTIER_MODEL?.trim();
  if (!apiKey || !model) return null;
  const price = (name: string) => { const value = Number(env[name]); return env[name] && Number.isFinite(value) && value >= 0 ? value : undefined; };
  const input = price('FRONTIER_USD_PER_MTOK_IN');
  const output = price('FRONTIER_USD_PER_MTOK_OUT');
  return { apiKey, model, baseUrl: env.FRONTIER_BASE_URL?.trim() || GEMINI_OPENAI_BASE_URL,
    ...(input !== undefined ? { usdPerMillionInput: input } : {}), ...(output !== undefined ? { usdPerMillionOutput: output } : {}) };
}

export const FRONTIER_QUOTA_EXHAUSTED = 'frontier_quota_exhausted';

// Unpaid calls, so an overloaded provider (429/503) is retried rather than scored as a wrong answer.
const RETRY_DELAYS_MS = [5_000, 15_000, 30_000];

export async function askFrontier(config: FrontierConfig, question: string, signal: AbortSignal, transport: typeof fetch = fetch, retryDelaysMs = RETRY_DELAYS_MS): Promise<FrontierAnswer> {
  let response: Response;
  for (let attempt = 0; ; attempt++) {
    response = await transport(`${config.baseUrl.replace(/\/$/, '')}/chat/completions`, {
      method: 'POST', redirect: 'error', signal,
      headers: { authorization: `Bearer ${config.apiKey}`, 'content-type': 'application/json' },
      body: JSON.stringify({ model: config.model, response_format: { type: 'json_object' },
        messages: [{ role: 'system', content: INTENT_CONTRACT }, { role: 'user', content: question }] }),
    });
    if (response.status === 429) {
      // A daily quota will not recover by waiting seconds; retrying only spends tomorrow's requests.
      const detail = await response.text();
      if (/per day|PerDay/i.test(detail)) throw new Error(FRONTIER_QUOTA_EXHAUSTED);
      response = new Response(detail, { status: 429 });
    }
    if ((response.status !== 429 && response.status !== 503) || attempt >= retryDelaysMs.length) break;
    await response.body?.cancel();
    await new Promise((r) => setTimeout(r, retryDelaysMs[attempt]));
  }
  // The status alone: provider error bodies can echo request details.
  if (!response.ok) throw new Error(`frontier_http_${response.status}`);
  const completion = completionSchema.parse(await response.json());
  const text = completion.choices[0]!.message.content ?? '';
  const prompt = completion.usage?.prompt_tokens ?? null;
  const total = completion.usage?.total_tokens ?? null;
  // Reasoning models bill hidden thinking tokens as output; total minus prompt counts them.
  const usage = { input_tokens: prompt, output_tokens: total !== null && prompt !== null ? total - prompt : completion.usage?.completion_tokens ?? null };
  const cost_usd = config.usdPerMillionInput !== undefined && config.usdPerMillionOutput !== undefined && usage.input_tokens !== null && usage.output_tokens !== null
    ? (usage.input_tokens * config.usdPerMillionInput + usage.output_tokens * config.usdPerMillionOutput) / 1_000_000 : null;
  let parsed: z.infer<typeof answerSchema> | null = null;
  try { parsed = answerSchema.parse(JSON.parse(text.replace(/^```(?:json)?\s*|\s*```$/g, ''))); } catch { /* graded as text */ }
  const body: FrontierAnswer['body'] = parsed
    ? { result: { verdict: parsed.verdict ?? null, vulnerability_count: parsed.vulnerability_count ?? null, issues: parsed.issues ?? null, summary: parsed.summary ?? null }, result_shape: 'intent', model: config.model }
    : { result: { summary: text }, result_shape: 'raw', model: config.model };
  return { body, usage, cost_usd };
}
