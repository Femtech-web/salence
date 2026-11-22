// Provider-agnostic chat access. Any OpenAI-compatible endpoint works; Groq is only the default.
export interface ChatRequest { model: string; system?: string; user: string; json: boolean; maxTokens: number; signal: AbortSignal }
export type ChatModel = (request: ChatRequest) => Promise<string>;

export interface ModelConfig {
  chat: ChatModel;
  reviewer: string;
  skeptic: string;
  // Takes the skeptic's role when the skeptic is rate-limited; must also differ in family from the reviewer.
  skepticFallback?: string | null;
  guard: string | null;
  // Small model that only points at package names in free text; absent means no extraction.
  reader?: string | null;
}

export interface ModelEnv {
  SALENCE_MODEL_API_KEY?: string;
  SALENCE_MODEL_BASE_URL?: string;
  SALENCE_REVIEWER_MODEL?: string;
  SALENCE_SKEPTIC_MODEL?: string;
  SALENCE_SKEPTIC_FALLBACK_MODEL?: string;
  SALENCE_GUARD_MODEL?: string;
  SALENCE_READER_MODEL?: string;
}

// The skeptic comes from a different model family so the two reviews fail independently.
export const DEFAULT_MODELS = {
  baseUrl: 'https://api.groq.com/openai/v1',
  reviewer: 'openai/gpt-oss-120b',
  skeptic: 'qwen/qwen3.8-27b',
  skepticFallback: 'llama-3.3-70b-versatile',
  guard: 'meta-llama/llama-prompt-guard-2-86m',
  reader: 'openai/gpt-oss-20b',
} as const;

const MAX_RESPONSE_CHARS = 200_000;
const MAX_RETRY_WAIT_MS = 4000;

export type ModelFailure = 'rate_limited' | 'http_error' | 'invalid_response' | 'timeout' | 'unreachable';

export class ModelError extends Error {
  constructor(readonly reason: ModelFailure, readonly status: number | null = null) {
    super(reason === 'http_error' ? `model_http_${status}` : `model_${reason}`);
  }
}

export function modelFailureReason(error: unknown): ModelFailure {
  if (error instanceof ModelError) return error.reason;
  if (error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError')) return 'timeout';
  if (error instanceof SyntaxError || (error instanceof Error && error.name === 'ZodError')) return 'invalid_response';
  return 'unreachable';
}

function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener('abort', () => { clearTimeout(timer); reject(signal.reason); }, { once: true });
  });
}

export function createOpenAiCompatibleChat(options: { apiKey: string; baseUrl?: string; fetch?: typeof fetch }): ChatModel {
  const transport = options.fetch ?? fetch;
  const url = `${(options.baseUrl ?? DEFAULT_MODELS.baseUrl).replace(/\/$/, '')}/chat/completions`;
  return async ({ model, system, user, json, maxTokens, signal }) => {
    const body: Record<string, unknown> = {
      model, temperature: 0, max_tokens: maxTokens,
      messages: [...(system ? [{ role: 'system', content: system }] : []), { role: 'user', content: user }],
    };
    if (json) body.response_format = { type: 'json_object' };
    // Keep hidden reasoning out of the returned content for reasoning model families.
    if (model.startsWith('openai/gpt-oss')) Object.assign(body, { reasoning_effort: 'low', include_reasoning: false });
    if (model.startsWith('qwen/')) body.reasoning_format = 'hidden';
    const request = { method: 'POST', signal, redirect: 'manual' as const, body: JSON.stringify(body),
      headers: { authorization: `Bearer ${options.apiKey}`, 'content-type': 'application/json' } };

    let response = await transport(url, request);
    // One retry, and only when the provider asks for a short wait that fits inside the caller's deadline.
    if (response.status === 429) {
      const wait = Number(response.headers.get('retry-after')) * 1000;
      await response.body?.cancel();
      if (!(wait > 0 && wait <= MAX_RETRY_WAIT_MS)) throw new ModelError('rate_limited', 429);
      await pause(wait, signal);
      response = await transport(url, request);
      if (response.status === 429) { await response.body?.cancel(); throw new ModelError('rate_limited', 429); }
    }
    const text = await response.text();
    if (!response.ok) throw new ModelError('http_error', response.status);
    if (text.length > MAX_RESPONSE_CHARS) throw new ModelError('invalid_response');
    let content: unknown;
    try { content = (JSON.parse(text) as { choices?: { message?: { content?: unknown } }[] }).choices?.[0]?.message?.content; }
    catch { throw new ModelError('invalid_response'); }
    if (typeof content !== 'string') throw new ModelError('invalid_response');
    return content;
  };
}

// No key means the deterministic layers run alone. SALENCE_GUARD_MODEL=none disables the classifier, and
// SALENCE_SKEPTIC_FALLBACK_MODEL=none disables the fallback.
export function modelConfigFromEnv(env: ModelEnv, fetchImpl?: typeof fetch): ModelConfig | null {
  const apiKey = env.SALENCE_MODEL_API_KEY?.trim();
  if (!apiKey) return null;
  const guard = env.SALENCE_GUARD_MODEL?.trim() || DEFAULT_MODELS.guard;
  const fallback = env.SALENCE_SKEPTIC_FALLBACK_MODEL?.trim() || DEFAULT_MODELS.skepticFallback;
  const baseUrl = env.SALENCE_MODEL_BASE_URL?.trim();
  return {
    chat: createOpenAiCompatibleChat({ apiKey, ...(baseUrl ? { baseUrl } : {}), ...(fetchImpl ? { fetch: fetchImpl } : {}) }),
    reviewer: env.SALENCE_REVIEWER_MODEL?.trim() || DEFAULT_MODELS.reviewer,
    skeptic: env.SALENCE_SKEPTIC_MODEL?.trim() || DEFAULT_MODELS.skeptic,
    skepticFallback: fallback === 'none' ? null : fallback,
    guard: guard === 'none' ? null : guard,
    reader: env.SALENCE_READER_MODEL?.trim() || DEFAULT_MODELS.reader,
  };
}
