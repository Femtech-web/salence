import type { ModelConfig } from '../../models/chat.js';
import { ReviewError } from '../../errors.js';
import type { Finding } from '../contracts.js';
import { checkSource } from '../source-analysis.js';
import { detectReviewerInjection } from './injection.js';
import type { InjectionResult } from './injection.js';
import { reviewWithModels } from './model-review.js';
import type { ModelReviewStats } from './model-review.js';
import type { CodeLanguage } from './language.js';

const MAX_CODE_CHARS = 20000;
const DEFAULT_DEADLINE_MS = 14000;

export interface CodeReviewResult {
  // Ordered for reading: reviewer-directed instructions, deterministic rules, then model findings.
  findings: Finding[];
  rules: 'findings' | 'clean' | 'unparsed' | 'not_applicable';
  model: ModelReviewStats;
  injection: Omit<InjectionResult, 'findings'>;
}

// Three independent layers. Models can add findings but never remove deterministic ones.
export async function reviewCode(source: string, language: CodeLanguage, models: ModelConfig | null, deadlineMs = DEFAULT_DEADLINE_MS): Promise<CodeReviewResult> {
  const code = source.slice(0, MAX_CODE_CHARS);
  const signal = AbortSignal.timeout(deadlineMs);

  let rules: CodeReviewResult['rules'] = 'not_applicable';
  let ruleFindings: Finding[] = [];
  if (language === 'javascript' || language === 'typescript') {
    try {
      ruleFindings = checkSource(code, language);
      rules = ruleFindings.length ? 'findings' : 'clean';
    } catch (error) {
      if (!(error instanceof ReviewError)) throw error;
      rules = 'unparsed';
    }
  }

  const [injection, model] = await Promise.all([detectReviewerInjection(code, models, signal), reviewWithModels(code, language, models, signal)]);
  const { findings: injectionFindings, ...injectionStats } = injection;
  return { findings: [...injectionFindings, ...ruleFindings, ...model.findings], rules, model: model.stats, injection: injectionStats };
}
