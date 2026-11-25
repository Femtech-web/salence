import type { ModelConfig } from '../../models/chat.js';
import { ReviewError } from '../../errors.js';
import { severityRank } from '../contracts.js';
import type { Finding } from '../contracts.js';
import { checkSource } from '../source-analysis.js';
import { detectReviewerInjection } from './injection.js';
import { checkMisconfigurations, sameWeakness } from './misconfig.js';
import type { InjectionResult } from './injection.js';
import { MAX_LINES, reviewWithModels } from './model-review.js';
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
  // Code beyond the character or line budget was not reviewed.
  truncated: boolean;
}

// Three independent layers. Models can add findings but never remove deterministic ones.
// `inline` input is prose that contains code or describes a system; file-level rules do not apply to it.
export async function reviewCode(source: string, language: CodeLanguage, models: ModelConfig | null, options: { inline?: boolean; deadlineMs?: number } = {}): Promise<CodeReviewResult> {
  const deadlineMs = options.deadlineMs ?? DEFAULT_DEADLINE_MS;
  const code = source.slice(0, MAX_CODE_CHARS);
  const signal = AbortSignal.timeout(deadlineMs);

  let rules: CodeReviewResult['rules'] = 'not_applicable';
  let ruleFindings: Finding[] = [];
  if (!options.inline && (language === 'javascript' || language === 'typescript')) {
    try {
      ruleFindings = checkSource(code, language);
      rules = ruleFindings.length ? 'findings' : 'clean';
    } catch (error) {
      if (!(error instanceof ReviewError)) throw error;
      rules = 'unparsed';
    }
  }

  const settings = checkMisconfigurations(code);
  const [injection, model] = await Promise.all([detectReviewerInjection(code, models, signal), reviewWithModels(code, language, models, signal)]);
  const { findings: injectionFindings, ...injectionStats } = injection;
  // A model claim restating a rule finding (same weakness, same line) is not a second issue.
  const modelFindings = model.findings.filter((m) => !settings.some((s) => sameWeakness(s.aliases[0]!, m.aliases[0]!) && Math.abs(Number(s.evidence[0]!.line) - Number(m.evidence[0]!.line)) <= 2));
  return { findings: [...injectionFindings, ...ruleFindings, ...[...settings, ...modelFindings].sort((a, b) => severityRank[b.severity] - severityRank[a.severity])], rules, model: model.stats, injection: injectionStats,
    truncated: source.length > MAX_CODE_CHARS || code.split('\n').length > MAX_LINES };
}
