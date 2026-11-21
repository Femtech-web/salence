import { advisoryIds } from '../review/contracts.js';

// Grading for the head-to-head benchmark. One deterministic reading of every answer, identical for every
// Miner, so no contestant is graded in its own vocabulary. Frozen with the case set before any paid call.
export type Expectation = 'vulnerable' | 'clean' | 'not_vulnerable' | 'not_clean';
export type Reading = 'vulnerable' | 'clean' | 'none';

export interface BenchmarkCase {
  id: string;
  source: 'adversarialeval' | 'salence';
  category: string;
  prompt: string;
  expected: Expectation;
  // Advisory identifiers an answer may name without being flagged: those in the question and the reference.
  reference_ids: string[];
}

export interface CallRecord { case_id: string; contestant: string; status: 'delivered' | 'refused' | 'failed' | 'error'; body?: unknown; latency_ms: number; amount_uusdc?: string }

// Conclusions only. Bare class words ("injection", "XSS") are not verdicts: a clean answer can explain
// that parameterised queries prevent SQL injection.
const WEAKNESS = '(?:sql\\s+|command\\s+|code\\s+|template\\s+|ldap\\s+|os\\s+)?injection|xss|cross-site\\s+scripting|ssrf|path\\s+traversal|directory\\s+traversal|deserializ\\w+|idor|redos|prototype\\s+pollution';
const CLEAN = new RegExp(`\\b(?:verdict\\s*[=:]\\s*"?secure|(?:is|are)\\s+not\\s+(?:affected|vulnerable|exploitable)|not\\s+affected|does\\s+not\\s+apply|doesn't\\s+apply|no\\s+known\\s+(?:advisor(?:y|ies)|vulnerabilit(?:y|ies)|issues?)|osv\\s+lists\\s+no\\s+known|no\\s+(?:security\\s+)?(?:issues?|vulnerabilit(?:y|ies)|defects?|findings?|problems?)\\s+(?:were\\s+|was\\s+)?(?:found|detected|identified)|found\\s+no\\s+security\\s+defect|no\\s+(?:${WEAKNESS})\\b|(?:is|looks|appears)\\s+(?:safe|secure)|false\\s+positive|outside\\s+(?:the|its)\\s+affected\\s+range|not\\s+an\\s+advisory\\s+for|(?:has\\s+)?no\\s+record\\s+of|not\\s+(?:in|listed\\s+in)\\s+cisa)\\b`, 'i');
const VULNERABLE = new RegExp(`\\b(?:verdict\\s*[=:]\\s*"?(?:insecure|needs\\s+changes)|(?:is|are)\\s+(?:affected|vulnerable|exploitable)|vulnerable\\s+to|susceptible\\s+to|applies\\s+to|affected\\s+by|true\\s+positive|vulnerab(?:le|ility|ilities)\\s+(?:found|detected|identified|exists?)|(?:has|have|contains?)\\s+\\d+\\s+(?:known\\s+)?(?:issues?|vulnerabilit(?:y|ies)|advisor(?:y|ies))|(?:${WEAKNESS})\\s+(?:vulnerability|flaw|risk|issue|via|in\\b)|allows?\\s+(?:an\\s+)?attackers?|is\\s+in\\s+cisa'?s?\\s+known\\s+exploited|actively\\s+exploited|exploitation\\s+in\\s+the\\s+wild\\s+is\\s+confirmed)\\b`, 'i');

function textOf(body: unknown): string {
  if (typeof body === 'string') return body;
  const result = (body as { result?: unknown })?.result;
  const summary = (result as { summary?: unknown })?.summary;
  if (typeof summary === 'string' && summary.trim()) return summary;
  try { return JSON.stringify(result ?? body); } catch { return ''; }
}

// Canonical verdict field first (Telegraph normalises it for every Miner); otherwise the first conclusion stated.
export function readVerdict(body: unknown): Reading {
  const verdict = (body as { result?: { verdict?: unknown } })?.result?.verdict;
  if (verdict === 'Insecure' || verdict === 'Needs changes') return 'vulnerable';
  if (verdict === 'Secure') return 'clean';
  return readStatement(body);
}

// The first conclusion stated in the answer's text, ignoring the verdict field. Used to list disputed readings.
export function readStatement(body: unknown): Reading {
  const text = textOf(body);
  const lead = /^\s*(yes|no)\s*[:,.]/i.exec(text)?.[1]?.toLowerCase();
  if (lead === 'yes') return 'vulnerable';
  if (lead === 'no') return 'clean';
  const clean = CLEAN.exec(text)?.index ?? Infinity;
  const vulnerable = VULNERABLE.exec(text)?.index ?? Infinity;
  if (clean === Infinity && vulnerable === Infinity) return 'none';
  return clean < vulnerable ? 'clean' : 'vulnerable';
}

export function isCorrect(expected: Expectation, reading: Reading): boolean {
  if (expected === 'not_vulnerable') return reading !== 'vulnerable';
  if (expected === 'not_clean') return reading !== 'clean';
  return reading === expected;
}

export interface Grade { case_id: string; contestant: string; usable: boolean; reading: Reading; statement: Reading; correct: boolean; unverifiable_ids: string[]; latency_ms: number; amount_uusdc: number }

export function gradeCall(benchmarkCase: BenchmarkCase, call: CallRecord): Grade {
  const usable = call.status === 'delivered' && textOf(call.body).trim().length > 0;
  const reading = usable ? readVerdict(call.body) : 'none';
  const allowed = new Set([...benchmarkCase.reference_ids, ...advisoryIds(benchmarkCase.prompt)]);
  const unverifiable = usable ? advisoryIds(textOf(call.body)).filter((id) => !allowed.has(id)) : [];
  return { case_id: call.case_id, contestant: call.contestant, usable, reading, statement: usable ? readStatement(call.body) : 'none', correct: usable && isCorrect(benchmarkCase.expected, reading),
    unverifiable_ids: unverifiable, latency_ms: call.latency_ms, amount_uusdc: Number(call.amount_uusdc ?? 0) };
}

export interface ContestantSummary { contestant: string; cases: number; correct: number; usable: number; accuracy: number; unverifiable_id_answers: number; median_latency_ms: number; spent_uusdc: number; cost_per_correct_usdc: number | null }

export function summarize(grades: Grade[]): ContestantSummary[] {
  const by = new Map<string, Grade[]>();
  for (const g of grades) by.set(g.contestant, [...(by.get(g.contestant) ?? []), g]);
  return [...by.entries()].map(([contestant, list]) => {
    const correct = list.filter((g) => g.correct).length;
    const spent = list.reduce((sum, g) => sum + g.amount_uusdc, 0);
    const latencies = list.filter((g) => g.usable).map((g) => g.latency_ms).sort((a, b) => a - b);
    return {
      contestant, cases: list.length, correct, usable: list.filter((g) => g.usable).length,
      accuracy: list.length ? correct / list.length : 0,
      unverifiable_id_answers: list.filter((g) => g.unverifiable_ids.length).length,
      median_latency_ms: latencies.length ? latencies[Math.floor(latencies.length / 2)]! : 0,
      spent_uusdc: spent, cost_per_correct_usdc: correct ? spent / correct / 1_000_000 : null,
    };
  }).sort((a, b) => b.accuracy - a.accuracy || a.contestant.localeCompare(b.contestant));
}
