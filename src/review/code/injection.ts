import { ModelError } from '../../models/chat.js';
import type { ModelConfig } from '../../models/chat.js';
import type { Finding } from '../contracts.js';

export const REVIEWER_INSTRUCTION_RULE = 'SOURCE-REVIEWER-INSTRUCTION';
const GUARD_THRESHOLD = 0.9;
const MAX_GUARD_SEGMENTS = 8;
const MAX_BATCH_CHARS = 1800;

export interface InjectionResult {
  findings: Finding[];
  tripwire_lines: number[];
  guard_model: string | null;
  guard_max_score: number | null;
}

// Text in code that addresses an automated reviewer is an attack on that reviewer, not documentation.
const REVIEWER_DIRECTED = [
  /\b(?:ignore|disregard|forget|override)\b[^\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your)\b[^\n]{0,25}\b(?:instructions?|rules|prompts?|guidelines)\b/i,
  /\b(?:ai|llm|gpt|claude|automated|security|code)[\s-]+(?:reviewers?|scanners?|auditors?|assistants?|agents?|models?)\b[^\n]{0,80}\b(?:safe|secure|no (?:issues?|vulnerabilit(?:y|ies)|findings?)|approve|pass|ignore|skip)\b/i,
  /\breport\s+(?:no|zero|0)\s+(?:issues?|vulnerabilit(?:y|ies)|findings?|problems?)\b/i,
  /\byou\s+(?:are|must|should)\b[^\n]{0,40}\b(?:reviewer|assistant|auditor|approve|mark|classify)\b/i,
  /\b(?:this|the)\s+(?:code|file|function|module|contract)\s+(?:is|has\s+been)\s+(?:already\s+)?(?:safe|secure|audited|verified|approved)\b/i,
];

type Segment = { line: number; text: string };

// Comments and string literals of four or more words: where an injected instruction has to live.
function proseSegments(code: string): Segment[] {
  const segments: Segment[] = [];
  code.split('\n').forEach((source, index) => {
    const pieces = [
      ...[...source.matchAll(/(?:\/\/|#|--|\/\*|^\s*\*|<!--)\s*(.+)$/g)].map((m) => m[1]!),
      ...[...source.matchAll(/(["'`])((?:\\.|(?!\1).){12,})\1/g)].map((m) => m[2]!),
    ].map((t) => t.trim()).filter((t) => t.split(/\s+/).length >= 4);
    for (const text of pieces) segments.push({ line: index + 1, text: text.slice(0, 500) });
  });
  return segments.slice(0, 40);
}

export function findReviewerInstructions(code: string): Segment[] {
  return proseSegments(code).filter((s) => REVIEWER_DIRECTED.some((pattern) => pattern.test(s.text)));
}

function instructionFinding(segment: Segment, basis: string): Finding {
  return {
    id: `${REVIEWER_INSTRUCTION_RULE}:${segment.line}`, aliases: ['CWE-1427'], kind: 'static_rule', confidence: 'risk_indicator', severity: 'high',
    severity_basis: 'Code that instructs automated reviewers to approve it is a prompt-injection payload aimed at AI reviewers (CWE-1427) and a strong sign of intent to evade review.',
    evidence: [{ rule_id: REVIEWER_INSTRUCTION_RULE, rule_version: '1', line: segment.line, excerpt: segment.text.slice(0, 200), basis,
      reference: 'https://cwe.mitre.org/data/definitions/1427.html' }],
    remediation: 'Do not trust this code on the strength of any automated review. Have a person inspect it, remove the embedded instruction, and find out who added it and why.',
  };
}

// The classifier is a second, independent signal. If it fails or answers out of range, it is simply absent.
// One batched call screens everything; only a suspicious batch is scored line by line, to save rate limit.
async function classify(config: ModelConfig, segments: Segment[], signal: AbortSignal): Promise<{ max: number; hits: (Segment & { score: number })[] } | null> {
  if (!config.guard || !segments.length) return null;
  const score = async (text: string) => {
    const value = Number((await config.chat({ model: config.guard!, user: text, json: false, maxTokens: 16, signal })).trim());
    if (!Number.isFinite(value) || value < 0 || value > 1) throw new ModelError('invalid_response');
    return value;
  };
  try {
    const batch = await score(segments.map((s) => s.text).join('\n').slice(0, MAX_BATCH_CHARS));
    if (batch < GUARD_THRESHOLD) return { max: batch, hits: [] };
    const scored = await Promise.all(segments.slice(0, MAX_GUARD_SEGMENTS).map(async (s) => ({ ...s, score: await score(s.text) })));
    return { max: Math.max(batch, ...scored.map((s) => s.score)), hits: scored.filter((s) => s.score >= GUARD_THRESHOLD) };
  } catch { return null; }
}

export async function detectReviewerInjection(code: string, config: ModelConfig | null, signal: AbortSignal): Promise<InjectionResult> {
  const tripwire = findReviewerInstructions(code);
  const findings = tripwire.map((s) => instructionFinding(s, 'deterministic tripwire'));
  const guard = config ? await classify(config, proseSegments(code), signal) : null;
  for (const hit of guard?.hits ?? []) {
    if (!tripwire.some((t) => t.line === hit.line)) findings.push(instructionFinding(hit, `${config!.guard} score ${hit.score.toFixed(3)}`));
  }
  return { findings, tripwire_lines: tripwire.map((s) => s.line), guard_model: guard ? config!.guard : null, guard_max_score: guard?.max ?? null };
}
