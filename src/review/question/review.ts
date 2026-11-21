import { summarize, mergeFindings } from '../advisory-report.js';
import { reviewReportSchema } from '../contracts.js';
import type { Finding, ReviewReport } from '../contracts.js';
import type { PackageTarget } from '../packages.js';
import { checkWorkflow } from '../workflow-analysis.js';
import { reviewCode } from '../code/review.js';
import type { CodeReviewResult } from '../code/review.js';
import type { ModelConfig } from '../../models/chat.js';
import { OSV_QUERY_URL } from '../../advisories/osv.js';
import type { Lookup, SourcePage } from '../../advisories/osv.js';
import { KEV_URL, EPSS_URL } from '../../advisories/exploitation.js';
import type { ExploitationLookup, ExploitationResult } from '../../advisories/exploitation.js';
import { ReviewError } from '../../errors.js';
import type { QuestionTarget, EcosystemBasis } from './parse.js';
import { findUpgrade } from './upgrade.js';
import type { Upgrade } from './upgrade.js';
import { assertGrounded, assumedEcosystemSentence, codeSentence, cveSentence, NOTHING_REVIEWED, packageSentence, workflowSentence } from './answer.js';

const SOURCE_DEADLINE_MS = 12000;
const UPGRADE_LOOKUP_BUDGET = 6;

type PackageResult = { target: PackageTarget; basis: EcosystemBasis; findings: Finding[]; upgrade: Upgrade };
type Evidence = { pages: SourcePage[]; queries: Record<string, unknown>[] };

async function reviewPackages(question: QuestionTarget, lookup: Lookup, signal: AbortSignal, evidence: Evidence): Promise<PackageResult[]> {
  const results: PackageResult[] = [];
  const budget = { lookups: UPGRADE_LOOKUP_BUDGET };
  for (const { target, basis } of question.packages) {
    if (signal.aborted) throw new ReviewError('source_timeout', 'Question review exceeded its total source deadline; no complete answer is available.', 503);
    const report = summarize(target, await lookup(target, signal));
    evidence.pages.push(...report.source.pages);
    evidence.queries.push({ package: target, retrieved_at: report.source.retrieved_at });
    results.push({ target, basis, findings: report.findings, upgrade: await findUpgrade(target, report.findings, lookup, signal, budget) });
  }
  return results;
}

async function reviewCves(question: QuestionTarget, exploitation: ExploitationLookup, signal: AbortSignal, evidence: Evidence): Promise<{ context: ExploitationResult | null; findings: Finding[] }> {
  if (!question.cves.length) return { context: null, findings: [] };
  const context = await exploitation(question.cves, signal);
  evidence.pages.push(...context.pages);
  evidence.queries.push({ cves: question.cves, kev_url: KEV_URL, epss_url: EPSS_URL });
  const findings: Finding[] = context.records.filter((r) => r.kev.listed).map((record) => ({
    id: record.cve, aliases: [record.cve], kind: 'advisory', confidence: 'source_reported', severity: 'unknown',
    severity_basis: 'KEV records exploitation but does not assign a project-specific severity. EPSS is a prediction, not severity or proof of compromise.',
    evidence: [{ cve: record.cve, source_url: KEV_URL, catalog_version: record.kev.catalog_version, released_at: record.kev.released_at, retrieved_at: record.kev.retrieved_at, date_added: record.kev.date_added, required_action: record.kev.required_action }],
    remediation: 'Confirm the affected product and version, then apply the vendor guidance linked by CISA.',
  }));
  return { context, findings };
}

function reviewWorkflow(question: QuestionTarget, notes: string[]): Finding[] | null {
  if (!question.workflow) return null;
  try { return checkWorkflow(question.workflow); }
  catch (error) {
    if (!(error instanceof ReviewError)) throw error;
    notes.push('The workflow YAML is outside the supported GitHub Actions profile, so no workflow finding or clearance is given.');
    return null;
  }
}

function coverage(packages: PackageResult[], context: ExploitationResult | null, code: CodeReviewResult | null, workflow: Finding[] | null) {
  const modelReviewed = code?.model.status === 'reviewed';
  return {
    checked: [
      ...(packages.length ? [`OSV known advisories for ${packages.length} exact package version(s), with each recommended upgrade re-checked against OSV`] : []),
      ...(context ? ['CISA KEV listing and FIRST EPSS prediction for each named CVE'] : []),
      ...(code && code.rules !== 'not_applicable' && code.rules !== 'unparsed' ? ['Bounded single-file JavaScript/TypeScript eval/Function and shell-execution sink rules'] : []),
      ...(code ? ['Deterministic tripwire for instructions aimed at automated reviewers'] : []),
      ...(modelReviewed ? [`Model code review by ${code!.model.reviewer}; every claim must quote its line, and ${code!.model.skeptic} independently confirms or rejects it`] : []),
      ...(code?.injection.guard_model ? [`Prompt-injection classifier ${code.injection.guard_model} on comments and strings`] : []),
      ...(workflow ? ['Bounded GitHub Actions workflow rules'] : []),
    ],
    not_checked: [
      ...(modelReviewed ? ['runtime behaviour, other files and how the code is called'] : ['code in languages other than JavaScript/TypeScript', 'SQL injection, XSS, path traversal, authorization and logic flaws']),
      'transitive dependencies of named packages', 'package authenticity or malicious packages', 'exploitability in the caller\'s application',
    ],
    uncertainty: 'Package ecosystems come from the question, its context, a short list of well-known names, or the npm default, and each assumption is stated. OSV coverage can be incomplete; no advisories is not a safety guarantee. KEV absence does not mean unexploited; EPSS is a probability, not proof.'
      + (modelReviewed ? ' Model findings are review claims anchored to quoted lines, not demonstrated exploits; a model can miss defects.' : ''),
  };
}

export async function reviewQuestion(question: QuestionTarget, lookup: Lookup, exploitation: ExploitationLookup, models: ModelConfig | null = null): Promise<ReviewReport> {
  const signal = AbortSignal.timeout(SOURCE_DEADLINE_MS);
  const evidence: Evidence = { pages: [], queries: [{ question_sha256: question.sha256 }] };
  const notes = [...question.notes];

  const packages = await reviewPackages(question, lookup, signal, evidence);
  const cves = await reviewCves(question, exploitation, signal, evidence);
  const code = question.code ? await reviewCode(question.code.code, question.code.language, models) : null;
  const workflow = reviewWorkflow(question, notes);

  const findings = [...mergeFindings([...packages.flatMap((p) => p.findings), ...cves.findings]), ...(code?.findings ?? []), ...(workflow ?? [])];
  const parts = [
    ...packages.flatMap((p) => [...(p.basis === 'assumed' ? [assumedEcosystemSentence(p.target)] : []), packageSentence(p.target, p.findings, p.upgrade)]),
    ...(cves.context ? [cveSentence(cves.context)] : []),
    ...(question.code && code ? [codeSentence(question.code.language, code)] : []),
    ...(workflow ? [workflowSentence(workflow)] : []),
    ...notes,
    ...(!packages.length && !cves.context && !code && !question.workflow ? [NOTHING_REVIEWED] : []),
  ];
  const summary = parts.join(' ');
  assertGrounded(summary, findings, question.cves);

  return reviewReportSchema.parse({
    status: 'complete_for_supported_scope', intent: 'SECURITY_REVIEW_GENERAL', intent_schema_version: 3,
    target: {
      kind: 'question', sha256: question.sha256, bytes: question.bytes,
      packages: packages.map((p) => ({ ...p.target, ecosystem_basis: p.basis, upgrade: p.upgrade })),
      cves: question.cves, code_language: question.code?.language ?? null, workflow: question.workflow !== null, notes,
      ...(code ? { code_review: { rules: code.rules, model: code.model, injection: code.injection } } : {}),
    },
    verdict: findings.length ? 'Needs changes' : null,
    vulnerability_count: findings.length,
    issues: findings.map((f) => f.id),
    findings,
    ...(cves.context ? { risk_context: cves.context.records } : {}),
    summary,
    coverage: coverage(packages, cves.context, code, workflow),
    source: { name: 'Question review: OSV.dev, CISA KEV, FIRST EPSS, bounded rules and anchored model review', endpoint: packages.length ? OSV_QUERY_URL : null,
      retrieved_at: new Date().toISOString(), pages: evidence.pages, queries: evidence.queries },
  });
}
