import { summarize, mergeFindings } from '../advisory-report.js';
import { reviewReportSchema } from '../contracts.js';
import type { Finding, ReviewReport } from '../contracts.js';
import type { PackageTarget } from '../packages.js';
import { checkWorkflow } from '../workflow-analysis.js';
import { reviewCode } from '../code/review.js';
import type { CodeReviewResult } from '../code/review.js';
import type { ModelConfig } from '../../models/chat.js';
import { OSV_QUERY_URL } from '../../advisories/osv.js';
import type { Lookup, SourcePage, VulnLookup, VulnRecord } from '../../advisories/osv.js';
import { KEV_URL, EPSS_URL } from '../../advisories/exploitation.js';
import type { ExploitationLookup, ExploitationResult } from '../../advisories/exploitation.js';
import type { RegistryLookup } from '../../advisories/registry.js';
import { packageSchema } from '../packages.js';
import { ReviewError } from '../../errors.js';
import { MAX_QUESTION_PACKAGES } from './parse.js';
import type { QuestionTarget, EcosystemBasis } from './parse.js';
import { findUpgrade } from './upgrade.js';
import type { Upgrade } from './upgrade.js';
import { checkAsked } from './focus.js';
import { extractPackages } from './extract.js';
import type { ExtractionResult } from './extract.js';
import type { AskedCheck, FocusContext } from './focus.js';
import { askedSentence, assertGrounded, headline, assumedEcosystemSentence, registryEcosystemSentence, codeSentence, contextSentence, cveSentence, NOTHING_REVIEWED, listTimedOutSentence, packageSentence, tooLargeSentence, upgradeSentence, workflowSentence } from './answer.js';

const SOURCE_DEADLINE_MS = 12000;
const UPGRADE_LOOKUP_BUDGET = 6;
// With advisories named, the full list may use only part of the deadline so the by-identifier answer always has time.
const LIST_BUDGET_WITH_NAMED_MS = 6000;

export interface QuestionSources {
  lookup: Lookup;
  vulnLookup: VulnLookup;
  exploitation: ExploitationLookup;
  registry: RegistryLookup;
  models: ModelConfig | null;
}

// `focus` holds the advisories that answer the question; `context` holds the rest of OSV's list.
type ListStatus = 'complete' | 'exceeds_budget' | 'timed_out';
type PackageResult = {
  target: PackageTarget; basis: EcosystemBasis; listed: Finding[] | null; listStatus: ListStatus;
  asked: AskedCheck[]; focus: Finding[]; context: Finding[]; upgrade: Upgrade;
};
type Evidence = { pages: SourcePage[]; queries: Record<string, unknown>[] };

// A version with hundreds of advisories is answered without its full list, never failed outright. A slow list
// is tolerated only when the question names advisories, because those can still be answered by identifier.
async function listAdvisories(target: PackageTarget, lookup: Lookup, signal: AbortSignal, evidence: Evidence, namedAdvisories: boolean): Promise<{ listed: Finding[] | null; status: ListStatus }> {
  // Held in a variable: a timeout signal referenced only by AbortSignal.any() can be collected before it fires.
  const reserve = namedAdvisories ? AbortSignal.timeout(LIST_BUDGET_WITH_NAMED_MS) : null;
  const listSignal = reserve ? AbortSignal.any([signal, reserve]) : signal;
  try {
    const report = summarize(target, await lookup(target, listSignal));
    evidence.pages.push(...report.source.pages);
    evidence.queries.push({ package: target, retrieved_at: report.source.retrieved_at });
    return { listed: report.findings, status: 'complete' };
  } catch (error) {
    if (error instanceof ReviewError && error.code === 'source_limit') {
      evidence.queries.push({ package: target, result: 'advisory_list_exceeds_budget' });
      return { listed: null, status: 'exceeds_budget' };
    }
    if (error instanceof ReviewError && error.code === 'source_timeout' && reserve && !signal.aborted) {
      evidence.queries.push({ package: target, result: 'advisory_list_timed_out' });
      return { listed: null, status: 'timed_out' };
    }
    throw error;
  }
}

// Names with no stated ecosystem are matched against the public registries; the answer says which one matched.
async function resolveEcosystems(question: QuestionTarget, registry: RegistryLookup, signal: AbortSignal, notes: string[]): Promise<QuestionTarget['packages']> {
  const resolved: QuestionTarget['packages'] = [];
  for (const { name, version } of question.unresolved) {
    const { published, unavailable } = await registry(name, version, signal);
    const ecosystem = published.includes('npm') ? 'npm' : published[0];
    if (!ecosystem) {
      notes.push(unavailable
        ? `${name} ${version} was not looked up: the question names no ecosystem and a registry check failed.`
        : `${name} ${version} is not published on npm or PyPI, so it was not looked up; name its ecosystem (for example Maven or RubyGems).`);
      continue;
    }
    if (published.length > 1) notes.push(`${name} ${version} is published on both npm and PyPI; it was checked as npm. Name the ecosystem to check PyPI instead.`);
    const parsed = packageSchema.safeParse({ ecosystem, name, version });
    if (parsed.success) resolved.push({ target: parsed.data, basis: 'registry' });
  }
  return resolved;
}

// Only when the parser found nothing to review and the question still contains a version-like number.
async function readUnusualPhrasing(question: QuestionTarget, models: ModelConfig | null, signal: AbortSignal): Promise<ExtractionResult> {
  const needed = !question.packages.length && !question.unresolved.length && !question.code && !question.workflow && /\b\d+\.\d+/.test(question.text);
  if (!needed || !models?.reader) return { candidates: [], status: 'not_needed', model: null, dropped_unanchored: 0, failure: null };
  return extractPackages(question.text, models, signal);
}

// An advisory checked against several packages is reported only where it belongs.
function relevantChecks(results: PackageResult[]): void {
  for (const id of new Set(results.flatMap((r) => r.asked.map((a) => a.id)))) {
    const checks = results.flatMap((r) => r.asked.filter((a) => a.id === id));
    const placed = checks.some((a) => a.status !== 'not_for_package' && a.status !== 'unknown_id');
    let unknownKept = false;
    for (const r of results) r.asked = r.asked.filter((a) => {
      if (a.id !== id) return true;
      if (a.status === 'not_for_package') return !placed;
      if (a.status === 'unknown_id') return unknownKept ? false : (unknownKept = true);
      return true;
    });
  }
}

async function reviewPackages(question: QuestionTarget, sources: QuestionSources, signal: AbortSignal, evidence: Evidence): Promise<PackageResult[]> {
  const results: PackageResult[] = [];
  const budget = { lookups: UPGRADE_LOOKUP_BUDGET };
  const focusContext: FocusContext = { vulnLookup: sources.vulnLookup, signal, pages: evidence.pages, queries: evidence.queries, records: new Map<string, Promise<VulnRecord>>() };
  for (const { target, basis } of question.packages) {
    if (signal.aborted) throw new ReviewError('source_timeout', 'Question review exceeded its total source deadline; no complete answer is available.', 503);
    const { listed, status: listStatus } = await listAdvisories(target, sources.lookup, signal, evidence, question.advisories.length > 0);
    const asked: AskedCheck[] = [];
    // Non-CVE identifiers first: their records name their CVE aliases, which then need no separate check.
    for (const id of [...question.advisories].sort((a, b) => Number(a.startsWith('CVE-')) - Number(b.startsWith('CVE-')))) {
      if (asked.some((a) => a.covers.includes(id))) continue;
      asked.push(await checkAsked(id, target, listed, focusContext));
    }
    const focus = question.advisories.length
      ? [...new Map(asked.flatMap((a) => a.status === 'affects' && a.finding ? [[a.finding.id, a.finding] as const] : [])).values()]
      : listed ?? [];
    const context = question.advisories.length ? (listed ?? []).filter((f) => !focus.some((x) => x.id === f.id)) : [];
    const upgrade = listStatus === 'complete' ? await findUpgrade(target, focus, sources.lookup, signal, budget) : { kind: 'not_computed' as const };
    results.push({ target, basis, listed, listStatus, asked, focus, context, upgrade });
  }
  relevantChecks(results);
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

function packageParts(result: PackageResult, focused: boolean): string[] {
  const parts = result.basis === 'assumed' ? [assumedEcosystemSentence(result.target)] : result.basis === 'registry' ? [registryEcosystemSentence(result.target)] : [];
  const unlisted = result.listStatus === 'timed_out' ? listTimedOutSentence(result.target) : tooLargeSentence(result.target);
  if (!focused) return [...parts, result.listed ? packageSentence(result.target, result.focus, result.upgrade) : unlisted];
  return [
    ...parts,
    ...result.asked.map(askedSentence),
    ...(result.focus.length ? [upgradeSentence(result.target, result.upgrade)] : []),
    ...(result.listed ? [contextSentence(result.target, result.context)] : [unlisted]),
  ].filter(Boolean);
}

function coverage(packages: PackageResult[], focused: boolean, context: ExploitationResult | null, code: CodeReviewResult | null, workflow: Finding[] | null, reading: ExtractionResult) {
  const modelReviewed = code?.model.status === 'reviewed';
  return {
    checked: [
      ...(packages.length ? [`OSV known advisories for ${packages.length} exact package version(s), with each recommended upgrade re-checked against OSV`] : []),
      ...(reading.status === 'extracted' ? [`Package names in free text read by ${reading.model}, kept only when the exact name and version appear in the question and a public registry publishes them`] : []),
      ...(focused ? ['Each advisory named in the question, checked against the package version through OSV\'s version list or its affected ranges'] : []),
      ...(context ? ['CISA KEV listing and FIRST EPSS prediction for each named CVE'] : []),
      ...(code && code.rules !== 'not_applicable' && code.rules !== 'unparsed' ? ['Bounded single-file JavaScript/TypeScript eval/Function and shell-execution sink rules'] : []),
      ...(code ? ['Deterministic tripwire for instructions aimed at automated reviewers'] : []),
      ...(modelReviewed ? [`Model code review by ${code!.model.reviewer}; every claim must quote its line, and ${code!.model.skeptic} independently confirms or rejects it`] : []),
      ...(code?.injection.guard_model ? [`Prompt-injection classifier ${code.injection.guard_model} on comments and strings`] : []),
      ...(workflow ? ['Bounded GitHub Actions workflow rules'] : []),
    ],
    not_checked: [
      ...(modelReviewed ? ['runtime behaviour, other files and how the code is called'] : ['code in languages other than JavaScript/TypeScript', 'SQL injection, XSS, path traversal, authorization and logic flaws']),
      ...(packages.some((p) => !p.listed) ? ['the full advisory list of versions whose list exceeds the review budget'] : []),
      'transitive dependencies of named packages', 'package authenticity or malicious packages', 'exploitability in the caller\'s application',
    ],
    uncertainty: 'Package ecosystems come from the question, its context, a short list of well-known names, or the npm default, and each assumption is stated. OSV coverage can be incomplete; no advisories is not a safety guarantee. KEV absence does not mean unexploited; EPSS is a probability, not proof.'
      + (focused ? ' When the question names advisories, the verdict and count describe those advisories; other listed advisories are context.' : '')
      + (modelReviewed ? ' Model findings are review claims anchored to quoted lines, not demonstrated exploits; a model can miss defects.' : ''),
  };
}

// Two independent models looked and nothing held up: either the skeptic checked and rejected every claim, or the
// second model's own review found nothing either.
function cleanCodeReview(code: CodeReviewResult, inline: boolean): boolean {
  const { model } = code;
  return !inline && !code.truncated && !code.findings.length && code.rules !== 'unparsed' && model.status === 'reviewed'
    && (model.skeptic_status === 'confirmed' || model.second_review === 'clean');
}

// Secure means a complete review of everything the question asked found nothing. Any part that could not be fully
// checked (an assumed ecosystem, a truncated or partly reviewed list, an undetermined alert, a model outage, a note)
// withholds it. CVE-only questions and workflows never get Secure: KEV absence and bounded rules are not clearance.
function secure(question: QuestionTarget, packages: PackageResult[], focused: boolean, code: CodeReviewResult | null, findings: Finding[], notes: string[]): boolean {
  if (findings.length || notes.length || question.workflow || (!packages.length && !code)) return false;
  if (question.cves.length && !focused) return false;
  const packagesClean = packages.every((p) => p.listStatus === 'complete' && p.basis !== 'assumed' && !p.focus.length && !p.context.length
    && (!focused || (p.asked.length > 0 && p.asked.every((a) => a.status === 'does_not_affect' || a.status === 'not_for_package'))));
  return packagesClean && (!question.code || (code !== null && cleanCodeReview(code, question.code.inline)));
}

export async function reviewQuestion(question: QuestionTarget, sources: QuestionSources): Promise<ReviewReport> {
  const signal = AbortSignal.timeout(SOURCE_DEADLINE_MS);
  const evidence: Evidence = { pages: [], queries: [{ question_sha256: question.sha256 }] };
  const notes = [...question.notes];
  const reading = await readUnusualPhrasing(question, sources.models, signal);
  const resolved = await resolveEcosystems({ ...question, unresolved: [...question.unresolved, ...reading.candidates] }, sources.registry, signal, notes);
  const key = (p: QuestionTarget['packages'][number]) => `${p.target.ecosystem}:${p.target.name}@${p.target.version}`;
  const target = { ...question, packages: [...new Map([...question.packages, ...resolved].map((p) => [key(p), p])).values()].slice(0, MAX_QUESTION_PACKAGES) };
  const focused = target.advisories.length > 0 && target.packages.length > 0;

  const packages = await reviewPackages(target, sources, signal, evidence);
  const cves = await reviewCves(question, sources.exploitation, signal, evidence);
  const code = question.code ? await reviewCode(question.code.code, question.code.language, sources.models, { inline: question.code.inline }) : null;
  const workflow = reviewWorkflow(question, notes);

  const findings = [...mergeFindings([...packages.flatMap((p) => p.focus), ...cves.findings]), ...(code?.findings ?? []), ...(workflow ?? [])];
  const parts = [
    ...packages.flatMap((p) => packageParts(p, focused)),
    ...(cves.context ? [cveSentence(cves.context)] : []),
    ...(question.code && code ? [codeSentence(question.code.language, code, question.code.inline)] : []),
    ...(workflow ? [workflowSentence(workflow)] : []),
    ...notes,
    ...(!packages.length && !cves.context && !code && !question.workflow ? [NOTHING_REVIEWED] : []),
  ];
  const explanation = parts.join(' ');
  const verdict = findings.length ? 'Needs changes' : secure(question, packages, focused, code, findings, notes) ? 'Secure' : null;
  const summary = headline({ focused, packages, cves: cves.context, workflow,
    code: question.code && code ? { language: question.code.language, review: code, inline: question.code.inline } : null });
  const aliasesUsed = packages.flatMap((p) => p.asked.flatMap((a) => a.via ? [a.via] : []));
  for (const text of [summary, explanation]) assertGrounded(text, [...findings, ...packages.flatMap((p) => p.context)], [...question.advisories, ...aliasesUsed]);

  return reviewReportSchema.parse({
    status: 'complete_for_supported_scope', intent: 'SECURITY_REVIEW_GENERAL', intent_schema_version: 3,
    target: {
      kind: 'question', sha256: question.sha256, bytes: question.bytes,
      packages: packages.map((p) => ({ ...p.target, ecosystem_basis: p.basis, advisory_list: p.listStatus, upgrade: p.upgrade,
        ...(focused ? { asked: p.asked.map((a) => ({ id: a.id, status: a.status, range: a.range })), context_advisories: p.context.map((f) => f.id) } : {}) })),
      cves: question.cves, advisories_named: question.advisories, code_language: question.code?.language ?? null, workflow: question.workflow !== null, notes,
      ...(code ? { code_review: { rules: code.rules, model: code.model, injection: code.injection } } : {}),
      ...(reading.status !== 'not_needed' ? { reader: { status: reading.status, model: reading.model, kept: reading.candidates.length, dropped_unanchored: reading.dropped_unanchored, failure: reading.failure } } : {}),
    },
    verdict,
    vulnerability_count: findings.length,
    issues: findings.map((f) => f.id),
    findings,
    ...(cves.context ? { risk_context: cves.context.records } : {}),
    summary,
    explanation,
    coverage: coverage(packages, focused, cves.context, code, workflow, reading),
    source: { name: 'Question review: OSV.dev, CISA KEV, FIRST EPSS, bounded rules and anchored model review', endpoint: packages.length ? OSV_QUERY_URL : null,
      retrieved_at: new Date().toISOString(), pages: evidence.pages, queries: evidence.queries },
  });
}
