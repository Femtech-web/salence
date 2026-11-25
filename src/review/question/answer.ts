import { advisoryIds, severityRank } from '../contracts.js';
import type { Finding } from '../contracts.js';
import type { PackageTarget } from '../packages.js';
import { LANGUAGE_NAMES } from '../code/language.js';
import type { CodeLanguage } from '../code/language.js';
import { REVIEWER_INSTRUCTION_RULE } from '../code/injection.js';
import type { CodeReviewResult } from '../code/review.js';
import type { ExploitationResult } from '../../advisories/exploitation.js';
import { ReviewError } from '../../errors.js';
import { fixedVersions } from './upgrade.js';
import type { Upgrade } from './upgrade.js';
import type { AskedCheck } from './focus.js';

// Plain-language answer composition. Every sentence is built from evidence already in the report.
const MAX_LISTED = 5;

function label(p: PackageTarget): string {
  return `${p.name} ${p.version} (${p.ecosystem})`;
}

function clip(text: string, max: number): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max - 3).trimEnd()}...` : flat;
}

function listed<T>(items: T[], line: (item: T) => string): string {
  const more = items.length > MAX_LISTED ? `; and ${items.length - MAX_LISTED} more listed in the findings` : '';
  return items.slice(0, MAX_LISTED).map(line).join('; ') + more;
}

function advisoryLine(finding: Finding): string {
  const summary = finding.evidence.map((e) => e.summary).find((s): s is string => typeof s === 'string' && s.trim().length > 0);
  const fixed = fixedVersions(finding);
  const severity = finding.severity === 'unknown' ? 'severity not rated by the source' : finding.severity;
  return `${finding.id} (${severity}${summary ? `: ${clip(summary, 90)}` : ''}; ${fixed.length ? `fixed in ${fixed.slice(0, 3).join(', ')}` : 'no fixed version reported'})`;
}

export function assumedEcosystemSentence(target: PackageTarget): string {
  return `I read ${target.name} as an npm package because the question names no ecosystem.`;
}

// Composer packages are checked against Packagist as well as OSV (advisories/packagist.ts).
const listsIn = (target: PackageTarget) => (target.ecosystem === 'Packagist' ? 'OSV and Packagist list' : 'OSV lists');

export function upgradeSentence(target: PackageTarget, upgrade: Upgrade): string {
  if (upgrade.kind === 'verified_clean') return `Upgrade to ${upgrade.version} or later: it is the lowest version above ${target.version} that the reported fixes point to, and ${listsIn(target)} no advisories for ${upgrade.version}.`;
  if (upgrade.kind === 'still_affected') return `Following the reported fixes leads to ${upgrade.version}, but ${listsIn(target).replace(/ (lists?)$/, ' still $1')} ${upgrade.remaining} advisory group(s) for that version, so no fully fixed release was confirmed.`;
  if (upgrade.kind === 'no_fix') return `No fixed release above ${target.version} is reported for ${upgrade.ids.join(', ')}; mitigate or replace the package.`;
  return '';
}

export function registryEcosystemSentence(target: PackageTarget): string {
  const where = target.ecosystem === 'npm' ? 'the npm registry' : target.ecosystem;
  return `The question names no ecosystem; ${target.name} ${target.version} is published on ${where}, so it was checked as ${target.ecosystem === 'npm' ? 'an' : 'a'} ${target.ecosystem} package.`;
}

export function packageSentence(target: PackageTarget, findings: Finding[], upgrade: Upgrade): string {
  if (!findings.length) return `${listsIn(target)} no known advisories affecting ${label(target)}. No published vulnerability applies to this exact version, although that does not prove it is safe.`;
  const action = upgradeSentence(target, upgrade);
  return `${label(target)} is affected by ${findings.length} known advisor${findings.length === 1 ? 'y' : 'ies'}: ${listed(findings, advisoryLine)}.${action ? ` ${action}` : ''}`;
}

// Leads with a direct yes or no to the advisory the question named.
export function askedSentence(check: AskedCheck): string {
  const { id, target, finding } = check;
  if (check.status === 'affects' && finding) {
    const alias = finding.id !== id ? ` (${finding.id})` : '';
    return `Yes: ${id}${alias} applies to ${label(target)}. ${advisoryLine(finding).replace(`${finding.id} (`, '(')}.`;
  }
  const via = check.via ? ` (as ${check.via})` : '';
  if (check.status === 'does_not_affect') return `No: ${id} does not apply to ${label(target)}. OSV lists it${via} for ${check.range ?? 'other versions'}, which does not include ${target.version}.`;
  if (check.status === 'not_for_package') return `No: ${id} is not an advisory for ${target.name}; OSV lists it${via} for ${check.listed_for.join(', ')}.`;
  if (check.status === 'unknown_id') return `OSV has no record of ${id}, so it cannot be confirmed for ${label(target)}; check the identifier.`;
  return `Whether ${id} applies to ${label(target)} could not be determined from OSV's version data.`;
}

export function contextSentence(target: PackageTarget, others: Finding[]): string {
  if (!others.length) return '';
  return `OSV also lists ${others.length} other advisor${others.length === 1 ? 'y' : 'ies'} for ${label(target)}: ${listed(others, (f) => `${f.id} (${f.severity})`)}.`;
}

export function listTimedOutSentence(target: PackageTarget): string {
  return `OSV's full advisory list for ${label(target)} could not be retrieved in time, so only the advisories named in the question were checked.`;
}

export function tooLargeSentence(target: PackageTarget): string {
  return `OSV returned more advisories for ${label(target)} than this review can process, so its full advisory list was not reviewed; treat it as heavily affected and move to a currently supported release.`;
}

function percent(probability: string): string {
  const value = Number(probability) * 100;
  return value > 99.9 ? 'over 99.9%' : `${value.toFixed(1)}%`;
}

export function cveSentence(context: ExploitationResult): string {
  return context.records.map((r) => {
    const kev = r.kev.listed
      ? `${r.cve} is in CISA's Known Exploited Vulnerabilities catalog (added ${r.kev.date_added}), so exploitation in the wild is confirmed.`
      : `${r.cve} is not in CISA's Known Exploited Vulnerabilities catalog (version ${r.kev.catalog_version}); that does not mean it is unexploited.`;
    const epss = r.epss ? ` FIRST EPSS puts the probability of exploitation activity in the next 30 days at ${percent(r.epss.score)} (${r.epss.date}).` : ' FIRST EPSS has no prediction for it.';
    return kev + epss;
  }).join(' ');
}

function failure(reason: string | null): string {
  return (reason ?? 'unreachable').replace(/_/g, ' ');
}

function ruleName(id: string): string {
  return id.replace(/^(?:SOURCE|WORKFLOW)-/, '').toLowerCase().replace(/-/g, ' ');
}

function codeFindingLine(f: Finding): string {
  const e = f.evidence[0] ?? {};
  if (e.rule_id === REVIEWER_INSTRUCTION_RULE) return `line ${e.line} contains an instruction aimed at automated reviewers ("${clip(String(e.excerpt), 80)}"), a prompt-injection attempt, so no automated approval of this code should be trusted`;
  if (f.kind === 'model_review') return `line ${e.line} \`${e.quote}\`: ${e.title} (${f.aliases[0]}, ${f.severity}). ${e.explanation} Fix: ${f.remediation.replace(/[.\s]+$/, '')}`;
  if (e.title && e.quote) return `line ${e.line} \`${e.quote}\`: ${e.title} (${f.aliases[0]}, ${f.severity}). Fix: ${f.remediation.replace(/[.\s]+$/, '')}`;
  return `line ${e.line}: ${ruleName(String(e.rule_id))} (${f.aliases[0]}). ${e.input_trace ?? ''}`.trim();
}

export function codeSentence(language: CodeLanguage, review: CodeReviewResult, inline = false): string {
  const name = LANGUAGE_NAMES[language];
  const subject = inline && language === 'unknown' ? 'described behaviour' : `${name} code`;
  const { model, rules, findings } = review;
  if (findings.length) {
    const basis = !model.reported ? ''
      : model.skeptic_status === 'confirmed' ? ' Each model finding is anchored to its quoted line and was confirmed by a second, independent model review.'
      : ` Model findings are anchored to their quoted lines but not confirmed, because the second review was unavailable (${failure(model.skeptic_failure)}).`;
    return `The ${subject} has ${findings.length} issue(s): ${listed(findings, codeFindingLine)}.${basis}`;
  }
  const unparsed = rules === 'unparsed' ? ` It could not be parsed as a complete ${name} file, so the deterministic ${name} rules did not run.` : '';
  if (model.status === 'reviewed') {
    const rejected = model.rejected_by_skeptic ? ` A second, independent review rejected ${model.rejected_by_skeptic} proposed claim(s) as unsupported.` : '';
    const second = model.second_review === 'clean' ? ` A second, independent review by ${model.skeptic} also found none.`
      : model.second_review === 'unavailable' ? ` The independent second review was unavailable (${failure(model.second_failure)}), so no clean result is claimed.` : '';
    return `Model review found no security defect it could tie to a specific line of this ${subject}.${rejected}${second}${unparsed} Runtime behaviour, other files and how the code is called were not seen.`;
  }
  const modelGap = model.status === 'unavailable' ? `the model review was unavailable (${failure(model.reviewer_failure)})` : 'no model review is configured';
  if (rules === 'clean') return `The bounded ${name} rules found no eval/Function or shell-execution sink reached by dynamic input, but ${modelGap}. Other flaw classes such as SQL injection were not checked, so this is not a clean bill of health.`;
  return `The ${name} code was not reviewed: ${modelGap} and ${rules === 'unparsed' ? 'it could not be parsed for the deterministic rules' : 'no deterministic analyzer covers it'}, so no finding or clearance is given.`;
}

export function workflowSentence(findings: Finding[]): string {
  if (!findings.length) return 'The GitHub Actions workflow showed none of the checked risks (privileged pull-request checkout, expression injection into shell steps, secrets exposure, write-all tokens, unpinned privileged actions). Conditions and repository settings were not evaluated.';
  return `The GitHub Actions workflow has ${findings.length} risk indicator(s): ${listed(findings, (f) => `${ruleName(String(f.evidence[0]?.rule_id ?? f.id))} in job "${f.evidence[0]?.job_id}" (${f.severity}, ${f.aliases[0]})`)}.`;
}

// The Intent defines summary as one or two sentences: the direct answer first, then the one action.
const HEADLINE_MAX = 480;

export interface HeadlinePackage { target: PackageTarget; asked: AskedCheck[]; focus: Finding[]; context: Finding[]; listed: Finding[] | null; upgrade: Upgrade }
export interface HeadlineInput {
  focused: boolean;
  packages: HeadlinePackage[];
  cves: ExploitationResult | null;
  code: { language: CodeLanguage; review: CodeReviewResult; inline: boolean } | null;
  workflow: Finding[] | null;
}

function shortUpgrade(target: PackageTarget, upgrade: Upgrade): string {
  if (upgrade.kind === 'verified_clean') return `Upgrade to ${upgrade.version} or later; ${listsIn(target)} no advisories for it.`;
  if (upgrade.kind === 'still_affected') return `No fully fixed release was confirmed: ${upgrade.version} still has ${upgrade.remaining} advisory group(s).`;
  if (upgrade.kind === 'no_fix') return `No fixed release is reported for ${upgrade.ids.slice(0, 3).join(', ')}.`;
  return '';
}

function askedHeadline(check: AskedCheck): string {
  const { id, target, finding } = check;
  if (check.status === 'affects' && finding) {
    const fixed = fixedVersions(finding);
    return `Yes: ${id}${finding.id !== id ? ` (${finding.id})` : ''} applies to ${label(target)} (${finding.severity === 'unknown' ? 'severity not rated' : finding.severity}${fixed.length ? `; fixed in ${fixed.slice(0, 2).join(', ')}` : ''}).`;
  }
  if (check.status === 'does_not_affect') return `No: ${id} does not apply to ${label(target)}; OSV lists it for ${check.range ?? 'other versions'}.`;
  if (check.status === 'not_for_package') return `No: ${id} is not an advisory for ${target.name}.`;
  if (check.status === 'unknown_id') return `OSV has no record of ${id}, so it cannot be confirmed for ${label(target)}.`;
  return `Whether ${id} applies to ${label(target)} could not be determined.`;
}

// A "no" about the named advisory must not read as "no known advisories" when OSV lists others for the version.
function otherAdvisories(context: Finding[]): string {
  if (!context.length) return '';
  const top = [...context].sort((a, b) => severityRank[b.severity] - severityRank[a.severity])[0]!;
  return `OSV lists ${context.length} other advisor${context.length === 1 ? 'y' : 'ies'} for this version; the most severe is ${top.id} (${top.severity}).`;
}

function packageHeadline(p: HeadlinePackage, focused: boolean): string[] {
  if (focused && p.asked.length) return [askedHeadline(p.asked[0]!), p.focus.length ? shortUpgrade(p.target, p.upgrade) : otherAdvisories(p.context)];
  if (!p.listed) return [`${listsIn(p.target)} more advisories for ${label(p.target)} than this review can process; treat it as heavily affected.`];
  if (!p.focus.length) return [`${listsIn(p.target)} no known advisories affecting ${label(p.target)}.`];
  const top = p.focus[0]!;
  return [`${label(p.target)} is affected by ${p.focus.length} known advisor${p.focus.length === 1 ? 'y' : 'ies'}; the most severe is ${top.id} (${top.severity}).`, shortUpgrade(p.target, p.upgrade)];
}

function codeHeadline(code: NonNullable<HeadlineInput['code']>): string[] {
  const subject = code.inline && code.language === 'unknown' ? 'described behaviour' : `${LANGUAGE_NAMES[code.language]} code`;
  const top = code.review.findings[0];
  if (!top) {
    const { model } = code.review;
    if (model.status !== 'reviewed') return [`The ${subject} was not reviewed, so no finding or clearance is given.`];
    return [model.skeptic_status === 'confirmed' || model.second_review === 'clean'
      ? `Two independent model reviews found no security defect in this ${subject}; runtime behaviour and other files were not seen.`
      : `Model review found no security defect tied to a specific line of this ${subject}, but the second review was unavailable, so this is not a clean result.`];
  }
  const e = top.evidence[0] ?? {};
  const what = e.rule_id === REVIEWER_INSTRUCTION_RULE ? 'an instruction aimed at automated reviewers (prompt injection)' : String(e.title ?? ruleName(String(e.rule_id ?? top.id)));
  return [`The ${subject} has ${code.review.findings.length} issue(s); the most serious is on line ${e.line}: ${what} (${top.aliases[0]}, ${top.severity}).`,
    top.kind === 'model_review' || e.rule_id !== REVIEWER_INSTRUCTION_RULE ? `Fix: ${top.remediation.replace(/[.\s]+$/, '')}.` : ''];
}

export function headline(input: HeadlineInput): string {
  const parts = [
    ...input.packages.flatMap((p) => packageHeadline(p, input.focused)),
    ...(input.cves ? input.cves.records.map((r) => r.kev.listed ? `${r.cve} is in CISA's Known Exploited Vulnerabilities catalog (added ${r.kev.date_added}): exploitation is confirmed.` : `${r.cve} is not in CISA's Known Exploited Vulnerabilities catalog.`) : []),
    ...(input.code ? codeHeadline(input.code) : []),
    ...(input.workflow ? [input.workflow.length ? `The GitHub Actions workflow has ${input.workflow.length} risk indicator(s).` : 'The GitHub Actions workflow showed none of the checked risks.'] : []),
  ].filter(Boolean);
  if (!parts.length) return 'Nothing was reviewed: send an exact package version, an advisory or CVE identifier, or code.';
  let out = '';
  for (const part of parts) {
    const next = out ? `${out} ${part}` : part;
    if (next.length > HEADLINE_MAX) return out || clip(part, HEADLINE_MAX);
    out = next;
  }
  return out;
}

export const NOTHING_REVIEWED = 'No exact package version, CVE identifier, code or GitHub Actions workflow was found in the question, so nothing was reviewed. Send one, for example "lodash@4.17.15", "django==4.2.1", a CVE identifier, or a fenced code block.';

// The answer may only name advisory identifiers present in the question or in its own evidence,
// including identifiers quoted inside a source's advisory text.
export function assertGrounded(summary: string, findings: Finding[], askedIds: string[]): void {
  const evidenceText = findings.flatMap((f) => f.evidence.map((e) => typeof e.summary === 'string' ? e.summary : '')).join('\n');
  const allowed = new Set([...askedIds, ...advisoryIds(evidenceText), ...findings.flatMap((f) => [f.id, ...f.aliases])]);
  if (advisoryIds(summary).some((id) => !allowed.has(id))) {
    throw new ReviewError('ungrounded_answer', 'Answer named identifiers absent from its evidence; no answer is returned.', 500);
  }
}
