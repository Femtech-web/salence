import { advisoryIds } from '../contracts.js';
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

export function packageSentence(target: PackageTarget, findings: Finding[], upgrade: Upgrade): string {
  if (!findings.length) return `OSV lists no known advisories affecting ${label(target)}. No published vulnerability applies to this exact version, although that does not prove it is safe.`;
  const action = upgrade.kind === 'verified_clean'
    ? ` Upgrade to ${upgrade.version} or later: it is the lowest version above ${target.version} that the reported fixes point to, and OSV lists no advisories for ${upgrade.version}.`
    : upgrade.kind === 'still_affected'
      ? ` Following the reported fixes leads to ${upgrade.version}, but OSV still lists ${upgrade.remaining} advisory group(s) for that version, so no fully fixed release was confirmed.`
      : upgrade.kind === 'no_fix' ? ` No fixed release above ${target.version} is reported for ${upgrade.ids.join(', ')}; mitigate or replace the package.` : '';
  return `${label(target)} is affected by ${findings.length} known advisor${findings.length === 1 ? 'y' : 'ies'}: ${listed(findings, advisoryLine)}.${action}`;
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
  return `line ${e.line}: ${ruleName(String(e.rule_id))} (${f.aliases[0]}). ${e.input_trace ?? ''}`.trim();
}

export function codeSentence(language: CodeLanguage, review: CodeReviewResult): string {
  const name = LANGUAGE_NAMES[language];
  const { model, rules, findings } = review;
  if (findings.length) {
    const basis = !model.reported ? ''
      : model.skeptic_status === 'confirmed' ? ' Each model finding is anchored to its quoted line and was confirmed by a second, independent model review.'
      : ` Model findings are anchored to their quoted lines but not confirmed, because the second review was unavailable (${failure(model.skeptic_failure)}).`;
    return `The ${name} code has ${findings.length} issue(s): ${listed(findings, codeFindingLine)}.${basis}`;
  }
  const unparsed = rules === 'unparsed' ? ` It could not be parsed as a complete ${name} file, so the deterministic ${name} rules did not run.` : '';
  if (model.status === 'reviewed') {
    const rejected = model.rejected_by_skeptic ? ` A second, independent review rejected ${model.rejected_by_skeptic} proposed claim(s) as unsupported.` : '';
    return `Model review found no security defect it could tie to a specific line of this ${name} code.${rejected}${unparsed} That is not proof of safety: runtime behaviour, other files and how the code is called were not seen.`;
  }
  const modelGap = model.status === 'unavailable' ? `the model review was unavailable (${failure(model.reviewer_failure)})` : 'no model review is configured';
  if (rules === 'clean') return `The bounded ${name} rules found no eval/Function or shell-execution sink reached by dynamic input, but ${modelGap}. Other flaw classes such as SQL injection were not checked, so this is not a clean bill of health.`;
  return `The ${name} code was not reviewed: ${modelGap} and ${rules === 'unparsed' ? 'it could not be parsed for the deterministic rules' : 'no deterministic analyzer covers it'}, so no finding or clearance is given.`;
}

export function workflowSentence(findings: Finding[]): string {
  if (!findings.length) return 'The GitHub Actions workflow showed none of the checked risks (privileged pull-request checkout, expression injection into shell steps, secrets exposure, write-all tokens, unpinned privileged actions). Conditions and repository settings were not evaluated.';
  return `The GitHub Actions workflow has ${findings.length} risk indicator(s): ${listed(findings, (f) => `${ruleName(String(f.evidence[0]?.rule_id ?? f.id))} in job "${f.evidence[0]?.job_id}" (${f.severity}, ${f.aliases[0]})`)}.`;
}

export const NOTHING_REVIEWED = 'No exact package version, CVE identifier, code or GitHub Actions workflow was found in the question, so nothing was reviewed. Send one, for example "lodash@4.17.15", "django==4.2.1", a CVE identifier, or a fenced code block.';

// The answer may only name advisory identifiers present in its own evidence or in the question.
export function assertGrounded(summary: string, findings: Finding[], askedCves: string[]): void {
  const allowed = new Set([...askedCves, ...findings.flatMap((f) => [f.id, ...f.aliases])]);
  if (advisoryIds(summary).some((id) => !allowed.has(id))) {
    throw new ReviewError('ungrounded_answer', 'Answer named identifiers absent from its evidence; no answer is returned.', 500);
  }
}
