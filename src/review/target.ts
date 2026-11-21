import { valid } from 'semver';
import { ReviewError } from '../errors.js';
import { z } from 'zod';
import { agentActionSchema, credentialMetadataSchema, workflowSchema } from './developer-context.js';
import type { DeveloperContext } from './developer-context.js';
import { readLockfile } from './lockfile.js';
import { packageSchema } from './packages.js';
import type { PackageTarget } from './packages.js';
import { projectSchema } from './project-schema.js';
import type { ProjectTarget } from './project-schema.js';
import { parseQuestion } from './question/parse.js';
import type { QuestionTarget } from './question/parse.js';
export type { PackageTarget } from './packages.js';

// Deliberately excludes prose, URLs, manifests, ranges and package execution.
export function parseTarget(target: string): PackageTarget {
  const match = /^npm:((?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*)@([^\s@]+)$/.exec(target);
  const name = match?.[1];
  const version = match?.[2];
  if (match?.[0] !== target || !name || name.length > 214 || !version || valid(version) !== version) {
    throw new ReviewError(
      'unsupported_target',
      'Supply one exact npm version as npm:package@1.2.3 or npm:@scope/package@1.2.3. Other targets are not supported yet.',
      422,
    );
  }
  return { ecosystem: 'npm', name, version };
}

const configSchema = z.object({
  environment: z.enum(['production', 'development', 'test']).optional(),
  debug: z.boolean().optional(),
  tls: z.object({ rejectUnauthorized: z.boolean() }).strict().optional(),
}).strict().refine((config) => Object.keys(config).length > 0);
export type DeploymentConfig = z.infer<typeof configSchema>;
const structuredSchema = z.discriminatedUnion('kind', [
  agentActionSchema, credentialMetadataSchema, workflowSchema,
  projectSchema,
  z.object({ kind: z.literal('package_version'), package: packageSchema }).strict(),
  z.object({ kind: z.literal('npm_lockfile'), lockfile: z.unknown() }).strict(),
  z.object({ kind: z.literal('source_code'), language: z.enum(['javascript', 'typescript']), code: z.string().min(1).max(20000) }).strict(),
  z.object({ kind: z.literal('github_workflow_yaml'), yaml: z.string().min(1).max(20000) }).strict(),
  z.object({ kind: z.literal('vulnerability_context'), cves: z.array(z.string().regex(/^CVE-\d{4}-\d{4,}$/)).min(1).max(5).refine((items) => new Set(items).size === items.length) }).strict(),
  z.object({ kind: z.literal('package_json'), manifest: z.object({
    dependencies: z.record(z.string(), z.string()).optional(),
    devDependencies: z.record(z.string(), z.string()).optional(),
    optionalDependencies: z.record(z.string(), z.string()).optional(),
  }).passthrough() }).strict(),
  z.object({ kind: z.literal('javascript'), code: z.string().min(1).max(20000).refine((code) => code.trim().length > 0) }).strict(),
  z.object({ kind: z.literal('deployment_config'), config: configSchema }).strict(),
]);

export type ReviewTarget = { kind: 'vulnerability_context'; cves: string[] } | DeveloperContext
  | ProjectTarget | QuestionTarget
  | { kind: 'packages'; packages: PackageTarget[]; manifest: boolean; lockfile?: ReturnType<typeof readLockfile>['lockfile'] }
  | { kind: 'javascript'; code: string }
  | { kind: 'source_code'; language: 'javascript' | 'typescript'; code: string }
  | { kind: 'github_workflow_yaml'; yaml: string }
  | { kind: 'deployment_config'; config: DeploymentConfig };

// Exact npm targets and JSON envelopes stay strict; anything else is read as a security question.
export function parseReviewTarget(raw: string): ReviewTarget {
  if (raw.startsWith('npm:') && !/\s/.test(raw.trim())) return { kind: 'packages', packages: [parseTarget(raw)], manifest: false };
  if (!/^\s*[{[]/.test(raw)) {
    const question = parseQuestion(raw);
    if (question) return question;
    throw new ReviewError('unsupported_target', 'Supply a security question, an exact package version, or a supported structured JSON target. URLs are not fetched.', 422);
  }
  let value: unknown;
  try { value = JSON.parse(raw); }
  catch { throw new ReviewError('unsupported_target', 'Supply an exact npm target or a supported structured JSON target.', 422); }
  const result = structuredSchema.safeParse(value);
  if (!result.success) throw new ReviewError('unsupported_target', 'Unsupported structured target or fields. Supply a documented project_triage, package_version, npm_lockfile, package_json, javascript, source_code, github_workflow_yaml, deployment_config, agent_action, credential_metadata, github_workflow or vulnerability_context envelope.', 422);
  const target = result.data;
  if (target.kind === 'package_version') return { kind: 'packages', manifest: false, packages: [target.package] };
  if (target.kind === 'npm_lockfile') return { kind: 'packages', manifest: true, ...readLockfile(target.lockfile, parseTarget) };
  if (target.kind !== 'package_json') return target;
  const packages = new Map<string, PackageTarget>();
  for (const section of [target.manifest.dependencies, target.manifest.devDependencies, target.manifest.optionalDependencies]) {
    for (const [name, version] of Object.entries(section ?? {})) {
      const parsed = parseTarget(`npm:${name}@${version}`);
      packages.set(`${name}@${version}`, parsed);
    }
  }
  if (!packages.size || packages.size > 10) throw new ReviewError('unsupported_target', 'Manifest must contain 1–10 unique exact npm package versions. Ranges and unresolved dependencies cannot be skipped.', 422);
  return { kind: 'packages', packages: [...packages.values()].sort((a,b) => `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`)), manifest: true };
}
