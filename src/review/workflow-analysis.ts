import { parseDocument, visit } from 'yaml';
import { z } from 'zod';
import { ReviewError } from '../errors.js';
import { checkDeveloperContext } from './developer-context.js';
import type { Finding } from './contracts.js';

const permissions = z.union([z.enum(['read-all', 'write-all']), z.record(z.string(), z.enum(['read', 'write', 'none']))]);
const environment = z.record(z.string(), z.union([z.string(), z.number(), z.boolean()]));
const stepSchema = z.object({ uses: z.string().optional(), run: z.string().optional(),
  with: z.record(z.string(), z.unknown()).optional(), env: environment.optional() }).passthrough()
  .refine((s) => (s.uses !== undefined) !== (s.run !== undefined));
const jobSchema = z.object({ permissions: permissions.optional(), env: environment.optional(),
  steps: z.array(stepSchema).min(1).max(100), strategy: z.never().optional(), uses: z.never().optional() }).passthrough();
const workflowSchema = z.object({ on: z.union([z.string(), z.array(z.string()).min(1), z.record(z.string(), z.unknown())]),
  permissions: permissions.optional(), env: environment.optional(), jobs: z.record(z.string().regex(/^[A-Za-z_][A-Za-z0-9_-]{0,99}$/), jobSchema) }).passthrough();
const guide = 'https://docs.github.com/en/actions/reference/security/secure-use';

export function checkWorkflow(yaml: string): Finding[] {
  try {
    const doc = parseDocument(yaml, { schema: 'core', uniqueKeys: true, strict: true, version: '1.2' });
    if (doc.errors.length || doc.warnings.length) throw new Error('yaml');
    let nodes = 0;
    visit(doc, { Node(_key, node, path) {
      if (++nodes > 5000 || path.length > 40 || node.tag || ('anchor' in node && node.anchor)) throw new Error('unsupported yaml');
    }, Alias() { throw new Error('alias'); } });
    const workflow = workflowSchema.parse(doc.toJS({ maxAliasCount: 0 }));
    const triggers = typeof workflow.on === 'string' ? [workflow.on] : Array.isArray(workflow.on) ? workflow.on : Object.keys(workflow.on);
    const accepted = ['pull_request', 'pull_request_target', 'push', 'workflow_dispatch'] as const;
    if (!triggers.length || triggers.some((s) => !accepted.includes(s as typeof accepted[number])) || Object.keys(workflow.jobs).length < 1 || Object.keys(workflow.jobs).length > 20) throw new Error('workflow scope');
    const trigger = accepted.find((t) => t === 'pull_request_target' && triggers.includes(t)) ?? accepted.find((t) => triggers.includes(t))!;
    const findings: Finding[] = [];
    for (const [jobId, job] of Object.entries(workflow.jobs)) {
      const effective = job.permissions ?? workflow.permissions;
      const token = effective === undefined ? 'unspecified' : effective === 'write-all' || (typeof effective === 'object' && Object.values(effective).includes('write')) ? 'write' : 'read_only';
      let untrustedCheckout = false; let runsUntrusted = false;
      const actions: { reference: 'full_commit_sha' | 'tag' | 'branch'; privileged: boolean }[] = [];
      const secrets = hasSecret(workflow.env) || hasSecret(job.env) || job.steps.some((s) => hasSecret(s));
      let interpolation = false;
      for (const step of job.steps) {
        if (step.uses) {
          if (step.uses.startsWith('./')) { if (untrustedCheckout) runsUntrusted = true; }
          else {
            const action = /^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.\/-]+)@([^\s]+)$/.exec(step.uses);
            if (!action) throw new Error('unsupported action');
            actions.push({ reference: /^[a-fA-F0-9]{40}$/.test(action[2]!) ? 'full_commit_sha' : 'tag', privileged: token === 'write' || secrets });
            if (action[1]!.toLowerCase() === 'actions/checkout') {
              const ref = step.with?.ref;
              // PR head refs are untrusted even in pull_request_target. Default
              // checkout on pull_request is untrusted; on target it is the base.
              untrustedCheckout ||= (typeof ref === 'string' && /\$\{\{[^}]*github\.event\.pull_request\.head\.(?:sha|ref)[^}]*\}\}/.test(ref)) || (ref === undefined && trigger === 'pull_request');
            }
          }
        }
        if (step.run !== undefined) {
          if (untrustedCheckout) runsUntrusted = true;
          if (/\$\{\{[^}]*(?:github\.event\.(?:pull_request|issue|comment|review|discussion)|github\.head_ref|inputs\.)[^}]*\}\}/.test(step.run)) interpolation = true;
        }
      }
      if (actions.length > 20) throw new Error('action budget');
      const risks = checkDeveloperContext({ kind: 'github_workflow', workflow: { trigger, token_permissions: token, checks_out_untrusted_code: untrustedCheckout,
        executes_untrusted_code: runsUntrusted, exposes_secrets: secrets, interpolates_untrusted_input_in_shell: interpolation, third_party_actions: actions } });
      findings.push(...risks.map((risk) => ({ ...risk, id: `${risk.id}:${jobId}`,
        severity_basis: 'Risk inferred from parsed workflow syntax and effective declared job permissions; conditions, runtime defaults and actual execution are not verified.',
        evidence: [{ rule_id: risk.id, rule_version: 'raw-yaml-1', job_id: jobId,
          effective_token_permissions: token, untrusted_checkout_followed_by_run_or_local_action: runsUntrusted,
          secret_expression_present_in_job: secrets, shell_interpolation_present: interpolation, reference: guide,
          limitation: 'No expression/condition evaluation. A run after PR-head checkout is a possible untrusted execution path, not proof the step ran or executed the checked-out code. Repository defaults, fork approval, environments and action internals are unknown.' }] })));
    }
    return findings;
  } catch { throw new ReviewError('unsupported_workflow', 'Supply one bounded GitHub Actions YAML workflow: supported triggers pull_request/pull_request_target/push/workflow_dispatch, 1–20 explicit jobs, 1–100 steps/job and at most 20 remote actions/job. Aliases, anchors, tags, duplicate keys, matrices, reusable jobs and malformed fields are refused. No partial report.', 422); }
}

function hasSecret(value: unknown): boolean {
  return value !== undefined && /\$\{\{[^}]*\bsecrets(?:\.|\[)[^}]*\}\}/.test(JSON.stringify(value));
}
