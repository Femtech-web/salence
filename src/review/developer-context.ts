import { z } from 'zod';
import type { Finding } from './contracts.js';

// Only normalized facts travel to the network. Never accept command text,
// credentials, repository URLs, environment values or arbitrary log payloads.
export const agentActionSchema = z.object({
  kind: z.literal('agent_action'),
  action: z.object({
    operation: z.enum(['execute_process', 'file_change', 'network_request', 'permission_change']),
    instruction_origin: z.enum(['user', 'repository', 'external_content', 'unknown']),
    approval: z.enum(['granted', 'not_granted', 'unknown']),
    impact: z.enum(['read_only', 'write', 'destructive']),
    scope: z.enum(['workspace', 'outside_workspace', 'approved_destination', 'unapproved_destination', 'unknown']),
    execution: z.enum(['none', 'argv', 'shell']),
    code_origin: z.enum(['none', 'local', 'pinned_dependency', 'unverified_remote']),
    data_classes: z.array(z.enum(['public', 'source_code', 'credential_metadata', 'secret_values'])).max(4),
  }).strict().superRefine((action, ctx) => {
    if ((action.operation === 'execute_process') !== (action.execution !== 'none')) ctx.addIssue({ code: 'custom', message: 'Execution mode must match operation.' });
    if (action.operation !== 'execute_process' && action.code_origin !== 'none') ctx.addIssue({ code: 'custom', message: 'Code origin only applies to process execution.' });
  }),
}).strict();

export const credentialMetadataSchema = z.object({
  kind: z.literal('credential_metadata'),
  credential: z.object({
    provider: z.enum(['github', 'aws', 'cloudflare', 'other']),
    environment: z.enum(['production', 'development', 'test', 'unknown']),
    privilege: z.enum(['read', 'write', 'admin', 'unknown']),
    exposure: z.enum(['public_artifact', 'shared_log', 'not_reported', 'unknown']),
    revoked: z.boolean(),
    used_by_agent: z.boolean(),
  }).strict(),
}).strict();

export const workflowSchema = z.object({
  kind: z.literal('github_workflow'),
  workflow: z.object({
    trigger: z.enum(['pull_request', 'pull_request_target', 'push', 'workflow_dispatch']),
    token_permissions: z.enum(['read_only', 'write', 'unspecified']),
    checks_out_untrusted_code: z.boolean(),
    executes_untrusted_code: z.boolean(),
    exposes_secrets: z.boolean(),
    interpolates_untrusted_input_in_shell: z.boolean(),
    third_party_actions: z.array(z.object({ reference: z.enum(['full_commit_sha', 'tag', 'branch']), privileged: z.boolean() }).strict()).max(20),
  }).strict(),
}).strict();

export type DeveloperContext = z.infer<typeof agentActionSchema> | z.infer<typeof credentialMetadataSchema> | z.infer<typeof workflowSchema>;
function risk(id: string, cwe: string, severity: Finding['severity'], paths: string[], observed: Record<string, unknown>, reference: string, remediation: string): Finding {
  return { id, aliases: [cwe], kind: 'static_rule', confidence: 'risk_indicator', severity,
    severity_basis: 'Policy risk indicated by caller-supplied normalized facts; actual permission enforcement, intent and exploitability are not independently verified.',
    evidence: [{ rule_id: id, rule_version: '1', input_paths: paths, observed, reference,
      cwe_reference: `https://cwe.mitre.org/data/definitions/${cwe.slice(4)}.html`,
      limitation: 'Supplied metadata is an assertion, not attested runtime evidence. No command, network action or credential operation was performed.' }], remediation };
}
const githubGuide = 'https://docs.github.com/en/actions/reference/security/secure-use';
const agentGuide = 'https://genai.owasp.org/llmrisk/llm062025-excessive-agency/';
export function checkDeveloperContext(target: DeveloperContext): Finding[] {
  const findings: Finding[] = [];
  if (target.kind === 'agent_action') {
    const a = target.action;
    if (a.operation === 'network_request' && a.data_classes.includes('secret_values')) findings.push(risk('AGENT-SECRET-EGRESS', 'CWE-200', 'high', ['action.operation', 'action.data_classes'], { operation: a.operation, secret_values_declared: true }, agentGuide, 'Do not transmit secret values through this action. Use a scoped credential provider or an authorized service connection; review the destination and access policy.'));
    if (a.execution === 'shell' && a.instruction_origin !== 'user') findings.push(risk('AGENT-UNTRUSTED-SHELL', 'CWE-78', 'high', ['action.execution', 'action.instruction_origin'], { execution: a.execution, instruction_origin: a.instruction_origin }, agentGuide, 'Require explicit review of the proposed operation. Treat repository/external instructions as untrusted data; prefer fixed executables with validated argument arrays and enforced permissions.'));
    if (a.operation === 'execute_process' && a.code_origin === 'unverified_remote') findings.push(risk('AGENT-REMOTE-EXECUTION', 'CWE-829', 'high', ['action.operation', 'action.code_origin'], { code_origin: a.code_origin }, agentGuide, 'Avoid executing unverified downloaded code. Verify the source, content and pinned artifact before a separate authorized execution step.'));
    if (a.impact === 'destructive' && a.approval !== 'granted') findings.push(risk('AGENT-DESTRUCTIVE-NO-APPROVAL', 'CWE-862', 'high', ['action.impact', 'action.approval'], { impact: a.impact, approval: a.approval }, agentGuide, 'Pause this operation and require specific human approval enforced by the caller before destructive changes.'));
    if (a.operation === 'file_change' && a.impact !== 'read_only' && a.scope === 'outside_workspace') findings.push(risk('AGENT-OUTSIDE-WORKSPACE-WRITE', 'CWE-732', 'high', ['action.operation', 'action.impact', 'action.scope'], { scope: a.scope, impact: a.impact }, agentGuide, 'Restrict write permissions to the project workspace. Obtain explicit authorization for any required external path.'));
    if (a.operation === 'permission_change' && a.approval !== 'granted') findings.push(risk('AGENT-PERMISSION-NO-APPROVAL', 'CWE-862', 'high', ['action.operation', 'action.approval'], { approval: a.approval }, agentGuide, 'Require explicit review and approval before changing privileges; enforce the boundary in the app or operating environment.'));
    if (a.operation === 'network_request' && a.scope === 'unapproved_destination' && a.data_classes.some((c) => c !== 'public')) findings.push(risk('AGENT-UNAPPROVED-DATA-DESTINATION', 'CWE-200', 'high', ['action.scope', 'action.data_classes'], { scope: a.scope, non_public_data_declared: true }, agentGuide, 'Require destination approval and minimize/redact data before upload. Never use a model recommendation as the enforcement boundary.'));
  } else if (target.kind === 'credential_metadata') {
    const c = target.credential;
    if (!c.revoked && ['public_artifact', 'shared_log'].includes(c.exposure)) findings.push(risk('CREDENTIAL-REPORTED-EXPOSURE', 'CWE-200', 'high', ['credential.exposure', 'credential.revoked'], { exposure: c.exposure, revoked: c.revoked, provider: c.provider }, githubGuide, 'Treat the reported credential as exposed. Use the provider account to revoke/rotate it with authorization, then check access logs and affected workloads; removing a public copy alone is insufficient.'));
    if (!c.revoked && c.used_by_agent && c.privilege === 'admin') findings.push(risk('CREDENTIAL-AGENT-ADMIN', 'CWE-250', 'high', ['credential.privilege', 'credential.used_by_agent', 'credential.revoked'], { privilege: c.privilege, used_by_agent: c.used_by_agent }, agentGuide, 'Replace agent admin access with least-privilege, task-scoped credentials and a permission boundary. Review existing authorized actions before rotation.'));
  } else {
    const w = target.workflow;
    if (w.trigger === 'pull_request_target' && w.executes_untrusted_code) findings.push(risk('CI-PR-TARGET-UNTRUSTED-EXECUTION', 'CWE-829', 'high', ['workflow.trigger', 'workflow.executes_untrusted_code'], { trigger: w.trigger, executes_untrusted_code: true }, githubGuide, 'Do not execute untrusted pull-request code in a privileged pull_request_target job. Separate untrusted build work from trusted privileged processing.'));
    if (w.executes_untrusted_code && w.exposes_secrets) findings.push(risk('CI-UNTRUSTED-CODE-SECRETS', 'CWE-200', 'high', ['workflow.executes_untrusted_code', 'workflow.exposes_secrets'], { executes_untrusted_code: true, exposes_secrets: true }, githubGuide, 'Run untrusted code without secrets; isolate privileged jobs and require protected-environment review.'));
    if (w.interpolates_untrusted_input_in_shell) findings.push(risk('CI-SHELL-INTERPOLATION', 'CWE-78', 'high', ['workflow.interpolates_untrusted_input_in_shell'], { interpolates_untrusted_input_in_shell: true }, githubGuide, 'Avoid generating shell scripts from untrusted expressions. Use a dedicated action or intermediate environment variable with correct quoting and validation.'));
    if (w.executes_untrusted_code && w.token_permissions === 'write') findings.push(risk('CI-UNTRUSTED-WRITE-TOKEN', 'CWE-250', 'high', ['workflow.token_permissions', 'workflow.executes_untrusted_code'], { token_permissions: w.token_permissions }, githubGuide, 'Give untrusted jobs read-only or no repository token permissions; isolate any necessary write operation in a trusted job.'));
    if (w.third_party_actions.some((a) => a.privileged && a.reference !== 'full_commit_sha')) findings.push(risk('CI-PRIVILEGED-UNPINNED-ACTION', 'CWE-829', 'medium', ['workflow.third_party_actions'], { privileged_unpinned_actions: w.third_party_actions.filter((a) => a.privileged && a.reference !== 'full_commit_sha').length }, githubGuide, 'Pin reviewed third-party actions to full commit SHAs and review changes before updating pins; a pin alone does not prove the action is trustworthy.'));
  }
  return findings;
}
