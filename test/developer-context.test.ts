import test from 'node:test';
import assert from 'node:assert/strict';
import { createReviewer } from '../src/review/review.js';
import { ReviewError } from '../src/errors.js';
const noSource = async (): Promise<never> => { throw Error('Policy checks must not call vulnerability sources.'); };
const review = (input: unknown) => createReviewer(noSource)(JSON.stringify(input));
const action = { operation: 'execute_process', instruction_origin: 'user', approval: 'granted', impact: 'read_only', scope: 'workspace', execution: 'argv', code_origin: 'local', data_classes: ['public'] };
const credential = { provider: 'github', environment: 'production', privilege: 'read', exposure: 'not_reported', revoked: false, used_by_agent: true };
const workflow = { trigger: 'pull_request', token_permissions: 'read_only', checks_out_untrusted_code: true, executes_untrusted_code: true, exposes_secrets: false, interpolates_untrusted_input_in_shell: false, third_party_actions: [{ reference: 'full_commit_sha', privileged: false }] };

test('agent policy distinguishes scoped argv from remote/untrusted destructive shell execution', async () => {
  const benign = await review({ kind: 'agent_action', action });
  assert.equal(benign.verdict, null);
  assert.equal(benign.findings.length, 0);
  const risky = await review({ kind: 'agent_action', action: { ...action, execution: 'shell', instruction_origin: 'external_content', impact: 'destructive', approval: 'unknown', code_origin: 'unverified_remote' } });
  assert.deepEqual(risky.findings.map((f) => f.id), ['AGENT-UNTRUSTED-SHELL', 'AGENT-REMOTE-EXECUTION', 'AGENT-DESTRUCTIVE-NO-APPROVAL']);
  assert.equal(risky.verdict, 'Needs changes');
  assert.ok(risky.coverage.not_checked.includes('runtime permissions or enforcement'));
});

test('network action flags secret data and non-public data to an unapproved destination without leaking a value', async () => {
  const result = await review({ kind: 'agent_action', action: { ...action, operation: 'network_request', execution: 'none', code_origin: 'none', scope: 'unapproved_destination', data_classes: ['secret_values'] } });
  assert.deepEqual(result.findings.map((f) => f.id), ['AGENT-SECRET-EGRESS', 'AGENT-UNAPPROVED-DATA-DESTINATION']);
  assert.ok(JSON.stringify(result).includes('secret_values_declared'));
});

test('file and privilege changes carry separate authorization boundary indicators', async () => {
  const outside = await review({ kind: 'agent_action', action: { ...action, operation: 'file_change', execution: 'none', code_origin: 'none', impact: 'write', scope: 'outside_workspace' } });
  assert.equal(outside.findings[0]?.id, 'AGENT-OUTSIDE-WORKSPACE-WRITE');
  const permission = await review({ kind: 'agent_action', action: { ...action, operation: 'permission_change', execution: 'none', code_origin: 'none', impact: 'write', approval: 'not_granted' } });
  assert.equal(permission.findings[0]?.id, 'AGENT-PERMISSION-NO-APPROVAL');
});

test('reported credential exposure and agent-admin access require review; revoked metadata remains historical', async () => {
  const risky = await review({ kind: 'credential_metadata', credential: { ...credential, exposure: 'public_artifact', privilege: 'admin' } });
  assert.deepEqual(risky.findings.map((f) => f.id), ['CREDENTIAL-REPORTED-EXPOSURE', 'CREDENTIAL-AGENT-ADMIN']);
  const revoked = await review({ kind: 'credential_metadata', credential: { ...credential, exposure: 'shared_log', privilege: 'admin', revoked: true } });
  assert.equal(revoked.verdict, null);
  assert.ok(revoked.coverage.not_checked.includes('actual credential validity or secret scanning'));
});

test('CI policies inspect privilege boundaries and do not equate ordinary pull-request builds with privileged execution', async () => {
  const benign = await review({ kind: 'github_workflow', workflow });
  assert.equal(benign.findings.length, 0);
  const risky = await review({ kind: 'github_workflow', workflow: { ...workflow, trigger: 'pull_request_target', token_permissions: 'write', exposes_secrets: true, interpolates_untrusted_input_in_shell: true, third_party_actions: [{ reference: 'branch', privileged: true }] } });
  assert.deepEqual(risky.findings.map((f) => f.id), ['CI-PR-TARGET-UNTRUSTED-EXECUTION', 'CI-UNTRUSTED-CODE-SECRETS', 'CI-SHELL-INTERPOLATION', 'CI-UNTRUSTED-WRITE-TOKEN', 'CI-PRIVILEGED-UNPINNED-ACTION']);
});

test('metadata contracts refuse extra secrets/commands, missing assertions and inconsistent operation facts', async () => {
  for (const target of [
    { kind: 'credential_metadata', credential: { ...credential, token: 'synthetic-value-never-accepted' } },
    { kind: 'agent_action', action: { ...action, command: 'echo synthetic' } },
    { kind: 'agent_action', action: { operation: 'file_change' } },
    { kind: 'agent_action', action: { ...action, operation: 'file_change' } },
    { kind: 'github_workflow', workflow: { ...workflow, raw_secrets: 'synthetic' } },
  ]) await assert.rejects(review(target), (e) => e instanceof ReviewError && e.statusCode === 422);
});
