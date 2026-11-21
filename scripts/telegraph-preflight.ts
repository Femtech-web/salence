import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { x402Client, x402HTTPClient } from '@x402/core/client';
import { readLimitedText } from '@x402/core/http';
import { ExactEvmScheme } from '@x402/evm/exact/client';
import { inspectEngineResult, inspectPaymentEvidence, selectExactChallenge } from '../src/telegraph/challenge.js';
import { TESTNET } from '../src/telegraph/testnet.js';
import { loadTestAccount, verifiedClient } from './test-wallet.js';
import { MINER_ID } from '../src/telegraph/miner-config.js';
import { decodeEventLog, parseAbi } from 'viem';
import { deeperCases } from './deeper-cases.js';
import { triageTarget, triageSmallTarget } from './triage-case.js';

async function main() {
  const args = process.argv.slice(2);
  if (args.some((arg) => !['--pay', '--own', '--benign', '--free', '--developer', '--context', '--source', '--lockfile', '--workflow', '--triage', '--triage-small'].includes(arg)) || new Set(args).size !== args.length || (args.includes('--benign') && !args.includes('--own'))) throw new Error('Usage: telegraph-preflight [--pay] [--own [--benign|--developer|--context|--source|--lockfile|--workflow|--triage|--triage-small]]');
  const pay = args.includes('--pay');
  const own = args.includes('--own');
  const benign = args.includes('--benign');
  const free = args.includes('--free');
  const developer = args.includes('--developer');
  const context = args.includes('--context');
  const deeper = args.includes('--triage-small') ? 'project-triage-small' : args.includes('--triage') ? 'project-triage' : args.includes('--source') ? 'typescript-shell' : args.includes('--lockfile') ? 'resolved-lockfile' : args.includes('--workflow') ? 'raw-workflow' : null;
  if (args.filter((arg) => ['--triage-small', '--triage', '--source', '--lockfile', '--workflow', '--developer', '--context', '--benign'].includes(arg)).length > 1 || (deeper && (!own || free))) throw Error('Choose one explicit own-Miner case.');
  if ((developer || context) && (!own || benign || (developer && context))) throw Error('Expanded cases require --own and cannot combine with --benign or each other.');
  // Explicit targeting is an integration test only, not a ranked-routing/adoption claim.
  const url = `${TESTNET.node}/engine/v1/ask${own ? `/${MINER_ID}` : ''}`;
  const developerTarget = JSON.stringify({ kind: 'agent_action', action: { operation: 'execute_process', instruction_origin: 'external_content', approval: 'unknown', impact: 'destructive', scope: 'workspace', execution: 'shell', code_origin: 'unverified_remote', data_classes: ['public'] } });
  const contextTarget = JSON.stringify({ kind: 'vulnerability_context', cves: ['CVE-2021-44228', 'CVE-2021-44906'] });
  const request = { intent: TESTNET.intent, params: { target: deeper === 'project-triage-small' ? triageSmallTarget : deeper === 'project-triage' ? triageTarget : deeper ? deeperCases.find((item) => item.name === deeper)!.target : developer ? developerTarget : context ? contextTarget : benign ? JSON.stringify(free ? { kind: 'deployment_config', config: { environment: 'test', debug: false } } : { kind: 'javascript', code: 'const value = 1;' }) : free ? 'npm:minimist@1.2.5' : 'npm:lodash@4.17.15' } };
  const registration = own ? JSON.parse(await readFile(resolve('docs/evidence/archive/miner-registration-2026-11-02.json'), 'utf8')) : null;
  if (own && !registration.registration_id) throw new Error('Own-Miner paid testing requires a confirmed registration ID.');
  let liveActivation: unknown = null;
  if (own) {
    const activeResponse = await fetch(`${TESTNET.node}/api/miners/${registration.registration_id}`, { redirect: 'error', signal: AbortSignal.timeout(30_000) });
    const active = await activeResponse.json();
    const miner = active.miner;
    if (!activeResponse.ok || !miner || miner.activation_status !== 'active'
      || String(miner.registration_id) !== String(registration.registration_id)
      || miner.yaml_hash?.replace(/^0x/, '') !== registration.yaml_sha256?.replace(/^0x/, '')) {
      throw new Error('Current registration is not active with its committed configuration; no payment attempted.');
    }
    liveActivation = { checked_at: new Date().toISOString(), registration_id: miner.registration_id, activation_status: miner.activation_status, yaml_hash: miner.yaml_hash };
  }

  const body = JSON.stringify(request);
  const requestSha256 = createHash('sha256').update(own ? `${url}\n${body}` : body).digest('hex');
  const schemaResponse = await fetch(`${TESTNET.node}/engine/v1/intents/${TESTNET.intent}`, { signal: AbortSignal.timeout(30_000), redirect: 'error' });
  if (!schemaResponse.ok) throw new Error('Live Intent schema lookup failed.');
  const schema = JSON.parse(await readLimitedText(schemaResponse, 500_000));
  if (schema.intent_name !== TESTNET.intent || schema.class !== 'judgment' || schema.request?.schema_version !== 3 || schema.response?.format_version !== 3 || schema.request?.params?.length !== 1 || schema.request.params[0]?.name !== 'target' || schema.request.params[0]?.type !== 'string') {
    throw new Error('Security Intent schema drifted; review it before purchasing.');
  }
  const quote = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signal: AbortSignal.timeout(30_000), redirect: 'error' });
  const quoteBody = await readLimitedText(quote, 100_000);
  if (quote.status !== 402) throw new Error(`Unpaid preflight returned HTTP ${quote.status}.`);
  const header = quote.headers.get('payment-required');
  if (!header) throw new Error('Payment challenge header is missing.');
  const challenge = selectExactChallenge(header, url);
  if (challenge.x402Version !== 2) throw new Error('Unsupported payment version.');
  const amount = BigInt(challenge.accepts[0]!.amount);
  const evidence = { live_activation: liveActivation, checked_at: new Date().toISOString(), chain_id: TESTNET.chainId, request_url: url, requested_miner_id: own ? MINER_ID : null, request, request_sha256: requestSha256, schema, quote_http_status: quote.status, challenge, quote_body: JSON.parse(quoteBody) };
  const evidenceFile = resolve(`docs/evidence/telegraph-security-${pay ? 'preflight' : 'quote'}${own ? `-own${benign ? '-benign' : ''}${free ? '-free' : ''}${developer ? '-developer' : ''}${context ? '-context' : ''}${deeper ? '-' + deeper : ''}` : ''}-${new Date().toISOString().slice(0, 10)}.json`);
  if (!pay) {
    await writeFile(evidenceFile, JSON.stringify({ state: 'quoted_not_paid', ...evidence }, null, 2));
    console.log(JSON.stringify({ state: 'quoted_not_paid', amount_uusdc: amount.toString(), evidence_file: evidenceFile }));
    return;
  }
  const account = await loadTestAccount();
  const publicClient = await verifiedClient();
  const balance = await publicClient.readContract({ address: TESTNET.usdc, abi: [{ type: 'function', name: 'balanceOf', stateMutability: 'view', inputs: [{ type: 'address' }], outputs: [{ type: 'uint256' }] }], functionName: 'balanceOf', args: [account.address] });
  if (balance < amount) throw new Error('Dedicated wallet has insufficient official test USDC.');
  await mkdir('.local', { recursive: true, mode: 0o700 });
  const journal = resolve(`.local/payment-${requestSha256}.json`);
  // Exclusive creation blocks a second payment for this operation, including
  // uncertain outcomes. Reconcile manually before authorizing a new operation.
  await writeFile(journal, JSON.stringify({ state: 'signing', request_sha256: requestSha256, amount_uusdc: amount.toString() }), { flag: 'wx', mode: 0o600 });
  const client = x402Client.fromConfig({
    schemes: [{ network: TESTNET.network, client: new ExactEvmScheme(account) }],
    spendControls: { allowedAssets: [{ network: TESTNET.network, asset: TESTNET.usdc, maxAmountPerPayment: TESTNET.maxCallUusdc.toString() }] },
  });
  const httpClient = new x402HTTPClient(client);
  let received: Record<string, unknown> = {};
  try {
    const payload = await client.createPaymentPayload(challenge);
    const paymentHeaders = httpClient.encodePaymentSignatureHeader(payload);
    await writeFile(journal, JSON.stringify({ state: 'payment_submitting', request_sha256: requestSha256, amount_uusdc: amount.toString() }), { mode: 0o600 });
    // Exactly one paid submission. Never log/store its reusable authorization.
    const response = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...paymentHeaders }, body, signal: AbortSignal.timeout(60_000), redirect: 'error' });
    const responseBody = JSON.parse(await readLimitedText(response, 1_000_000));
    const settlementHeader = response.headers.get('payment-response');
    const receiptHeader = response.headers.get('x-telegraph-receipt');
    const settlement = settlementHeader ? JSON.parse(Buffer.from(settlementHeader, 'base64').toString('utf8')) : null;
    const receipt = receiptHeader ? JSON.parse(Buffer.from(receiptHeader, 'base64').toString('utf8')) : null;
    received = { http_status: response.status, response: responseBody, settlement, receipt };
    // Persist the public response before waiting on chain verification. An
    // interrupted process must not lose a delivered signal/receipt and tempt
    // a second payment. Reusable authorization headers are never persisted.
    await writeFile(journal, JSON.stringify({ state: 'response_received_pending_verification', request_sha256: requestSha256, http_status: response.status }), { mode: 0o600 });
    await writeFile(evidenceFile, JSON.stringify({ state: 'response_received_pending_verification', ...evidence, payer: account.address, amount_uusdc: amount.toString(), ...received }, null, 2));

    let state = 'paid_attempt_failed_reconcile';
    let canonicalFieldsValid = false;
    let onchainVerification = null;
    if (response.ok) {
      const inspected = inspectEngineResult(responseBody, amount);
      canonicalFieldsValid = inspected.canonicalFieldsValid;
      if (receipt && settlement) {
        const accounting = inspectPaymentEvidence(receipt, settlement, account.address, amount);
        const confirmed = await publicClient.waitForTransactionReceipt({ hash: accounting.receipt.tx_hash as `0x${string}`, timeout: 60_000, retryCount: 0 });
        const transfers = confirmed.logs.filter((log) => log.address.toLowerCase() === TESTNET.usdc.toLowerCase()).flatMap((log) => {
          try {
            const transfer = decodeEventLog({ abi: parseAbi(['event Transfer(address indexed from,address indexed to,uint256 value)']), data: log.data, topics: log.topics });
            return [{ from: transfer.args.from, to: transfer.args.to, amount_uusdc: transfer.args.value.toString() }];
          } catch { return []; }
        });
        const matching = transfers.filter((t) => t.from.toLowerCase() === account.address.toLowerCase() && t.to.toLowerCase() === TESTNET.diamond.toLowerCase());
        if (confirmed.status !== 'success' || matching.reduce((sum, t) => sum + BigInt(t.amount_uusdc), 0n) !== amount) throw new Error('On-chain payment does not match the receipt.');
        onchainVerification = { checked_at: new Date().toISOString(), transaction: confirmed.transactionHash, status: confirmed.status, block_number: confirmed.blockNumber.toString(), transfers, payer_amount_matches: true };
      }
      if (own && (String(inspected.result.miner_id) !== String(MINER_ID) || (receipt && String(receipt.miner) !== String(registration.registration_id)))) throw new Error('Paid request did not identify the expected Miner.');
      state = receipt && settlement ? 'delivered_with_receipt' : 'delivered_receipt_missing_reconcile';
    }
    const outcome = { state, ...evidence, payer: account.address, amount_uusdc: amount.toString(), http_status: response.status, canonical_fields_valid: canonicalFieldsValid, settlement, receipt, response: responseBody, onchain_verification: onchainVerification, independently_verified_answer: false };
    await writeFile(journal, JSON.stringify({ state, request_sha256: requestSha256, http_status: response.status }), { mode: 0o600 });
    await writeFile(evidenceFile, JSON.stringify(outcome, null, 2));
    console.log(JSON.stringify({ state, http_status: response.status, canonical_fields_valid: canonicalFieldsValid, receipt, evidence_file: evidenceFile }));
    // Accounting success is not canonical acceptance. Preserve the settled
    // journal and evidence, but make partial conversion fail an automated gate.
    if (!response.ok || !receipt || !settlement || !canonicalFieldsValid) process.exitCode = 1;
  } catch {
    await writeFile(journal, JSON.stringify({ state: 'reconciliation_required', request_sha256: requestSha256 }), { mode: 0o600 });
    await writeFile(evidenceFile, JSON.stringify({ state: 'reconciliation_required', ...evidence, ...received, payer: account.address, amount_uusdc: amount.toString(), note: 'Signed attempt did not yield a verifiable complete outcome. Do not retry payment blindly.' }, null, 2));
    throw new Error('Paid preflight could not be fully verified; reconciliation is required before any retry.');
  }
}

main().catch((error) => {
  // Only our diagnostic messages; do not print library exception objects that
  // may contain RPC request details or signing data.
  console.error(error instanceof Error && !('details' in error) ? error.message : 'Preflight failed; inspect safe local evidence and network availability.');
  process.exitCode = 1;
});
