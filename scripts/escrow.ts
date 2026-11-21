import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createWalletClient, http, parseAbi } from 'viem';
import type { Address } from 'viem';
import { sepolia } from 'viem/chains';
import { loadTestAccount, verifiedClient } from './test-wallet.js';
import { TESTNET } from '../src/telegraph/testnet.js';
import { MINER_ID } from '../src/telegraph/miner-config.js';
import { createEscrowClient } from '../src/telegraph/escrow.js';
import type { EscrowEvent } from '../src/telegraph/escrow.js';

// Escrow operator CLI. Read-only unless --send is given; every write is capped and journaled.
//   status                      wallet test USDC and escrow ledger balance
//   fund <uusdc> [--send]       approve exactly <uusdc> and deposit it (at most 3 test USDC)
//   ask "<question>" [--send]   one paid ask to this Miner through the shared escrow client
const MAX_DEPOSIT_UUSDC = 3_000_000n;
const MAX_ASK_TOTAL_UUSDC = 20_000n;
const evidenceFile = resolve(`docs/evidence/escrow-${new Date().toISOString().slice(0, 10)}.json`);
const tokenAbi = parseAbi(['function balanceOf(address) view returns (uint256)', 'function approve(address,uint256) returns (bool)']);
const ledgerAbi = parseAbi(['function depositUSDC(uint256)']);

class CliError extends Error {}

async function record(entry: Record<string, unknown>) {
  let log: Record<string, unknown>[] = [];
  try { log = JSON.parse(await readFile(evidenceFile, 'utf8')); } catch { /* first entry */ }
  log.push({ ...entry, at: new Date().toISOString() });
  await writeFile(evidenceFile, JSON.stringify(log, (_k, v) => typeof v === 'bigint' ? v.toString() : v, 2) + '\n');
}

async function ledger(address: string) {
  const response = await fetch(`${TESTNET.node}/v1/ledger/account/${address.toLowerCase()}`, { redirect: 'error', signal: AbortSignal.timeout(20_000) });
  if (!response.ok) throw new CliError(`Ledger read failed with HTTP ${response.status}.`);
  return response.json() as Promise<{ deposited: string; balance: string; available: string; unbilled: string }>;
}

async function run(args: string[]) {
  const send = args.includes('--send');
  const [command = 'status', value] = args.filter((a) => a !== '--send');
  const account = await loadTestAccount();
  const client = await verifiedClient();

  if (command === 'status') {
    const usdc = await client.readContract({ address: TESTNET.usdc as Address, abi: tokenAbi, functionName: 'balanceOf', args: [account.address] });
    console.log(JSON.stringify({ wallet: account.address, wallet_test_usdc_uusdc: usdc.toString(), escrow: await ledger(account.address) }, null, 1));
    return;
  }

  if (command === 'fund') {
    if (!value || !/^[1-9][0-9]*$/.test(value) || BigInt(value) > MAX_DEPOSIT_UUSDC) throw new CliError('Usage: fund <uusdc> with 1..3000000.');
    const amount = BigInt(value);
    const usdc = await client.readContract({ address: TESTNET.usdc as Address, abi: tokenAbi, functionName: 'balanceOf', args: [account.address] });
    if (usdc < amount) throw new CliError('Wallet test USDC is below the requested deposit.');
    await client.simulateContract({ account, address: TESTNET.usdc as Address, abi: tokenAbi, functionName: 'approve', args: [TESTNET.diamond as Address, amount] });
    console.log(JSON.stringify({ dry_run: 'passed', deposit_uusdc: amount.toString(), diamond: TESTNET.diamond }));
    if (!send) return;
    const wallet = createWalletClient({ account, chain: sepolia, transport: http(TESTNET.rpc, { timeout: 15_000, retryCount: 0 }) });
    const approval = await wallet.writeContract({ address: TESTNET.usdc as Address, abi: tokenAbi, functionName: 'approve', args: [TESTNET.diamond as Address, amount] });
    if ((await client.waitForTransactionReceipt({ hash: approval, timeout: 180_000 })).status !== 'success') throw new CliError('Approval reverted.');
    await client.simulateContract({ account, address: TESTNET.diamond as Address, abi: ledgerAbi, functionName: 'depositUSDC', args: [amount] });
    const deposit = await wallet.writeContract({ address: TESTNET.diamond as Address, abi: ledgerAbi, functionName: 'depositUSDC', args: [amount] });
    const receipt = await client.waitForTransactionReceipt({ hash: deposit, timeout: 180_000 });
    if (receipt.status !== 'success') throw new CliError('Deposit reverted.');
    await record({ operation: 'escrow_deposit', amount_uusdc: amount, approval, deposit, block: receipt.blockNumber });
    console.log(JSON.stringify({ deposited_uusdc: amount.toString(), deposit, block: receipt.blockNumber.toString() }));
    return;
  }

  if (command === 'ask') {
    if (!value) throw new CliError('Usage: ask "<question>" [--send]');
    const path = `/engine/v1/ask/${MINER_ID}`;
    const body = { intent: TESTNET.intent, params: { target: value } };
    if (!send) { console.log(JSON.stringify({ dry_run: 'would_pay', path, body, cap_uusdc: MAX_ASK_TOTAL_UUSDC.toString() })); return; }
    const events: EscrowEvent[] = [];
    const escrow = createEscrowClient({
      policy: { node: TESTNET.node, network: TESTNET.network, diamond: TESTNET.diamond, maxCallUusdc: TESTNET.maxCallUusdc },
      signer: { address: account.address, signMessage: (message) => account.signMessage({ message }) },
      maxTotalUusdc: MAX_ASK_TOTAL_UUSDC, journal: async (event) => { events.push(event); },
    });
    const result = await escrow.ask(path, body);
    const answer = result.status === 'delivered' ? result.body as { miner_id?: unknown; result?: { verdict?: unknown; summary?: unknown }; result_shape?: unknown; signal_hash?: unknown } : null;
    await record({ operation: 'escrow_ask', path, question: value, status: result.status, events,
      ...(result.status === 'delivered' ? { receipt: result.receipt, miner_id: answer?.miner_id, result_shape: answer?.result_shape, signal_hash: answer?.signal_hash, verdict: answer?.result?.verdict } : {}),
      ...(result.status === 'refused' ? { reason: result.reason } : {}), ...(result.status === 'failed' ? { http_status: result.httpStatus } : {}) });
    console.log(JSON.stringify({ status: result.status, ...(result.status === 'delivered' ? { receipt_hash: result.receipt.receipt_hash, epoch_id: result.receipt.epoch_id, summary: String(answer?.result?.summary ?? '').slice(0, 240) } : result.status === 'refused' ? { reason: result.reason } : { http_status: result.httpStatus }) }, null, 1));
    return;
  }
  throw new CliError('Commands: status | fund <uusdc> [--send] | ask "<question>" [--send]');
}

if (import.meta.url === new URL(process.argv[1] ?? '', 'file:').href) {
  run(process.argv.slice(2)).catch((error) => {
    const detail = (error as { shortMessage?: unknown }).shortMessage;
    console.error(error instanceof CliError || error?.name === 'EscrowPolicyError' ? error.message : `Escrow operation failed${typeof detail === 'string' ? `: ${detail}` : ''}; no signing data was printed.`);
    process.exitCode = 1;
  });
}
