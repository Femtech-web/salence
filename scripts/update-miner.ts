import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createWalletClient, decodeEventLog, encodeFunctionData, http, parseAbi } from 'viem';
import type { Address, Hex } from 'viem';
import { sepolia } from 'viem/chains';
import { loadTestAccount, verifiedClient } from './test-wallet.js';
import { boundedGas } from './miner-registration.js';
import { TESTNET } from '../src/telegraph/testnet.js';
import { createMinerConfiguration, MINER_ID, MINER_SLUG, MINER_YAML_PATH } from '../src/telegraph/miner-config.js';

// Replaces registration 4938 with the Salence configuration through updateMiner on the current Diamond.
// Dry run by default: it checks ownership, hosted bytes, identity, a contract simulation and the gas policy.
// Only `--send` broadcasts, and only after every check has passed in the same run.
const ORIGIN = 'https://telegraph-evidence-security.truly-learning-app.workers.dev';
const CURRENT_REGISTRATION = 4938n;
const MIN_PRICE_UUSDC = 10_000n;
const MAX_BOND_UUSDC = 2_000_000n;
const evidenceFile = resolve('docs/evidence/salence-update-2026-11-21.json');
const tokenAbi = parseAbi(['function allowance(address,address) view returns (uint256)', 'function approve(address,uint256) returns (bool)']);
const registryAbi = parseAbi([
  'function minerBondParams() view returns (uint256,uint256,uint256,uint256,uint256)',
  'function updateMiner(uint256,string,bytes32,address,uint256,string[])',
  'event MinerRegistered(uint256 indexed registrationId,address indexed miner,string yamlUrl,bytes32 yamlHash,address feeAddress,uint256 minPriceUsdc,string[] supportedIntents)',
]);

export class UpdatePolicyError extends Error {}

type CatalogueRow = { id?: unknown; slug?: unknown; wallet_address?: unknown };

// The routing ID must belong only to the owner, and no other operator may hold the new slug.
export function assertRenameAllowed(catalogue: unknown, owner: string): void {
  if (!Array.isArray(catalogue) || catalogue.some((row) => !row || typeof row !== 'object')) throw new UpdatePolicyError('Miner catalogue shape changed.');
  const ours = (row: CatalogueRow) => typeof row.wallet_address === 'string' && row.wallet_address.toLowerCase() === owner.toLowerCase();
  const rows = catalogue as CatalogueRow[];
  if (rows.some((row) => String(row.id) === String(MINER_ID) && !ours(row))) throw new UpdatePolicyError('Routing ID is held by another operator.');
  if (rows.some((row) => row.slug === MINER_SLUG && !ours(row))) throw new UpdatePolicyError('Slug is held by another operator.');
}

async function json(url: string): Promise<unknown> {
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(60_000) });
  if (!response.ok) throw new UpdatePolicyError(`Read-only request failed with HTTP ${response.status}.`);
  return response.json();
}

async function save(fields: Record<string, unknown>) {
  let current: Record<string, unknown> = {};
  try { current = JSON.parse(await readFile(evidenceFile, 'utf8')); } catch { /* first write */ }
  await writeFile(evidenceFile, JSON.stringify({ ...current, ...fields, updated_at: new Date().toISOString() }, (_k, v) => typeof v === 'bigint' ? v.toString() : v, 2) + '\n');
}

async function run(send: boolean) {
  const account = await loadTestAccount();
  const client = await verifiedClient();

  const registration = (await json(`${TESTNET.node}/api/miners/${CURRENT_REGISTRATION}`) as { miner?: { activation_status?: string; miner_address?: string } }).miner;
  if (registration?.activation_status !== 'active' || registration.miner_address?.toLowerCase() !== account.address.toLowerCase()) {
    throw new UpdatePolicyError('Registration 4938 is not an active registration owned by this signer.');
  }

  const yamlUrl = `${ORIGIN}${MINER_YAML_PATH}`;
  const hosted = await (await fetch(yamlUrl, { redirect: 'error', signal: AbortSignal.timeout(20_000) })).text();
  const local = createMinerConfiguration(ORIGIN);
  if (hosted !== local.yaml) throw new UpdatePolicyError('Hosted Salence YAML differs from the reviewed local configuration.');
  const yamlHash = `0x${createHash('sha256').update(hosted).digest('hex')}` as Hex;

  assertRenameAllowed(await json(`${TESTNET.node}/api/miners`), account.address);

  // The current Diamond takes a fresh test-USDC bond on update. Approve exactly that amount, never more.
  const wallet = createWalletClient({ account, chain: sepolia, transport: http(TESTNET.rpc, { timeout: 15_000, retryCount: 0 }) });
  const [bond] = await client.readContract({ address: TESTNET.diamond as Address, abi: registryAbi, functionName: 'minerBondParams' });
  if (bond <= 0n || bond > MAX_BOND_UUSDC) throw new UpdatePolicyError('Bond requirement is outside the 2-test-USDC policy.');
  const allowance = await client.readContract({ address: TESTNET.usdc as Address, abi: tokenAbi, functionName: 'allowance', args: [account.address, TESTNET.diamond as Address] });
  if (allowance < bond) {
    await save({ bond_required_uusdc: bond, allowance_uusdc: allowance, state: 'bond_approval_required' });
    if (!send) { console.log(JSON.stringify({ dry_run: 'needs_bond_approval', bond_uusdc: bond.toString() })); return; }
    const approval = await wallet.writeContract({ address: TESTNET.usdc as Address, abi: tokenAbi, functionName: 'approve', args: [TESTNET.diamond as Address, bond] });
    await save({ bond_approval_transaction: approval, state: 'bond_approval_broadcast' });
    const approved = await client.waitForTransactionReceipt({ hash: approval, timeout: 180_000 });
    if (approved.status !== 'success') throw new UpdatePolicyError('Bond approval reverted.');
    await save({ bond_approval_block: approved.blockNumber, state: 'bond_approved' });
  }

  const args = [CURRENT_REGISTRATION, yamlUrl, yamlHash, account.address, MIN_PRICE_UUSDC, [TESTNET.intent]] as const;
  await client.simulateContract({ account, address: TESTNET.diamond as Address, abi: registryAbi, functionName: 'updateMiner', args });
  const data = encodeFunctionData({ abi: registryAbi, functionName: 'updateMiner', args });
  const [estimate, fees, balance] = await Promise.all([
    client.estimateGas({ account, to: TESTNET.diamond as Address, data }),
    client.estimateFeesPerGas(),
    client.getBalance({ address: account.address }),
  ]);
  const gas = boundedGas(estimate, fees.maxFeePerGas, balance, true);
  await save({ operation: 'updateMiner', previous_registration_id: CURRENT_REGISTRATION, yaml_url: yamlUrl, yaml_sha256: yamlHash, slug: MINER_SLUG, routing_id: MINER_ID, simulation: 'passed', gas_limit: gas });
  console.log(JSON.stringify({ dry_run: 'passed', yaml_url: yamlUrl, yaml_sha256: yamlHash, gas_limit: gas.toString() }));
  if (!send) return;

  const tx = await wallet.sendTransaction({ to: TESTNET.diamond as Address, data, gas, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas });
  await save({ transaction: tx, state: 'broadcast' });
  const receipt = await client.waitForTransactionReceipt({ hash: tx, timeout: 180_000 });
  if (receipt.status !== 'success') { await save({ state: 'reverted', block: receipt.blockNumber }); throw new UpdatePolicyError('updateMiner reverted.'); }
  const registered = receipt.logs.flatMap((log) => {
    try { return [decodeEventLog({ abi: registryAbi, data: log.data, topics: log.topics })]; } catch { return []; }
  }).find((event) => event.eventName === 'MinerRegistered');
  await save({ state: 'confirmed', block: receipt.blockNumber, gas_used: receipt.gasUsed, registration_id: registered?.args.registrationId ?? null });
  console.log(JSON.stringify({ confirmed: tx, block: receipt.blockNumber.toString(), registration_id: registered?.args.registrationId?.toString() ?? 'not_in_logs' }));
}

if (import.meta.url === new URL(process.argv[1] ?? '', 'file:').href) {
  const flags = process.argv.slice(2);
  if (flags.some((f) => f !== '--send')) throw new UpdatePolicyError('Usage: update-miner [--send]');
  run(flags.includes('--send')).catch((error) => {
    const detail = (error as { shortMessage?: unknown }).shortMessage;
    console.error(error instanceof UpdatePolicyError ? error.message : `Update failed${typeof detail === 'string' ? `: ${detail}` : ''}. Check docs/evidence/salence-update-2026-11-21.json before retrying; no signing data was printed.`);
    process.exitCode = 1;
  });
}
