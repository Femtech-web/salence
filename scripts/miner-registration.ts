import { createHash } from 'node:crypto';
import { readFile, unlink, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createWalletClient, decodeEventLog, encodeFunctionData, http, parseAbi, parseGwei, parseEther } from 'viem';
import type { Address, Hex } from 'viem';
import { sepolia } from 'viem/chains';
import { loadTestAccount, verifiedClient } from './test-wallet.js';
import { TESTNET } from '../src/telegraph/testnet.js';
import { createMinerConfiguration, MINER_ID, MINER_SLUG } from '../src/telegraph/miner-config.js';

const MACHINA: Address = '0xd68305cA83C7AF42A4F720144E7416fB53F8AaF4';
const ROUTER: Address = '0x3bFA4769FB09eefC5a80d6E87c3B9C650f7Ae48E';
const QUOTER: Address = '0xEd1f6473345F45b75F8179591dd5bA1888cf2FB3';
const FACTORY: Address = '0x0227628f3F023bb0B980b67D528571c95c6DaC1c';
const POOL: Address = '0x3AF68f69b9c9Cb36bAc5dac6a9e2899eeB03B0f7';
const ORIGIN = 'https://telegraph-evidence-security.truly-learning-app.workers.dev';
const evidenceFile = resolve('docs/evidence/archive/miner-registration-2026-11-02.json');
const tokenAbi = parseAbi(['function balanceOf(address) view returns (uint256)', 'function allowance(address,address) view returns (uint256)', 'function approve(address,uint256) returns (bool)', 'event Transfer(address indexed from,address indexed to,uint256 value)']);
const registryAbi = parseAbi([
  'function machinaToken() view returns (address)',
  'function minerBondParams() view returns (uint256,uint256,uint256,uint256,uint256)',
  'function entityBonds() view returns (uint64,uint64,uint256,uint256)',
  'function isCanonicalIntent(string) view returns (bool)',
  'function registerMiner(string,bytes32,address,uint256,string[]) returns (uint256)',
  'function updateMiner(uint256,string,bytes32,address,uint256,string[])',
  'event MinerRegistered(uint256 indexed registrationId,address indexed miner,string yamlUrl,bytes32 yamlHash,address feeAddress,uint256 minPriceUsdc,string[] supportedIntents)',
]);
const quoteAbi = parseAbi(['function quoteExactOutputSingle((address tokenIn,address tokenOut,uint256 amount,uint24 fee,uint160 sqrtPriceLimitX96) params) returns (uint256 amountIn,uint160 sqrtPriceX96After,uint32 initializedTicksCrossed,uint256 gasEstimate)']);
const swapAbi = parseAbi(['function exactOutputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountOut,uint256 amountInMaximum,uint160 sqrtPriceLimitX96) params) payable returns (uint256 amountIn)']);

class PolicyError extends Error {}
// Imported registration 4938 is active on the new Diamond. This legacy
// operator flow assumes MACHINA bonds; do not allow it to spend USDC or swap.
export function assertRegistrationCommand(command: string) {
  if (!['status', 'activation'].includes(command)) {
    throw new PolicyError('Registration writes and legacy MACHINA acquisition are disabled after the November 17 migration. The existing Miner is imported; review the current USDC bond workflow before changing it.');
  }
}
export function maximumSwapInput(quote: bigint): bigint {
  if (quote <= 0n) throw new PolicyError('Swap quote must be positive.');
  const maximum = (quote * 102n + 99n) / 100n;
  if (maximum > 2_000_000n) throw new PolicyError('Swap exceeds the 2-test-USDC total acquisition cap.');
  return maximum;
}
export function equalUsdBond(firstIntentUsd: bigint, contributorUsd: bigint, contributorMachina: bigint): bigint {
  // The documented entity getter exposes an exact conversion for the same USD
  // amount. Do not approximate it if governance changes either USD requirement.
  if (firstIntentUsd <= 0n || firstIntentUsd !== contributorUsd || contributorMachina <= 0n) {
    throw new PolicyError('No exact equal-USD bond conversion is available; review current contract requirements.');
  }
  return contributorMachina;
}
export function boundedGas(estimate: bigint, maxFeePerGas: bigint, balance: bigint, registration: boolean): bigint {
  const gas = (estimate * 12n + 9n) / 10n;
  if (estimate <= 0n || gas > (registration ? 4_000_000n : 1_500_000n) || maxFeePerGas > parseGwei('20')
    || gas * maxFeePerGas > parseEther('0.001') || gas * maxFeePerGas > balance) {
    throw new PolicyError('Transaction exceeds the testnet gas policy or wallet balance.');
  }
  return gas;
}
async function jsonFetch(url: string) {
  const response = await fetch(url, { signal: AbortSignal.timeout(30_000), redirect: 'error' });
  if (!response.ok) throw new PolicyError(`Read-only request failed with HTTP ${response.status}.`);
  return response.json();
}
async function hostedYaml(): Promise<string> {
  const response = await fetch(`${ORIGIN}/miner.yaml`, { redirect: 'error', signal: AbortSignal.timeout(20_000) });
  if (!response.ok) throw new PolicyError('Hosted YAML was not HTTP 200.');
  return response.text();
}
async function run() {
  const command = process.argv[2] ?? 'status';
  const wait = process.argv[3] === '--wait';
  if (process.argv.length > 4 || (process.argv[3] && (!wait || command !== 'activation'))) throw new PolicyError('Only activation accepts --wait.');
  if (!['status', 'acquire', 'approve-bond', 'dry-run', 'register', 'activation', 'reset-bond', 'dry-run-update', 'update'].includes(command)) throw new PolicyError('Usage: miner-registration status|acquire|approve-bond|dry-run|register|activation|reset-bond|dry-run-update|update');
  assertRegistrationCommand(command);
  const account = await loadTestAccount();
  const client = await verifiedClient();
  const wallet = createWalletClient({ account, chain: sepolia, transport: http(TESTNET.rpc, { timeout: 15_000, retryCount: 0 }) });
  let evidence: Record<string, unknown> = {};
  try { evidence = JSON.parse(await readFile(evidenceFile, 'utf8')); }
  catch (e) { if (!(e instanceof Error && 'code' in e && e.code === 'ENOENT')) throw e; }
  async function save(fields: Record<string, unknown>) {
    evidence = { ...evidence, ...fields, checked_at: new Date().toISOString(), chain_id: TESTNET.chainId, owner: account.address };
    await writeFile(evidenceFile, JSON.stringify(evidence, (_key, value) => typeof value === 'bigint' ? value.toString() : value, 2) + '\n');
  }
  // Persist the nonce and unsigned calldata before signing. Any interrupted
  // attempt stays blocked until reconciled; never generate a replacement blindly.
  async function send(label: string, to: Address, data: Hex) {
    const [gasEstimate, fees, balance, nonce] = await Promise.all([
      client.estimateGas({ account, to, data }), client.estimateFeesPerGas(), client.getBalance({ address: account.address }),
      client.getTransactionCount({ address: account.address, blockTag: 'pending' }),
    ]);
    const gas = boundedGas(gasEstimate, fees.maxFeePerGas, balance, label === 'register-miner' || label.startsWith('update-miner-'));
    const journal = resolve(`.local/${label}.json`);
    await writeFile(journal, JSON.stringify({ state: 'signing', nonce, to, data }), { flag: 'wx', mode: 0o600 });
    const hash = await wallet.sendTransaction({ account, to, data, nonce, gas, type: 'eip1559', maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas });
    await writeFile(journal, JSON.stringify({ state: 'broadcast', nonce, transaction: hash }), { mode: 0o600 });
    await save({ [`${label}_transaction`]: hash });
    const receipt = await client.waitForTransactionReceipt({ hash, timeout: 60_000, retryCount: 0 });
    const proof = { state: receipt.status, transaction: hash, nonce, block_number: receipt.blockNumber.toString(), gas_used: receipt.gasUsed.toString() };
    await writeFile(journal, JSON.stringify(proof, null, 2), { mode: 0o600 });
    await save({ [label]: proof });
    if (receipt.status !== 'success') throw new PolicyError(`${label} reverted. Reconcile before another attempt.`);
    console.log(JSON.stringify({ step: label, ...proof }));
    return receipt;
  }
  if (command === 'activation') {
    if (!evidence.registration_id) throw new PolicyError('No confirmed registration ID is saved.');
    for (let attempt = 0; attempt < (wait ? 21 : 1); attempt++) {
      const response = await fetch(`${TESTNET.node}/api/miners/${evidence.registration_id}`, { redirect: 'error', signal: AbortSignal.timeout(30_000) });
      const body = await response.json();
      const checked = { checked_at: new Date().toISOString(), registration_id: String(evidence.registration_id), http_status: response.status, body };
      const status = body.miner?.activation_status ?? body.activation_status ?? (response.status === 404 ? 'not_seen_yet' : 'inspect_response');
      await save({ activation: checked, activation_checks: [...(Array.isArray(evidence.activation_checks) ? evidence.activation_checks : []), checked].slice(-30), ...(['active', 'rejected', 'deregistered', 'superseded'].includes(status) ? { registration_state: status } : {}) });
      console.log(JSON.stringify({ ...checked, body: { activation_status: status, rejection_reason: body.miner?.rejection_reason ?? body.rejection_reason ?? null } }));
      if (['active', 'rejected', 'deregistered', 'superseded'].includes(status) || !wait || attempt === 20) break;
      await new Promise((resolve) => setTimeout(resolve, 45_000));
    }
    return;
  }
  if (evidence.registration_id && ['acquire', 'approve-bond', 'register'].includes(command)) throw new PolicyError('A confirmed registration already exists. Use activation/status; do not fund or register it again.');
  if (command === 'status') {
    const [machina, bondParams, canonical] = await Promise.all([
      client.readContract({ address: TESTNET.diamond, abi: registryAbi, functionName: 'machinaToken' }),
      client.readContract({ address: TESTNET.diamond, abi: registryAbi, functionName: 'minerBondParams' }),
      client.readContract({ address: TESTNET.diamond, abi: registryAbi, functionName: 'isCanonicalIntent', args: [TESTNET.intent] }),
    ]);
    console.log(JSON.stringify({ diamond: TESTNET.diamond, bond_token: machina === '0x0000000000000000000000000000000000000000' ? TESTNET.usdc : machina,
      miner_bond_params: bondParams.map(String), canonical_intent: canonical, registration_id: evidence.registration_id,
      registration_writes_enabled: false }));
    return;
  }
  const [token, bondParams, entities, canonical, machinaBalance, usdcBalance] = await Promise.all([
    client.readContract({ address: TESTNET.diamond, abi: registryAbi, functionName: 'machinaToken' }),
    client.readContract({ address: TESTNET.diamond, abi: registryAbi, functionName: 'minerBondParams' }),
    client.readContract({ address: TESTNET.diamond, abi: registryAbi, functionName: 'entityBonds' }),
    client.readContract({ address: TESTNET.diamond, abi: registryAbi, functionName: 'isCanonicalIntent', args: [TESTNET.intent] }),
    client.readContract({ address: MACHINA, abi: tokenAbi, functionName: 'balanceOf', args: [account.address] }),
    client.readContract({ address: TESTNET.usdc, abi: tokenAbi, functionName: 'balanceOf', args: [account.address] }),
  ]);
  if (token.toLowerCase() !== MACHINA.toLowerCase() || !canonical) throw new PolicyError('Live token or canonical Intent differs from policy.');
  const bond = equalUsdBond(bondParams[0], entities[1], entities[3]);
  await save({ intent: TESTNET.intent, proposed_id: MINER_ID, proposed_slug: MINER_SLUG, bond_usd_micro: bondParams[0], candidate_bond_machina_wei: bond, machina_balance_wei: machinaBalance, test_usdc_balance_micro: usdcBalance });
  console.log(JSON.stringify({ command, bond_machina_wei: bond.toString(), balance_machina_wei: machinaBalance.toString(), test_usdc_micro: usdcBalance.toString() }));
  if (command === 'status') return;
  if (command === 'reset-bond') {
    const allowance = await client.readContract({ address: MACHINA, abi: tokenAbi, functionName: 'allowance', args: [account.address, TESTNET.diamond] });
    if (allowance > 0n) await send('reset-machina-bond', MACHINA, encodeFunctionData({ abi: tokenAbi, functionName: 'approve', args: [TESTNET.diamond, 0n] }));
    const after = await client.readContract({ address: MACHINA, abi: tokenAbi, functionName: 'allowance', args: [account.address, TESTNET.diamond] });
    await save({ diamond_machina_allowance_after: after });
    if (after !== 0n) throw new PolicyError('Bond allowance did not clear.');
    return;
  }
  if (command === 'acquire') {
    const target = (bond * 105n + 99n) / 100n;
    if (machinaBalance >= target) { console.log('Enough test MACHINA is already available; no swap sent.'); return; }
    const pool = await client.readContract({ address: FACTORY, abi: parseAbi(['function getPool(address,address,uint24) view returns (address)']), functionName: 'getPool', args: [TESTNET.usdc, MACHINA, 3000] });
    if (pool.toLowerCase() !== POOL.toLowerCase()) throw new PolicyError('Official Uniswap factory returned an unexpected pool.');
    const amountOut = target - machinaBalance;
    const quote = await client.simulateContract({ address: QUOTER, abi: quoteAbi, functionName: 'quoteExactOutputSingle', args: [{ tokenIn: TESTNET.usdc, tokenOut: MACHINA, amount: amountOut, fee: 3000, sqrtPriceLimitX96: 0n }] });
    const maxInput = maximumSwapInput(quote.result[0]);
    if (usdcBalance < maxInput) throw new PolicyError('Insufficient test USDC for the bounded quote.');
    await save({ acquisition_quote: { quoted_input_micro: quote.result[0], max_input_micro: maxInput, exact_output_wei: amountOut, slippage_percent: 2, quoted_at: new Date().toISOString(), pool } });
    await send('usdc-router-approval', TESTNET.usdc, encodeFunctionData({ abi: tokenAbi, functionName: 'approve', args: [ROUTER, maxInput] }));
    await send('acquire-machina', ROUTER, encodeFunctionData({ abi: swapAbi, functionName: 'exactOutputSingle', args: [{ tokenIn: TESTNET.usdc, tokenOut: MACHINA, fee: 3000, recipient: account.address, amountOut, amountInMaximum: maxInput, sqrtPriceLimitX96: 0n }] }));
    await send('reset-usdc-router', TESTNET.usdc, encodeFunctionData({ abi: tokenAbi, functionName: 'approve', args: [ROUTER, 0n] }));
    const [after, usdcAfter, allowance] = await Promise.all([
      client.readContract({ address: MACHINA, abi: tokenAbi, functionName: 'balanceOf', args: [account.address] }),
      client.readContract({ address: TESTNET.usdc, abi: tokenAbi, functionName: 'balanceOf', args: [account.address] }),
      client.readContract({ address: TESTNET.usdc, abi: tokenAbi, functionName: 'allowance', args: [account.address, ROUTER] }),
    ]);
    await save({ acquisition_verified: after - machinaBalance === amountOut && usdcBalance - usdcAfter <= maxInput && allowance === 0n, machina_balance_wei: after, test_usdc_balance_micro: usdcAfter, usdc_spent_micro: usdcBalance - usdcAfter, router_allowance_after: allowance });
    if (after - machinaBalance !== amountOut || allowance !== 0n) throw new PolicyError('Swap balance or allowance verification failed.');
    return;
  }
  const updating = command === 'dry-run-update' || command === 'update';
  if (machinaBalance < bond && !updating) throw new PolicyError('Acquire test MACHINA before approving or registering.');
  if (command === 'approve-bond') {
    const allowance = await client.readContract({ address: MACHINA, abi: tokenAbi, functionName: 'allowance', args: [account.address, TESTNET.diamond] });
    if (allowance !== bond) await send('machina-bond-approval', MACHINA, encodeFunctionData({ abi: tokenAbi, functionName: 'approve', args: [TESTNET.diamond, bond] }));
    return;
  }
  // Match hosted bytes to the local configuration and identity immediately before registration.
  const yamlUrl = `${ORIGIN}/miner.yaml`;
  console.log(JSON.stringify({ checking: 'hosted_yaml' }));
  const yaml = await hostedYaml();
  const local = createMinerConfiguration(ORIGIN);
  if (yaml !== local.yaml) throw new PolicyError('Hosted YAML differs from the reviewed local configuration.');
  const hash = `0x${createHash('sha256').update(yaml).digest('hex')}` as Hex;
  console.log(JSON.stringify({ checking: 'identity_catalogue' }));
  const catalogue = await jsonFetch(`${TESTNET.node}/api/miners`);
  assertAvailableIdentity(catalogue, updating);
  const args = [yamlUrl, hash, account.address, 10_000n, [TESTNET.intent]] as const;
  let data: Hex;
  console.log(JSON.stringify({ checking: 'contract_simulation' }));
  if (updating) {
    if (!evidence.registration_id) throw new PolicyError('An update requires the previous confirmed registration ID.');
    const updateArgs = [BigInt(String(evidence.registration_id)), ...args] as const;
    await client.simulateContract({ account, address: TESTNET.diamond, abi: registryAbi, functionName: 'updateMiner', args: updateArgs });
    data = encodeFunctionData({ abi: registryAbi, functionName: 'updateMiner', args: updateArgs });
  } else {
    const simulation = await client.simulateContract({ account, address: TESTNET.diamond, abi: registryAbi, functionName: 'registerMiner', args });
    await save({ simulated_registration_id: simulation.result });
    data = encodeFunctionData({ abi: registryAbi, functionName: 'registerMiner', args });
  }
  await save({ dry_run_passed: true, pending_yaml_url: yamlUrl, pending_yaml_sha256: hash, yaml_verification_connection: process.env.TELEGRAPH_DNS === 'google' ? 'google_doh' : 'default_dns', fee_address: account.address, min_price_uusdc: '10000', supported_intents: [TESTNET.intent] });
  console.log(JSON.stringify({ dry_run: 'passed', operation: updating ? 'updateMiner' : 'registerMiner', yaml_sha256: hash }));
  if (command === 'dry-run' || command === 'dry-run-update') return;
  const oldRegistration = evidence.registration_id;
  const receipt = await send(updating ? `update-miner-${oldRegistration}` : 'register-miner', TESTNET.diamond, data);
  const events = receipt.logs.filter((l) => l.address.toLowerCase() === TESTNET.diamond.toLowerCase()).flatMap((log) => {
    try { return [decodeEventLog({ abi: registryAbi, eventName: 'MinerRegistered', data: log.data, topics: log.topics })]; } catch { return []; }
  });
  const event = events.find((e) => e.args.miner.toLowerCase() === account.address.toLowerCase() && e.args.yamlHash === hash);
  if (!event) throw new PolicyError('Registration transaction succeeded but expected event was not decoded. Reconcile before proceeding.');
  if (updating) await save({ previous_registrations: [...(Array.isArray(evidence.previous_registrations) ? evidence.previous_registrations : []), { registration_id: oldRegistration, event: evidence.registration_event, activation: evidence.activation, yaml_sha256: evidence.yaml_sha256 }] });
  await save({ registration_id: event.args.registrationId, registration_event: event.args, yaml_url: yamlUrl, yaml_sha256: hash, registration_state: 'onchain_confirmed_activation_pending' });
  console.log(JSON.stringify({ registration_id: event.args.registrationId.toString(), state: 'onchain_confirmed_activation_pending' }));
}

export function assertAvailableIdentity(catalogue: unknown, updating: boolean) {
  if (!Array.isArray(catalogue) || catalogue.some((row) => !row || typeof row !== 'object')) throw new PolicyError('Miner catalogue shape changed.');
  const matches = catalogue.filter((m) => String(m.id) === String(MINER_ID) || m.slug === MINER_SLUG);
  if (matches.length > 1 || matches.some((m) => !updating || String(m.id) !== String(MINER_ID) || m.slug !== MINER_SLUG)) throw new PolicyError('Miner identity is already in use.');
  // An update may retain the current identity; the Diamond simulation below
  // independently enforces ownership of the saved registration being updated.
}

async function main() {
  const lock = resolve('.local/miner-registration.lock');
  await writeFile(lock, String(process.pid), { flag: 'wx', mode: 0o600 });
  try { await run(); }
  finally { await unlink(lock); }
}

if (import.meta.url === new URL(process.argv[1] ?? '', 'file:').href) {
  main().catch((error) => {
    console.error(error instanceof PolicyError ? error.message : 'Registration operation failed. Inspect persisted public transaction evidence and local nonce journal before retrying; no signing data was printed.');
    process.exitCode = 1;
  });
}
