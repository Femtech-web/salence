import './cli-network.js';
import { constants } from 'node:fs';
import { resolve } from 'node:path';
import { lstat, mkdir, open, readFile, writeFile } from 'node:fs/promises';
import { createPublicClient, createWalletClient, formatEther, formatUnits, http, isAddress, parseGwei } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { sepolia } from 'viem/chains';
import { TESTNET } from '../src/telegraph/testnet.js';
import { assertNodeDeployment } from '../src/telegraph/challenge.js';
import { MINER_ID } from '../src/telegraph/miner-config.js';

const directory = resolve('.local');
const walletFile = resolve(directory, 'test-wallet.json');

export async function loadTestAccount() {
  const info = await lstat(walletFile);
  if (!info.isFile() || (info.mode & 0o077) !== 0) throw new Error('Test wallet must be a regular file readable only by its owner.');
  const wallet = JSON.parse(await readFile(walletFile, 'utf8'));
  if (wallet.chain_id !== TESTNET.chainId || typeof wallet.private_key !== 'string' || !/^0x[0-9a-f]{64}$/.test(wallet.private_key)) {
    throw new Error('Invalid dedicated test wallet format.');
  }
  const account = privateKeyToAccount(wallet.private_key as `0x${string}`);
  if (account.address !== wallet.address) throw new Error('Test wallet address does not match its signer.');
  return account;
}

export async function verifiedClient() {
  const client = createPublicClient({ chain: sepolia, transport: http(TESTNET.rpc, { timeout: 15_000, retryCount: 0 }) });
  if (await client.getChainId() !== TESTNET.chainId) throw new Error('RPC chain mismatch.');
  const token = await client.readContract({ address: TESTNET.diamond, abi: [{ type: 'function', name: 'usdcToken', stateMutability: 'view', inputs: [], outputs: [{ type: 'address' }] }], functionName: 'usdcToken' });
  if (!isAddress(token) || token.toLowerCase() !== TESTNET.usdc.toLowerCase()) throw new Error('Live Diamond test USDC differs from the pinned policy.');
  // A retired Diamond can still answer its getters. Require the live node's
  // unsigned payment challenge to agree before any signer can be used.
  const resource = `${TESTNET.node}/engine/v1/ask/${MINER_ID}`;
  const quote = await fetch(resource, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ intent: TESTNET.intent, params: { target: 'npm:minimist@1.2.5' } }),
    redirect: 'error', signal: AbortSignal.timeout(30_000) });
  const required = quote.headers.get('payment-required');
  void quote.body?.cancel().catch(() => {});
  if (quote.status !== 402 || !required) throw new Error('Cannot verify the live node payment destination; signing is blocked.');
  assertNodeDeployment(required, resource);
  return client;
}

async function main() {
  const command = process.argv[2];
  if (command === 'init') {
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const dir = await lstat(directory);
    if (!dir.isDirectory() || (dir.mode & 0o077) !== 0) throw new Error('Local signer directory must be owner-only.');
    try {
      const key = generatePrivateKey();
      const account = privateKeyToAccount(key);
      const file = await open(walletFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      try { await file.writeFile(JSON.stringify({ format: 1, chain_id: TESTNET.chainId, address: account.address, private_key: key })); }
      finally { await file.close(); }
    } catch (error) {
      if (!(error instanceof Error && 'code' in error && error.code === 'EEXIST')) throw error;
    }
    const account = await loadTestAccount();
    console.log(JSON.stringify({ address: account.address, chain_id: TESTNET.chainId, purpose: 'dedicated_throwaway_telegraph_h2_test_signer', private_key_displayed: false }));
    return;
  }
  if (command !== 'status' && command !== 'mint') throw new Error('Usage: test-wallet init|status|mint');
  const account = await loadTestAccount();
  const client = await verifiedClient();
  const token = TESTNET.usdc;
  if (command === 'mint') {
    const journal = resolve(directory, 'mint-attempt.json');
    const abi = [{ type: 'function', name: 'mint', stateMutability: 'nonpayable', inputs: [{ type: 'address' }, { type: 'uint256' }], outputs: [] }] as const;
    const args = [account.address, 10_000_000n] as const;
    const [, estimate, fees, balance] = await Promise.all([
      client.simulateContract({ account, address: token, abi, functionName: 'mint', args }),
      client.estimateContractGas({ account, address: token, abi, functionName: 'mint', args }),
      client.estimateFeesPerGas(), client.getBalance({ address: account.address }),
    ]);
    if (estimate > 200_000n || fees.maxFeePerGas > parseGwei('20')) throw new Error('Mint exceeds the configured testnet gas budget.');
    const gas = estimate * 12n / 10n;
    if (balance < gas * fees.maxFeePerGas) throw new Error('Insufficient Sepolia gas balance.');
    await writeFile(journal, JSON.stringify({ state: 'submitting', chain_id: TESTNET.chainId, amount_uusdc: '10000000' }), { flag: 'wx', mode: 0o600 });
    const wallet = createWalletClient({ account, chain: sepolia, transport: http(TESTNET.rpc, { timeout: 15_000, retryCount: 0 }) });
    const hash = await wallet.writeContract({ account, address: token, abi, functionName: 'mint', args, gas,
      type: 'eip1559', maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas });
    await writeFile(journal, JSON.stringify({ state: 'broadcast', transaction: hash }), { mode: 0o600 });
    const receipt = await client.waitForTransactionReceipt({ hash, timeout: 60_000, retryCount: 0 });
    const proof = { state: receipt.status, chain_id: TESTNET.chainId, payer: account.address, token, minted_test_usdc: '10', transaction: hash, block_number: receipt.blockNumber.toString(), gas_used: receipt.gasUsed.toString(), checked_at: new Date().toISOString() };
    await writeFile(journal, JSON.stringify(proof, null, 2), { mode: 0o600 });
    await writeFile(resolve('docs/evidence/archive/test-usdc-mint-2026-11-02.json'), JSON.stringify(proof, null, 2));
    console.log(JSON.stringify(proof));
    if (receipt.status !== 'success') process.exitCode = 1;
    return;
  }
  const [eth, usdc] = await Promise.all([
    client.getBalance({ address: account.address }),
    client.readContract({ address: token, abi: [{ type: 'function', name: 'balanceOf', stateMutability: 'view', inputs: [{ type: 'address' }], outputs: [{ type: 'uint256' }] }], functionName: 'balanceOf', args: [account.address] }),
  ]);
  console.log(JSON.stringify({ address: account.address, chain_id: TESTNET.chainId, sepolia_eth: formatEther(eth), test_usdc: formatUnits(usdc, 6), token, checked_at: new Date().toISOString() }));
}

// Importable signer loader; importing it must not create a wallet or run a command.
if (import.meta.url === new URL(process.argv[1] ?? '', 'file:').href) {
  main().catch(() => { console.error('Test wallet operation failed; check local file permissions, chain and RPC availability. No key was printed.'); process.exitCode = 1; });
}
