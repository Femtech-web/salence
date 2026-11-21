import './cli-network.js';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { keccak256, stringToHex } from 'viem';
import { z } from 'zod';
import { readLimitedText } from '@x402/core/http';
import { reviewReportSchema } from '../src/review/contracts.js';
import { TESTNET } from '../src/telegraph/testnet.js';
import { MINER_ID, MINER_SLUG } from '../src/telegraph/miner-config.js';

function sortJson(value: unknown): unknown {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    // Fail closed on unsupported numeric representations; the current report
    // commitment uses safe integers. Never silently round a commitment value.
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) throw new Error('Unsupported commitment number.');
    return value;
  }
  if (Array.isArray(value)) return value.map(sortJson);
  if (typeof value === 'object') return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, item]) => [key, sortJson(item)]));
  throw new Error('Unsupported commitment value.');
}

export function signalCommitment(payload: Record<string, unknown>): `0x${string}` {
  const normalized = { ...payload, ...(typeof payload.wallet_address === 'string' ? { wallet_address: payload.wallet_address.toLowerCase() } : {}) };
  const serialized = JSON.stringify(sortJson(normalized)).replace(/[<>&\u2028\u2029]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`);
  return keccak256(stringToHex(serialized));
}

const hash = z.string().regex(/^0x[0-9a-fA-F]{64}$/);
const purchaseSchema = z.object({
  state: z.literal('delivered_with_receipt'), payer: z.string(),
  request: z.object({ intent: z.literal(TESTNET.intent), params: z.object({ target: z.string() }).strict() }),
  receipt: z.object({ miner: z.string(), tx_hash: hash }),
  response: z.object({ signal_hash: hash, miner_id: z.string(), result: z.record(z.string(), z.unknown()) }),
});
const envelopeSchema = z.object({
  signal_hash: hash, kind: z.literal('direct_result'),
  signal: z.object({ signal_hash: hash, miner_slug: z.string(), subnet_id: z.string(), intent_id: z.string(), wallet_address: z.string(), tx_hash: hash }),
  payload: z.object({ intent_id: z.string(), miner_slug: z.string(), subnet_id: z.string(), wallet_address: z.string(), request: z.string(), response: z.unknown(), timestamp: z.unknown() }).passthrough(),
}).passthrough();

export function verifySignalEvidence(envelope: unknown, purchaseInput: unknown) {
  const purchase = purchaseSchema.parse(purchaseInput);
  const record = envelopeSchema.parse(envelope);
  const computed = signalCommitment(record.payload);
  if ([record.signal_hash, record.signal.signal_hash, purchase.response.signal_hash].some((value) => value.toLowerCase() !== computed)) throw new Error('Signal commitment mismatch.');
  for (const identity of [record.signal, record.payload]) {
    if (identity.miner_slug !== MINER_SLUG || identity.subnet_id !== String(MINER_ID) || identity.intent_id !== TESTNET.intent
      || identity.wallet_address.toLowerCase() !== purchase.payer.toLowerCase()) throw new Error('Signal identity does not match this purchase.');
  }
  if (purchase.response.miner_id !== String(MINER_ID) || record.signal.tx_hash.toLowerCase() !== purchase.receipt.tx_hash.toLowerCase()) throw new Error('Signal settlement or routing ID mismatch.');
  const expectedRequest = `[intent] ${TESTNET.intent} → ${JSON.stringify(purchase.request.params)}`;
  if (record.payload.request !== expectedRequest) throw new Error('Signal request differs from the purchased target.');
  const report = reviewReportSchema.parse(record.payload.response);
  const canonical = purchase.response.result;
  const same = (a: unknown, b: unknown) => JSON.stringify(sortJson(a)) === JSON.stringify(sortJson(b));
  const fields = ['verdict', 'vulnerability_count', 'issues', 'summary'] as const;
  const differences = fields.filter((field) => !same(report[field], canonical[field] ?? null));
  return {
    signal_hash: computed, commitment_verified: true,
    purchase_identity_and_request_matched: true,
    settlement_hash_matched: true,
    canonical_differences: differences,
    raw_report: report,
    limitations: ['Hash verification checks the saved response commitment, not advisory truth or exploitability.', 'Receipt validation and chain settlement verification are separate checks in the purchase evidence.', 'Unknown commitments containing non-integer/unsafe numbers are rejected rather than approximately serialized.'],
  };
}

async function main() {
  const path = process.argv[2];
  if (!path || process.argv.length !== 3) throw Error('Usage: signal-evidence PURCHASE_EVIDENCE_JSON');
  const purchase = purchaseSchema.parse(JSON.parse(await readFile(resolve(path), 'utf8')));
  const url = `${TESTNET.node}/engine/v1/signal/${purchase.response.signal_hash}`;
  const response = await fetch(url, { signal: AbortSignal.timeout(30_000), redirect: 'error' });
  if (!response.ok) throw Error(`Signal lookup returned HTTP ${response.status}.`);
  const envelope = JSON.parse(await readLimitedText(response, 2_000_000));
  const verification = verifySignalEvidence(envelope, purchase);
  const output = resolve(`docs/evidence/signal-${verification.signal_hash.slice(2)}.json`);
  await writeFile(output, JSON.stringify({ checked_at: new Date().toISOString(), source_url: url, purchase_evidence: path, verification, envelope }, null, 2) + '\n');
  console.log(JSON.stringify({ evidence_file: output, commitment_verified: true, finding_count: verification.raw_report.findings.length, canonical_differences: verification.canonical_differences }));
}
if (import.meta.url === new URL(process.argv[1] ?? '', 'file:').href) {
  main().catch((error) => { console.error(error instanceof Error ? error.message : 'Signal verification failed.'); process.exitCode = 1; });
}
