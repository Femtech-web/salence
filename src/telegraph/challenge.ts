import { PaymentRequiredSchema } from '@x402/core/schemas';
import { z } from 'zod';
import { TESTNET } from './testnet.js';
import { MINER_ID } from './miner-config.js';

const offerSchema = z.object({
  scheme: z.literal('exact'), network: z.literal(TESTNET.network),
  amount: z.string().regex(/^[1-9][0-9]*$/),
  asset: z.string(), payTo: z.string(),
  maxTimeoutSeconds: z.number().int().min(1).max(120),
  extra: z.object({ name: z.literal('USD Coin'), version: z.literal('2') }).strict(),
}).strict();

// Deployment identity only. Accepting a node's escrow destination here does
// not authorize escrow signing, a deposit or an exact-payment fallback.
export function assertNodeDeployment(header: string, resourceUrl: string) {
  if (header.length > 64_000) throw new Error('Payment challenge is too large.');
  const raw = z.object({ x402Version: z.literal(2), resource: z.object({ url: z.literal(resourceUrl) }),
    accepts: z.array(z.object({ scheme: z.enum(['exact', 'escrow']), network: z.string(), payTo: z.string(), asset: z.string().optional() }).passthrough()).max(20),
  }).passthrough().parse(JSON.parse(Buffer.from(header, 'base64').toString('utf8')));
  if (![`${TESTNET.node}/engine/v1/ask`, `${TESTNET.node}/engine/v1/ask/${MINER_ID}`].includes(resourceUrl)
    || !raw.accepts.some((offer) => offer.network === TESTNET.network && offer.payTo.toLowerCase() === TESTNET.diamond.toLowerCase()
      && (offer.scheme === 'escrow' || offer.asset?.toLowerCase() === TESTNET.usdc.toLowerCase()))) {
    throw new Error('Live node and pinned deployment disagree; signing is blocked.');
  }
}

export function selectExactChallenge(header: string, resourceUrl: string) {
  if (header.length > 64_000) throw new Error('Payment challenge is too large.');
  const raw = z.object({ x402Version: z.literal(2), resource: z.object({ url: z.string() }).passthrough(), accepts: z.array(z.unknown()).max(20) }).passthrough()
    .parse(JSON.parse(Buffer.from(header, 'base64').toString('utf8')));
  const allowedResources = [`${TESTNET.node}/engine/v1/ask`, `${TESTNET.node}/engine/v1/ask/${MINER_ID}`];
  if (raw.resource.url !== resourceUrl || !allowedResources.includes(resourceUrl)) throw new Error('Unexpected payment resource.');
  for (const candidate of raw.accepts) {
    const parsed = offerSchema.safeParse(candidate);
    if (!parsed.success) continue;
    const offer = parsed.data;
    if (offer.asset.toLowerCase() !== TESTNET.usdc.toLowerCase() || offer.payTo.toLowerCase() !== TESTNET.diamond.toLowerCase()) continue;
    if (BigInt(offer.amount) > TESTNET.maxCallUusdc) throw new Error('Quote exceeds the 0.05 test-USDC per-call cap.');
    // Include only the validated exact offer. Do not carry unrequested extensions
    // or escrow alternatives into the signer.
    const challenge = { x402Version: 2 as const, resource: { url: raw.resource.url }, accepts: [offer] };
    PaymentRequiredSchema.parse(challenge);
    return challenge;
  }
  throw new Error('No policy-compatible Sepolia test-USDC offer.');
}

const resultSchema = z.object({
  miner_id: z.union([z.string().min(1), z.number().int().nonnegative()]),
  intent: z.literal(TESTNET.intent),
  result: z.unknown(), result_shape: z.enum(['intent', 'raw']),
  cost_usd: z.number().finite().nonnegative(),
  signal_hash: z.string().regex(/^(0x)?[a-fA-F0-9]{64}$/),
}).passthrough();

export function inspectEngineResult(body: unknown, quotedUusdc: bigint) {
  const result = resultSchema.parse(body);
  if (Math.round(result.cost_usd * 1_000_000) !== Number(quotedUusdc)) throw new Error('Result cost differs from the signed quote.');
  let canonicalFieldsValid = false;
  if (result.result_shape === 'intent') {
    const fields = z.object({
      verdict: z.enum(['Secure', 'Needs changes', 'Insecure']),
      vulnerability_count: z.number().int().min(0).max(100000),
      issues: z.array(z.unknown()), summary: z.string(),
    }).safeParse(result.result).success;
    const fieldStatus = z.object({ verdict: z.literal('ok'), vulnerability_count: z.literal('ok'), issues: z.literal('ok'), summary: z.literal('ok') }).safeParse(result.field_status).success;
    canonicalFieldsValid = fields && fieldStatus && result.format_version === 3;
  }
  return { result, canonicalFieldsValid };
}

export function inspectPaymentEvidence(receipt: unknown, settlement: unknown, payer: string, quotedUusdc: bigint) {
  const hash = z.string().regex(/^0x[a-fA-F0-9]{64}$/);
  const delivered = z.object({
    receipt_hash: hash, rail: z.literal('x402'), payer: z.string(), miner: z.union([z.string().min(1), z.number().int().nonnegative()]),
    intent: z.literal(TESTNET.intent), amount_uusdc: z.string(), epoch_id: z.number().int().nonnegative(),
    settlement: z.literal('onchain'), chain: z.literal(TESTNET.network), tx_hash: hash, timestamp: z.number().int().positive(),
  }).passthrough().parse(receipt);
  const paid = z.object({ success: z.literal(true), network: z.literal(TESTNET.network), transaction: hash }).passthrough().parse(settlement);
  if (delivered.payer.toLowerCase() !== payer.toLowerCase() || delivered.amount_uusdc !== quotedUusdc.toString() || delivered.tx_hash.toLowerCase() !== paid.transaction.toLowerCase()) {
    throw new Error('Receipt and settlement do not match this payer/amount/transaction.');
  }
  return { receipt: delivered, settlement: paid };
}
