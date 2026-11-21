import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertNodeDeployment, selectExactChallenge, inspectEngineResult, inspectPaymentEvidence } from '../src/telegraph/challenge.js';
import { TESTNET } from '../src/telegraph/testnet.js';
import { MINER_ID } from '../src/telegraph/miner-config.js';

// Policy fixtures only: these tests never sign, pay or claim network success.
function encoded(overrides: Record<string, unknown> = {}) {
  return Buffer.from(JSON.stringify({ x402Version: 2, resource: { url: `${TESTNET.node}/engine/v1/ask` }, accepts: [{
    scheme: 'exact', network: TESTNET.network, amount: '10000', asset: TESTNET.usdc,
    payTo: TESTNET.diamond, maxTimeoutSeconds: 60, extra: { name: 'USD Coin', version: '2' }, ...overrides,
  }] })).toString('base64');
}

test('deployment identity permits Sepolia escrow without authorizing exact payment and refuses retired destinations', () => {
  const resource = `${TESTNET.node}/engine/v1/ask`;
  const escrow = (overrides = {}) => Buffer.from(JSON.stringify({ x402Version: 2, resource: { url: resource },
    accepts: [{ scheme: 'escrow', network: TESTNET.network, payTo: TESTNET.diamond, ...overrides }] })).toString('base64');
  assert.doesNotThrow(() => assertNodeDeployment(encoded(), resource));
  assert.doesNotThrow(() => assertNodeDeployment(escrow(), resource));
  assert.throws(() => selectExactChallenge(escrow(), resource));
  for (const override of [{ payTo: '0x3624EB012B5E998BB57B6bE6C9Cfc9c4bc5eb99b' }, { network: 'eip155:84532' }]) {
    assert.throws(() => assertNodeDeployment(escrow(override), resource));
  }
  assert.throws(() => assertNodeDeployment(escrow(), 'https://different.example/engine/v1/ask'));
});

test('payment policy accepts only the pinned testnet asset, receiver, exact scheme and budget', () => {
  assert.equal(selectExactChallenge(encoded(), `${TESTNET.node}/engine/v1/ask`).x402Version, 2);
  for (const offer of [
    { network: 'eip155:1' }, { asset: '0x0000000000000000000000000000000000000001' },
    { payTo: '0x0000000000000000000000000000000000000001' }, { amount: '50001' },
    { payTo: '0x3624EB012B5E998BB57B6bE6C9Cfc9c4bc5eb99b' },
    { amount: '-1' }, { amount: '1e6' }, { scheme: 'escrow' }, { maxTimeoutSeconds: 10000 },
    { extra: { name: 'USD Coin', version: '2', assetTransferMethod: 'permit2' } },
  ]) assert.throws(() => selectExactChallenge(encoded(offer), `${TESTNET.node}/engine/v1/ask`));
  assert.throws(() => selectExactChallenge(encoded(), 'https://different.example/engine/v1/ask'));
});

test('raw shaping and missing canonical fields are not declared validated', () => {
  const body = { miner_id: 'synthetic-fixture', intent: TESTNET.intent, result_shape: 'raw', cost_usd: 0.01, signal_hash: '0x'+'a'.repeat(64), result: { arbitrary: true } };
  assert.equal(inspectEngineResult(body, 10000n).canonicalFieldsValid, false);
  assert.equal(inspectEngineResult({ ...body, result_shape: 'intent' }, 10000n).canonicalFieldsValid, false);
  assert.throws(() => inspectEngineResult({ ...body, cost_usd: 0.02 }, 10000n));
  assert.throws(() => inspectEngineResult({ ...body, intent: 'OTHER_INTENT' }, 10000n));
});

test('explicit integration-test purchases allow only the configured own-Miner route', () => {
  const resource = `${TESTNET.node}/engine/v1/ask/${MINER_ID}`;
  const challenge = JSON.parse(Buffer.from(encoded(), 'base64').toString('utf8'));
  challenge.resource.url = resource;
  const header = Buffer.from(JSON.stringify(challenge)).toString('base64');
  assert.equal(selectExactChallenge(header, resource).resource.url, resource);
  assert.throws(() => selectExactChallenge(header, `${TESTNET.node}/engine/v1/ask`));
  const other = `${TESTNET.node}/engine/v1/ask/999`;
  challenge.resource.url = other;
  assert.throws(() => selectExactChallenge(Buffer.from(JSON.stringify(challenge)).toString('base64'), other));
});

test('canonical validation also requires the current format and usable field statuses', () => {
  const body = { miner_id: 'synthetic-fixture', intent: TESTNET.intent, result_shape: 'intent', cost_usd: 0.01,
    signal_hash: '0x'+'a'.repeat(64), format_version: 3,
    field_status: { verdict: 'ok', vulnerability_count: 'ok', issues: 'ok', summary: 'ok' },
    result: { verdict: 'Needs changes', vulnerability_count: 1, issues: ['SYNTHETIC'], summary: 'Policy fixture, not network evidence.' } };
  assert.equal(inspectEngineResult(body, 10000n).canonicalFieldsValid, true);
  assert.equal(inspectEngineResult({ ...body, format_version: 2 }, 10000n).canonicalFieldsValid, false);
  assert.equal(inspectEngineResult({ ...body, field_status: { ...body.field_status, verdict: 'rejected' } }, 10000n).canonicalFieldsValid, false);
});

test('an accounting receipt and settlement must match payer, chain, amount and transaction', () => {
  const receipt = { receipt_hash: '0x'+'b'.repeat(64), rail: 'x402', payer: TESTNET.diamond, miner: 'synthetic-fixture',
    intent: TESTNET.intent, amount_uusdc: '10000', epoch_id: 1, settlement: 'onchain', chain: TESTNET.network,
    tx_hash: '0x'+'c'.repeat(64), timestamp: 1 };
  const settlement = { success: true, network: TESTNET.network, transaction: receipt.tx_hash };
  assert.ok(inspectPaymentEvidence(receipt, settlement, TESTNET.diamond, 10000n));
  assert.throws(() => inspectPaymentEvidence({}, settlement, TESTNET.diamond, 10000n));
  assert.throws(() => inspectPaymentEvidence({ ...receipt, amount_uusdc: '20000' }, settlement, TESTNET.diamond, 10000n));
  assert.throws(() => inspectPaymentEvidence(receipt, { ...settlement, success: false }, TESTNET.diamond, 10000n));
  assert.throws(() => inspectPaymentEvidence(receipt, { ...settlement, transaction: '0x'+'d'.repeat(64) }, TESTNET.diamond, 10000n));
});
