import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createReviewer } from '../src/review/review.js';
import { signalCommitment, verifySignalEvidence } from '../scripts/signal-evidence.js';
import { MINER_ID, MINER_SLUG } from '../src/telegraph/miner-config.js';
import { TESTNET } from '../src/telegraph/testnet.js';

test('commitment canonicalizes nested keys and wallet case, preserving arrays and escaping HTML', () => {
  const a = { z: { b: '<>&\u2028\u2029', a: [2, 1] }, wallet_address: '0xABC' };
  const b = { wallet_address: '0xabc', z: { a: [2, 1], b: '<>&\u2028\u2029' } };
  assert.equal(signalCommitment(a), signalCommitment(b));
  assert.notEqual(signalCommitment(a), signalCommitment({ ...a, z: { ...a.z, a: [1, 2] } }));
  for (const value of [Infinity, NaN, 1.1, Number.MAX_SAFE_INTEGER + 1, -0]) assert.throws(() => signalCommitment({ value }));
});

test('signal verification binds raw evidence to purchase, payer, request, Miner and settlement', async () => {
  const target = JSON.stringify({ kind: 'javascript', code: 'const fixture = 1;' });
  const report = await createReviewer(async () => { throw Error('No source calls.'); })(target);
  const payer = '0xABC';
  const tx = '0x' + 'a'.repeat(64);
  const payload = { intent_id: TESTNET.intent, miner_slug: MINER_SLUG, subnet_id: String(MINER_ID), wallet_address: payer, request: `[intent] ${TESTNET.intent} → ${JSON.stringify({ target })}`, response: report, timestamp: '2026-11-02T00:00:00Z' };
  const commitment = signalCommitment(payload);
  const envelope = { signal_hash: commitment, kind: 'direct_result', payload, signal: { signal_hash: commitment, miner_slug: MINER_SLUG, subnet_id: String(MINER_ID), intent_id: TESTNET.intent, wallet_address: payer, tx_hash: tx } };
  const purchase = { state: 'delivered_with_receipt', payer, request: { intent: TESTNET.intent, params: { target } }, receipt: { miner: 'fixture-registration', tx_hash: tx }, response: { signal_hash: commitment, miner_id: String(MINER_ID), result: { verdict: null, vulnerability_count: 0, issues: null, summary: report.summary } } };
  assert.deepEqual(verifySignalEvidence(envelope, purchase).canonical_differences, ['issues']);
  assert.throws(() => verifySignalEvidence({ ...envelope, payload: { ...payload, response: { ...report, vulnerability_count: 4 } } }, purchase));
  assert.throws(() => verifySignalEvidence(envelope, { ...purchase, payer: '0xDEF' }));
  assert.throws(() => verifySignalEvidence(envelope, { ...purchase, request: { ...purchase.request, params: { target: 'different' } } }));
  assert.throws(() => verifySignalEvidence({ ...envelope, signal: { ...envelope.signal, tx_hash: '0x' + 'b'.repeat(64) } }, purchase));
});
