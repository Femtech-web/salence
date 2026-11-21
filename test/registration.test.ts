import { MINER_ID, MINER_SLUG } from '../src/telegraph/miner-config.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertAvailableIdentity, assertRegistrationCommand, boundedGas, equalUsdBond, maximumSwapInput } from '../scripts/miner-registration.js';

test('migration blocks legacy swap, approval and registration operations before signer use', () => {
  for (const command of ['status', 'activation']) assert.doesNotThrow(() => assertRegistrationCommand(command));
  for (const command of ['acquire', 'approve-bond', 'reset-bond', 'register', 'update', 'dry-run', 'dry-run-update']) {
    assert.throws(() => assertRegistrationCommand(command), /disabled after the November 17 migration/);
  }
});

test('test-token acquisition applies bounded slippage, rounds up and refuses excessive quotes', () => {
  assert.equal(maximumSwapInput(1_000_001n), 1_020_002n);
  assert.equal(maximumSwapInput(1_960_784n), 2_000_000n);
  for (const quote of [0n, -1n, 1_960_785n, 2_000_000n]) assert.throws(() => maximumSwapInput(quote));
});

test('registration permits its measured storage gas while keeping a separate total ETH fee ceiling', () => {
  assert.equal(boundedGas(2_503_497n, 20n, 10n ** 16n, true), 3_004_197n);
  assert.throws(() => boundedGas(2_503_497n, 20n, 10n ** 16n, false));
  assert.throws(() => boundedGas(4_000_000n, 20n, 10n ** 16n, true));
  assert.throws(() => boundedGas(2_503_497n, 1_000_000_000n, 10n ** 18n, true));
  assert.throws(() => boundedGas(2_503_497n, 20n, 1n, true));
});

test('bond conversion requires equal live USD requirements rather than a guessed MACHINA exchange rate', () => {
  assert.equal(equalUsdBond(1_000_000n, 1_000_000n, 1_234_567_891n), 1_234_567_891n);
  for (const args of [[1_000_000n, 2_000_000n, 1n], [0n, 0n, 1n], [1n, 1n, 0n]] as const) {
    assert.throws(() => equalUsdBond(args[0], args[1], args[2]));
  }
});


test('updates retain only the exact existing identity while fresh registrations and collisions fail', () => {
  const current = { id: MINER_ID, slug: MINER_SLUG };
  assert.doesNotThrow(() => assertAvailableIdentity([current], true));
  assert.throws(() => assertAvailableIdentity([current], false));
  assert.throws(() => assertAvailableIdentity([{ ...current, slug: 'someone-else' }], true));
  assert.throws(() => assertAvailableIdentity([{ ...current, id: 2 }], true));
  assert.throws(() => assertAvailableIdentity([current, current], true));
  assert.throws(() => assertAvailableIdentity({}, true));
});

test('the Salence rename is allowed only when the routing ID and slug belong to the signer', async () => {
  const { assertRenameAllowed } = await import('../scripts/update-miner.js');
  const owner = '0x9F05252a8f756E50B7e0A1f2a92C98b1ff0C5B27';
  const ours = { id: MINER_ID, slug: 'evidence-security-review', wallet_address: owner.toLowerCase() };
  assert.doesNotThrow(() => assertRenameAllowed([ours, { id: 1, slug: 'other', wallet_address: '0xabc' }], owner));
  assert.throws(() => assertRenameAllowed([{ ...ours, wallet_address: '0xabc' }], owner), /Routing ID is held by another operator/);
  assert.throws(() => assertRenameAllowed([ours, { id: 7, slug: MINER_SLUG, wallet_address: '0xabc' }], owner), /Slug is held by another operator/);
  assert.throws(() => assertRenameAllowed({}, owner), /catalogue shape/);
});
