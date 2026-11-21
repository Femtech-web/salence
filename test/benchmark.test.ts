import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareLabels, ratio } from '../scripts/benchmark.js';

test('benchmark scoring counts duplicate sinks and never treats unknown denominators as perfect', () => {
  assert.deepEqual(compareLabels(['eval', 'eval', 'tls'], ['eval', 'unexpected']), { tp: 1, fp: 1, fn: 2 });
  assert.equal(ratio(0, 0).value, null);
  const all = ratio(4, 4);
  assert.equal(all.value, 1);
  assert.ok(all.wilson95![0]! < 0.6);
  const partial = ratio(3, 4);
  assert.ok(partial.wilson95![0]! < 0.75 && partial.wilson95![1]! > 0.75);
});
